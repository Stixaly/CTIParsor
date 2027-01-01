"""Networked fetch of a corpus's local copy: a shallow git clone (ADR-0006) or a
downloaded tarball (ADR-0015 §5).

The ONLY place CTIParsor shells out to `git` or downloads a corpus archive.
Shared by the CLI (scripts/sync_corpora.py, which streams git progress) and the
settings API "redownload" action (which captures output). Uses ambient git
authentication (SSH agent / credential.helper) — no credentials are stored or
handled here, so private corpora are intentionally CLI-only (see
api/routes/settings.py).
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import ipaddress
import json
import lzma
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit, urlunsplit

try:
    import fcntl
except ImportError:  # pragma: no cover — non-POSIX platforms lack fcntl
    fcntl = None  # type: ignore[assignment]

from api.logging_config import get_logger
from pipeline import web_capture
from pipeline.env_flags import env_int
from pipeline.redact import redact, safe_url
from pipeline.regex_safety import compile_pattern
from pipeline.security import is_contained
from pipeline.web_capture import CaptureError, validate_url

logger = get_logger(__name__)

MANIFEST_NAME = ".sync.json"     # written into `path` after a tarball fetch (ADR-0015 §5)
_USER_AGENT = "cti-to-stix/1.0 (detection corpus sync)"
_CHUNK = 1 << 20
# Byte caps on a tarball download and on what its members add up to once extracted
# (#614). Read at each call so the environment wins; a compromised host or a tar bomb
# cannot fill the disk that holds the database and the uploads.
_TARBALL_MAX_BYTES_DEFAULT = 2 << 30
_EXTRACT_MAX_BYTES_DEFAULT = 8 << 30
_MD5_RE = compile_pattern(r"^[0-9a-f]{32}$")
# What reading a cut-off or damaged archive raises: EOFError from the stream, zlib's
# and lzma's errors, gzip's BadGzipFile and tarfile's ReadError (#433).  Any other
# OSError (a full disk, a refused permission) or TarError (the `data` filter refusing
# a member) is not damage: it gets a neutral message, its detail in the log.
_TRUNCATED_ARCHIVE = (EOFError, zlib.error, lzma.LZMAError, gzip.BadGzipFile, tarfile.ReadError)


def _failed(what: str, exc: BaseException) -> tuple[bool, str]:
    """A failed sync as the API returns it to the browser: what failed, not the
    exception's text — server paths, resolver and OS internals go to the log
    (CodeQL py/stack-trace-exposure)."""
    text = redact(str(exc)).replace("\r", "\\r").replace("\n", "\\n")   # one log line: the URL is the caller's
    logger.warning(f"[corpora] {what}: {text}")
    return False, f"{what} (details in the server log)"


_SWAP_LOCKS_GUARD = threading.Lock()
_SWAP_LOCKS: dict[str, threading.Lock] = {}


def _get_swap_lock(path: Path) -> threading.Lock:
    """Return the process-local lock dedicated to the resolved corpus path."""
    key = str(path.resolve())
    with _SWAP_LOCKS_GUARD:
        lock = _SWAP_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SWAP_LOCKS[key] = lock
        return lock


@contextmanager
def _corpus_swap_lock(path: Path) -> Iterator[None]:
    """Serialize `.previous` recovery and atomic directory swap for one corpus.

    Combines a process-local per-path ``threading.Lock`` (threads in the same
    process) with a POSIX advisory ``fcntl.flock`` on ``.<name>.lock`` (other
    worker processes, when ``fcntl`` is available). The lock file is kept on
    disk because unlinking a flocked inode allows concurrent locks on distinct
    inodes.
    """
    lock_path = path.parent / f".{path.name}.lock"
    with _get_swap_lock(path):
        if fcntl is None:
            yield
            return
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates every redirect target through validate_url before
    following it.

    validate_url() only ever sees the URL fetch_tarball was called with;
    urllib's default redirect handling then trusts whatever Location header
    the remote server sends for every hop after that with no further check.
    A server that legitimately passes the scheme/host/public-IP check on the
    first request can still redirect to file://, localhost, or an internal
    address on the next one. This closes that gap by applying the same check
    to every redirect target.

    DNS rebinding (validate_url resolves the host, then urllib resolves it
    again when connecting) is closed by _PinnedHTTPConnection and
    _PinnedHTTPSConnection below: every hop, the first request included, is
    connected to an address _verified_addresses checked, never to a second
    lookup.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            validate_url(newurl)
        except CaptureError as e:
            raise urllib.error.URLError(f"redirect to an unsafe URL blocked: {e}") from e
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _verified_addresses(host: str) -> list[str]:
    """The addresses a connection to `host` may be opened on: every answer of one
    lookup, once each passes `_ip_is_public` (the rule validate_url applies). The
    connection goes to one of these and to nothing looked up later, so a nameserver
    that answers differently afterwards changes nothing (F1). The lookup bypasses
    `_resolve_all`'s per-process cache: the API runs for weeks, and a corpus host
    that moves would otherwise stay on its old address until a restart. Raises
    CaptureError for a host that does not resolve or has a non-public answer."""
    resolve = web_capture._resolve_all   # looked up at call time: tests patch it there, as for validate_url
    ips = getattr(resolve, "__wrapped__", resolve)(host)
    if not ips or not all(web_capture._ip_is_public(ip) for ip in ips):
        raise CaptureError(f"Host '{host}' resolves to a non-public address")
    return list(ips)


def _open_socket(host: str, port: int, timeout) -> socket.socket:
    """The TCP socket for a corpus download, opened on a verified address: each in
    turn, as create_connection does with a name, so an IPv6 answer first on a host
    without an IPv6 route still connects over IPv4. urllib turns an OSError raised
    while connecting into a URLError, which _download handles; a CaptureError would
    escape it, so it is converted here."""
    try:
        ips = _verified_addresses(host)
    except CaptureError as e:
        raise OSError(str(e)) from e
    for ip in ips[:-1]:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError:
            continue
    return socket.create_connection((ips[-1], port), timeout)   # its error is the one reported


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection whose socket goes to the verified address."""

    def connect(self) -> None:
        self.sock = _open_socket(self.host, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection whose socket goes to the verified address, then gets TLS
    wrapped with the host NAME: the certificate is checked against the name and
    SNI sends it, never the IP the socket was opened on."""

    def connect(self) -> None:
        sock = _open_socket(self.host, self.port, self.timeout)
        try:
            # typeshed does not declare _context on HTTPSConnection; http.client sets it in __init__.
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)  # type: ignore[attr-defined]
        except BaseException:
            sock.close()   # a refused certificate or handshake must not leak the socket
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)  # type: ignore[attr-defined]


class _NoProxyHandler(urllib.request.ProxyHandler):
    """Takes the place of the default ProxyHandler, which reads the environment's
    *_proxy variables: this one registers no proxy, and add_handler then leaves it out
    of the opener. A proxy resolves the target's name itself, where _verified_addresses
    cannot check the answer: a corpus is fetched over a direct connection only, and a
    proxy-only network cannot fetch one."""

    def __init__(self):
        super().__init__({})


_SAFE_OPENER = urllib.request.build_opener(
    _SafeRedirectHandler, _PinnedHTTPHandler, _PinnedHTTPSHandler, _NoProxyHandler)


# git is told, on its own command line, which transports a corpus may use:
# https only — `file://` would read the server's filesystem, `ssh://` and
# `git://` reach internal hosts, and a redirect could switch to any of them
# (audit B 8.2.2).  Config given with `-c` applies to the clone and to every
# submodule or redirect that command follows; `GIT_ENV` below says the same
# through the environment for the `pull` of a clone made before this policy.
# `http.proxy=` and `remote.origin.proxy=` (the pull goes to `origin`) are empty on
# purpose: git hands libcurl an empty proxy, which beats a proxy set in any git
# config file, the user's or the clone's own, as _PROXY_ENV does for the environment.
GIT_HARDENING: tuple[str, ...] = (
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "protocol.file.allow=never",
    "-c", "http.followRedirects=false",
    "-c", "http.proxy=",
    "-c", "remote.origin.proxy=",
)
GIT_ENV: dict[str, str] = {"GIT_ALLOW_PROTOCOL": "https", "GIT_TERMINAL_PROMPT": "0"}

# Environment variables through which libcurl would send git's request to a proxy
# (the git config ones are emptied in GIT_HARDENING).
# A proxy resolves the remote's name itself, past the address git_resolve_pin
# checked, so git runs without them, as the urllib downloads do (_NoProxyHandler).
_PROXY_ENV = frozenset({"http_proxy", "https_proxy", "all_proxy"})


def git_environment() -> dict[str, str]:
    """The environment git runs in: this process's, without the proxy variables
    (either case), plus GIT_ENV."""
    env = {k: v for k, v in os.environ.items() if k.lower() not in _PROXY_ENV}
    return {**env, **GIT_ENV}


def _is_empty_dir(path: Path) -> bool:
    """An existing folder with nothing in it: what an interrupted clone leaves behind.
    git clones into it, so it is not a checkout to pull (#367)."""
    return path.is_dir() and not any(path.iterdir())


def git_resolve_pin(remote: str) -> str | None:
    """The `-c` value that makes git's libcurl connect to an address checked here,
    not to a second lookup of the host (F2): `http.curloptResolve=HOST:PORT:IP[,IP...]`
    (git 2.37+; the image has a newer one), every verified address, PORT 443 unless
    the remote names one (git_remote_refusal admits https only), IPv6 in brackets.
    None for a remote whose host is a literal IP: there is no name to resolve.
    Raises CaptureError when the host does not resolve to public addresses only."""
    parts = urlsplit(_without_credentials(remote))
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    shown = ",".join(f"[{ip}]" if ":" in ip else ip for ip in _verified_addresses(host))
    return f"http.curloptResolve={host}:{parts.port or 443}:{shown}"


def git_command(corpus: dict, *, pin: str | None = None) -> list[str] | None:
    """The git command to fetch one corpus: `clone --depth 1` when the local
    `path` is missing or an empty folder, else `pull --ff-only`, both with
    GIT_HARDENING. `pin` (from git_resolve_pin) goes on the command line as one
    more `-c`, for both subcommands. Returns None when the corpus has no `git`
    remote (its path is managed manually). The pull is only safe once
    clone_mismatch(corpus) is None: callers check it first (#367)."""
    remote = corpus.get("git")
    if not remote:
        return None
    path = Path(str(corpus.get("path") or ""))
    if str(path) in ("", "."):
        raise ValueError("no path configured")
    pinned = ["-c", pin] if pin else []
    if path.exists() and not _is_empty_dir(path):
        return ["git", *GIT_HARDENING, *pinned, "-C", str(path), "pull", "--ff-only"]
    path.parent.mkdir(parents=True, exist_ok=True)
    return ["git", *GIT_HARDENING, *pinned, "clone", "--depth", "1", remote, str(path)]


def git_remote_refusal(remote: str) -> str | None:
    """Why `remote` is refused, or None when git may fetch it: both the API sync and
    the CLI call it before git runs. The registry can come from a YAML file nobody
    validated over the API (the committed one, or the local overlay), so a remote
    gets here the policy `_validate_git_remote` (api/routes/settings.py) gives one
    created over the API: https only, then `validate_url`'s — no credentials, an
    allowed port, a host that resolves to public addresses only.  Without it,
    `https://169.254.169.254/...` (the cloud metadata service) or an intranet host
    was cloned as is.  A returned reason, not an exception, so the API answers
    with this text and never with an exception's: what `validate_url` objected
    to goes to the log, and the remote is not echoed back, since it may carry a
    token."""
    if not remote.lower().startswith("https://"):
        return "git remote refused: only https:// remotes are fetched"
    try:
        validate_url(remote)
    except CaptureError as e:
        _, reason = _failed("git remote refused: not a safe remote to fetch", e)
        return reason
    return None


# Local git queries (rev-parse, remote get-url) do not touch the network; the timeout
# only guards against a hung filesystem.
_CHECK_TIMEOUT = 30


def _git_query(path: Path, *args: str) -> subprocess.CompletedProcess:
    """A local git query run in `path`, with the fetch's hardening and environment."""
    return subprocess.run(["git", *GIT_HARDENING, "-C", str(path), *args],  # noqa: S603, S607 — local query, git from PATH
                          capture_output=True, text=True, timeout=_CHECK_TIMEOUT,
                          env=git_environment())


def _without_credentials(remote: str) -> str:
    """`remote` with any `user:pass@` taken out: a token in a remote must not reach
    the browser, and the messages name both remotes."""
    parts = urlsplit(remote.strip())
    return urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


def _remote_key(remote: str) -> str:
    """What two remotes must share to be the same repository: no credentials, scheme
    and host in lower case, no trailing `/` and no `.git`."""
    parts = urlsplit(_without_credentials(remote))
    path = parts.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4].rstrip("/")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))


def clone_mismatch(corpus: dict) -> str | None:
    """Why `git pull` must not run in the existing `path` of a git corpus, or None
    when it may (#367). A folder that is not the root of its own clone is refused:
    `git -C` climbs to the parent checkout and would pull that one instead. A clone
    whose `origin` is not the configured `git` remote is refused too: the pull would
    contact the old repository. A missing `path` is None, since git_command clones
    it, and so is an empty folder (left by an interrupted clone): git clones into it.
    A folder git refuses with "dubious ownership" (owned by another user) gets a
    reason that names `safe.directory`. Nothing is deleted here, the folder is the
    user's to remove. The API answers the reason with a 409, the CLI prints it and
    counts a failure."""
    remote = corpus.get("git")
    if corpus.get("tarball") or not remote:
        return None
    path = Path(str(corpus.get("path") or ""))
    if str(path) in ("", ".") or not path.exists() or _is_empty_dir(path):
        return None
    try:
        top = _git_query(path, "rev-parse", "--show-toplevel")
        if top.returncode != 0 and "dubious ownership" in (top.stderr or ""):
            return (f"{path} belongs to another user, and git refuses to read it "
                    f"(safe.directory) — run `git config --global --add safe.directory {path}` "
                    "or change its owner, then Redownload")
        if top.returncode != 0:
            return (f"{path} exists but is not a git clone of its own (no git repository there) "
                    "— remove it or choose another path, then Redownload")
        if Path(top.stdout.strip()).resolve() != path.resolve():
            # The enclosing checkout's path stays out of the message: it is a
            # server path, and this text reaches the browser. The configured
            # `path`, typed by the user or the default, is in it.
            return (f"{path} exists but is not a git clone of its own "
                    "(it sits inside another checkout) "
                    "— remove it or choose another path, then Redownload")
        origin = _git_query(path, "remote", "get-url", "origin")
    except (OSError, subprocess.TimeoutExpired) as e:
        _, reason = _failed(f"could not check {path} against its git remote", e)
        return reason
    if origin.returncode != 0:
        return (f"{path} is a git clone with no origin remote "
                f"— remove the folder to clone {safe_url(remote)}")
    current = origin.stdout.strip()
    try:
        same = _remote_key(current) == _remote_key(remote)
    except ValueError:   # urlsplit refuses e.g. unbalanced IPv6 brackets
        return (f"{path} has an origin remote that cannot be parsed "
                "— remove the folder to clone the configured remote")
    if not same:
        return (f"{path} is a clone of {safe_url(current)} but the corpus is "
                f"configured for {safe_url(remote)} "
                "— remove the folder to clone the new remote")
    return None


def _download(url: str, dest: Path, *, timeout: int) -> int:
    """Stream `url` into `dest` in _CHUNK-sized blocks; returns the bytes written.
    Refuses above CORPUS_TARBALL_MAX_BYTES (#614): on a declared Content-Length before
    reading, and while streaming once the total passes it (the partial file is removed).
    Raises URLError/OSError — the caller decides what a failure means."""
    cap = env_int("CORPUS_TARBALL_MAX_BYTES", default=_TARBALL_MAX_BYTES_DEFAULT)
    # The URL passed validate_url (fetch_tarball), each redirect too (_SAFE_OPENER).
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})  # noqa: S310 — see above
    with _SAFE_OPENER.open(req, timeout=timeout) as resp:
        declared = (resp.headers.get("Content-Length") or "").strip()
        if declared.isdigit() and int(declared) > cap:
            raise urllib.error.URLError(
                f"declared size {int(declared)} bytes is above CORPUS_TARBALL_MAX_BYTES ({cap})")
        total = 0
        try:
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(_CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > cap:
                        raise urllib.error.URLError(
                            f"download exceeds CORPUS_TARBALL_MAX_BYTES ({cap})")
                    f.write(chunk)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
    return total


def _fetch_text(url: str, *, timeout: int) -> str | None:
    """Fetch a small text sidecar (the .md5 next to a tarball). None on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})  # noqa: S310 — as _download
    try:
        with _SAFE_OPENER.open(req, timeout=timeout) as resp:
            data = resp.read(4096)
        return data.decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, TimeoutError, ValueError, http.client.HTTPException):
        return None


def _parse_md5(text: str | None) -> str | None:
    """First whitespace-separated token of an .md5 sidecar, lower-cased, when it
    is a 32-hex-digit hash; None otherwise (empty body, HTML error page, ...)."""
    if text is None:
        return None
    text = text.strip()
    if not text:
        return None
    token = text.split()[0].lower()
    if _MD5_RE.match(token):
        return token
    return None


def _safe_members(tar: tarfile.TarFile, dest: Path) -> tuple[list[tarfile.TarInfo], int]:
    """Members safe to extract under `dest`, and how many were rejected: regular
    files and directories only (no links or devices), no absolute names, no `..`,
    and the resolved target must stay inside `dest`."""
    safe: list[tarfile.TarInfo] = []
    skipped = 0
    for member in tar.getmembers():
        if member.name in ("", "."):
            continue
        if not (member.isfile() or member.isdir()):
            skipped += 1
            continue
        p = PurePosixPath(member.name)
        if p.is_absolute() or ".." in p.parts:
            skipped += 1
            continue
        if "\x00" in member.name:   # a PAX name may carry NUL: is_contained raises on it (#795)
            skipped += 1
            continue
        if not is_contained(dest / member.name, dest):
            skipped += 1
            continue
        safe.append(member)
    return safe, skipped


def fetch_tarball(corpus: dict, *, timeout: int = 900) -> tuple[bool, str]:
    """Download `corpus["tarball"]`, verify it against the `<url>.md5` sidecar when
    the server publishes one, extract it into a staging directory next to `path`,
    then swap the staging directory into `path`. The previous copy is removed only
    after a successful extraction, so a failed download never destroys a working
    corpus. Writes `<path>/.sync.json` = {url, sha256, md5, size, fetched_at}
    (ADR-0015 §5: a tarball has no revision to pin, so the fetch records URL +
    content hash instead). A cut-off or damaged archive is a failed sync, not an
    exception (#433). Returns (ok, detail)."""
    url = corpus.get("tarball")
    if not isinstance(url, str) or not url.strip():   # YAML can hand us an int/None
        return False, "no tarball URL"
    path = Path(str(corpus.get("path") or ""))
    if str(path) in ("", "."):
        return False, "no path configured"
    # `_validate_remote` in api/routes/settings.py only rejects git-argument-
    # injection shapes (a leading '-', a 'scheme::' transport helper) -- it says
    # nothing about scheme or host, so an operator-supplied tarball URL still
    # needs the same SSRF policy as any other server-side fetch of an
    # attacker-influenced URL. `validate_url` is the one place that policy is
    # defined (see pipeline/web_capture.py): http(s) only, no credentials, no
    # localhost/link-local/metadata hosts, and only publicly-routable resolved
    # IPs. A `file://`/`ftp://` scheme or an internal host is rejected here,
    # before anything is downloaded. The original `url` string (not the
    # normalized return value) is kept, so a `.md5` sidecar built from it below
    # still matches exactly what the registry configured.
    try:
        validate_url(url)
    except CaptureError as e:
        return _failed("invalid tarball URL", e)

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        return _failed("could not prepare corpus directory", e)

    # A run that died between moving the previous copy aside and swapping the new
    # one in left only `.previous`: it is the corpus, put it back first. Hold the
    # per-corpus swap lock so recovery cannot race another run's swap (#1881).
    previous = path.parent / f".{path.name}.previous"
    try:
        with _corpus_swap_lock(path):
            if previous.exists() and not path.exists():
                try:
                    previous.rename(path)
                except OSError as e:
                    return _failed("could not restore the previous copy", e)
    except OSError as e:
        return _failed("could not lock corpus directory", e)

    tmp_archive: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="corpus-", suffix=".tar", dir=path.parent, delete=False) as tmp:
            tmp_archive = Path(tmp.name)
    except OSError as e:
        if tmp_archive is not None:
            tmp_archive.unlink(missing_ok=True)
        return _failed("could not create temporary archive", e)
    archive: Path = tmp_archive
    staging: Path | None = None

    try:
        try:
            size = _download(url, archive, timeout=timeout)
        except (urllib.error.URLError, OSError, TimeoutError, ValueError, http.client.HTTPException) as e:
            return _failed("download failed", e)

        sha256_obj = hashlib.sha256()
        md5_obj = hashlib.md5(usedforsecurity=False)   # integrity check; FIPS-safe
        with open(archive, "rb") as f:
            while True:
                chunk = f.read(_CHUNK)
                if not chunk:
                    break
                sha256_obj.update(chunk)
                md5_obj.update(chunk)
        sha256 = sha256_obj.hexdigest()
        md5 = md5_obj.hexdigest()

        expected = _parse_md5(_fetch_text(f"{url}.md5", timeout=timeout))
        if expected is not None and expected != md5:
            return False, f"checksum mismatch: sidecar {expected}, downloaded {md5}"
        # `sha256` of the registry entry: the one check that does not come from the same server.
        pinned = str(corpus.get("sha256") or "").strip().lower()
        if not pinned:
            logger.warning(f"[corpora] {corpus.get('name')}: no sha256 in the registry, the tarball is not verified")
        elif pinned != sha256:
            return False, f"checksum mismatch: the registry has sha256 {pinned[:80]}, downloaded {sha256}"

        # Unique per-run staging dir ending in `.staging` so concurrent syncs
        # never share or delete each other's staging directories (#1881).
        try:
            staging = Path(tempfile.mkdtemp(prefix=f".{path.name}.", suffix=".staging", dir=path.parent))
        except OSError as e:
            return _failed("could not create staging directory", e)
        try:
            tar = tarfile.open(archive, mode="r:*")
        except tarfile.TarError as e:
            return _failed("not a tar archive", e)
        except _TRUNCATED_ARCHIVE as e:
            return _failed("archive is truncated or corrupt", e)
        except OSError as e:
            return _failed("could not extract the archive", e)

        # A cut-off or damaged stream raises from getmembers()/extractall(), not from
        # open(): those calls are in the try too (#433). The finally removes the
        # staging folder, so the previous copy at `path` is never replaced.
        try:
            with tar:
                members, skipped = _safe_members(tar, staging)
                if not members:
                    return False, "archive contains no extractable files"
                # Refuse before writing anything if the members would extract past the cap (#614).
                extract_cap = env_int("CORPUS_EXTRACT_MAX_BYTES", default=_EXTRACT_MAX_BYTES_DEFAULT)
                extract_size = sum(m.size for m in members)
                if extract_size > extract_cap:
                    return _failed("archive too large when extracted", ValueError(
                        f"members total {extract_size} bytes, above CORPUS_EXTRACT_MAX_BYTES ({extract_cap})"))
                kwargs: dict = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                tar.extractall(staging, members=members, **kwargs)  # noqa: S202 — _safe_members + data filter
        except _TRUNCATED_ARCHIVE as e:
            return _failed("archive is truncated or corrupt", e)
        except (tarfile.TarError, OSError) as e:
            return _failed("could not extract the archive", e)

        manifest = {
            "url": url,
            "sha256": sha256,
            "md5": md5,
            "sidecar_md5": expected,
            "size": size,
            "files": len(members),
            "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        try:
            (staging / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        except OSError as e:
            return _failed("could not write the manifest", e)

        # The previous copy is moved aside, not deleted, until the new one is in
        # place: a failed swap puts it back instead of leaving no corpus at all.
        # Hold the per-corpus swap lock so concurrent runs serialize swaps (#1881).
        try:
            with _corpus_swap_lock(path):
                try:
                    if previous.exists():
                        shutil.rmtree(previous)
                    if path.exists():
                        path.rename(previous)
                except OSError as e:
                    return _failed("could not move the previous copy aside", e)
                try:
                    staging.rename(path)
                except OSError as e:
                    if previous.exists() and not path.exists():
                        try:
                            previous.rename(path)
                        except OSError as restore_error:
                            logger.error(f"[corpora] could not restore {path} from {previous}: {restore_error}")
                    return _failed("could not replace the previous copy", e)
                shutil.rmtree(previous, ignore_errors=True)
                if previous.exists():
                    logger.warning(f"[corpora] could not remove the replaced copy {previous}")
        except OSError as e:
            return _failed("could not lock corpus directory", e)

        detail = f"fetched {size:,} bytes, {len(members)} files"
        if skipped > 0:
            detail += f", {skipped} unsafe members skipped"
        if pinned:
            detail += ", verified against the registry sha256"
        elif expected is not None:
            detail += ", verified against sidecar md5"
        else:
            detail += ", no checksum published"
        return True, detail
    finally:
        archive.unlink(missing_ok=True)
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def sync_corpus(corpus: dict, *, timeout: int = 900) -> tuple[bool, str]:
    """Fetch one corpus (git clone/pull, or tarball download), capturing output."""
    if corpus.get("tarball"):
        return fetch_tarball(corpus, timeout=timeout)
    try:
        cmd = git_command(corpus)
    except ValueError:
        # The one ValueError git_command raises; a fixed text, as fetch_tarball gives,
        # never the exception's (it reaches the browser: CodeQL py/stack-trace-exposure).
        return False, "no path configured"
    if cmd is None:
        return False, "no git remote or tarball URL — this corpus's path is managed manually"
    refusal = git_remote_refusal(str(corpus.get("git") or ""))
    if refusal:
        return False, refusal
    mismatch = clone_mismatch(corpus)
    if mismatch:
        return False, mismatch
    # The host is checked here, before git runs: git's own lookup is closed by the pin (F2).
    try:
        pin = git_resolve_pin(str(corpus.get("git") or ""))
    except CaptureError as e:
        return _failed("git remote refused: not a safe remote to fetch", e)
    cmd = git_command(corpus, pin=pin)
    if cmd is None:   # not reached: the remote is set, checked above
        return False, "no git remote or tarball URL — this corpus's path is managed manually"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,  # noqa: S603 — https remote
                              env=git_environment())
    except FileNotFoundError as e:
        return _failed("git is not installed", e)
    except subprocess.TimeoutExpired as e:
        return _failed(f"git did not finish within {timeout} s", e)
    if proc.returncode != 0:
        return False, redact((proc.stderr or proc.stdout or "git failed").strip())[:1000]
    return True, redact((proc.stdout or proc.stderr or "ok").strip())[:1000]
