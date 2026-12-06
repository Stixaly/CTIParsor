"""DNS rebinding on the corpus fetches (CWE-918, review findings F1 and F2).

validate_url resolves a corpus host and checks every answer, but the fetch used to
resolve the host again: a nameserver could answer a public address to the check and
an internal one to the connection. F1 (the archive, urllib) and F2 (git, libcurl)
are now connected to the address the check passed. No network here: getaddrinfo,
socket.create_connection and the TLS wrap are replaced, and each test records where
a connection would have gone."""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import pipeline.detection.sync as sync_mod
from pipeline import web_capture

_PUBLIC_IP = "93.184.216.34"
_PUBLIC_IP6 = "2606:4700:4700::1111"
_UNSAFE = "git remote refused: not a safe remote to fetch (details in the server log)"


def _answers(*ips: str) -> list:
    """What socket.getaddrinfo returns for a host with these addresses."""
    rows = []
    for ip in ips:
        if ":" in ip:
            rows.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, 0, 0, 0)))
        else:
            rows.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)))
    return rows


@pytest.fixture(autouse=True)
def fresh_resolver():
    """_resolve_all caches each host's answer: every test starts and ends without it."""
    web_capture._resolve_all.cache_clear()
    yield
    web_capture._resolve_all.cache_clear()


@pytest.fixture
def dns(monkeypatch):
    """Scripted getaddrinfo: the n-th lookup gets answers[n-1], the last answer repeats.
    `lookups` records the host of every lookup made."""
    state = {"answers": [_answers(_PUBLIC_IP)], "lookups": []}

    def fake_getaddrinfo(host, port, *args, **kwargs):
        state["lookups"].append(host)
        answers = state["answers"]
        return answers[min(len(state["lookups"]), len(answers)) - 1]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    return state


@pytest.fixture
def wire(monkeypatch):
    """Records where a connection goes: the address given to create_connection, and
    the name given to the TLS wrap as server_hostname."""
    seen = {"create": [], "wrap": [], "tcp": object(), "tls": object()}

    def fake_create_connection(address, timeout=None, source_address=None):
        seen["create"].append((address, timeout, source_address))
        return seen["tcp"]

    def fake_wrap_socket(self, sock, **kwargs):
        assert sock is seen["tcp"]
        seen["wrap"].append(kwargs["server_hostname"])
        return seen["tls"]

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", fake_wrap_socket)
    return seen


# F1: the archive connection (urllib, _SAFE_OPENER)

def test_https_connection_opens_the_verified_address_and_keeps_the_name(dns, wire):
    conn = sync_mod._PinnedHTTPSConnection("files.example", 443, timeout=7)
    conn.connect()

    assert wire["create"] == [((_PUBLIC_IP, 443), 7, None)]  # socket goes to the checked IP
    assert wire["wrap"] == ["files.example"]                 # SNI and certificate: the name
    assert conn.sock is wire["tls"]


def test_a_rebinding_answer_after_validate_url_never_gets_a_socket(dns, wire):
    """validate_url's lookup passes; the connection's own lookup answers 127.0.0.1.
    The connection checks the answer it connects to, so it refuses, and no socket opens."""
    dns["answers"] = [_answers(_PUBLIC_IP), _answers("127.0.0.1")]
    assert web_capture.validate_url("https://files.example/corpus.tar.gz").startswith("https://")

    with pytest.raises(OSError, match="non-public address"):
        sync_mod._PinnedHTTPSConnection("files.example", 443).connect()
    assert wire["create"] == []


def test_the_connection_looks_the_host_up_again_past_the_cache(dns, wire):
    """The API runs for weeks: a corpus host that moved is reached at its new address,
    not at the one cached by an earlier validate_url."""
    dns["answers"] = [_answers(_PUBLIC_IP), _answers("1.1.1.1")]
    web_capture.validate_url("https://files.example/corpus.tar.gz")

    sync_mod._PinnedHTTPConnection("files.example", 80, timeout=3).connect()

    assert dns["lookups"] == ["files.example", "files.example"]
    assert wire["create"] == [(("1.1.1.1", 80), 3, None)]


def test_an_unreachable_first_address_falls_back_to_the_next_verified_one(dns, monkeypatch):
    """An IPv6 answer first on a host with no IPv6 route: the IPv4 answer is tried next."""
    dns["answers"] = [_answers(_PUBLIC_IP6, _PUBLIC_IP)]
    tried = []
    tcp = object()

    def fake_create_connection(address, timeout=None, source_address=None):
        tried.append(address)
        if ":" in address[0]:
            raise OSError("Network is unreachable")
        return tcp

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    conn = sync_mod._PinnedHTTPConnection("files.example", 80)
    conn.connect()

    assert tried == [(_PUBLIC_IP6, 80), (_PUBLIC_IP, 80)]
    assert conn.sock is tcp


def test_a_refused_tls_handshake_closes_the_socket(dns, monkeypatch):
    closed = []

    class _Sock:
        def close(self):
            closed.append(True)

    def refuse(self, sock, **kwargs):
        raise ssl.SSLCertVerificationError("certificate verify failed")

    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: _Sock())
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", refuse)
    with pytest.raises(ssl.SSLError):
        sync_mod._PinnedHTTPSConnection("files.example", 443).connect()
    assert closed == [True]


def test_http_connection_opens_the_verified_address(dns, wire):
    conn = sync_mod._PinnedHTTPConnection("files.example", 80, timeout=3)
    conn.connect()

    assert wire["create"] == [((_PUBLIC_IP, 80), 3, None)]
    assert wire["wrap"] == []                                # plain HTTP: no TLS
    assert conn.sock is wire["tcp"]


@pytest.mark.parametrize("answers", [
    ["127.0.0.1"],
    ["169.254.169.254"],
    ["10.0.0.7"],
    [_PUBLIC_IP, "127.0.0.1"],                               # one internal answer among public ones
])
def test_a_connection_to_a_non_public_answer_is_refused_before_any_socket(dns, wire, answers):
    dns["answers"] = [_answers(*answers)]
    with pytest.raises(OSError, match="non-public address"):
        sync_mod._PinnedHTTPSConnection("files.example", 443).connect()
    assert wire["create"] == []


def test_download_of_a_host_answering_internally_fails_on_the_connection(dns, wire, tmp_path):
    """The rebinding case with no validate_url in front: the connection itself refuses,
    and urllib reports it as the URLError _download already handles."""
    dns["answers"] = [_answers("169.254.169.254")]
    dest = tmp_path / "corpus.tar"
    with pytest.raises(urllib.error.URLError, match="non-public address"):
        sync_mod._download("https://files.example/corpus.tar.gz", dest, timeout=5)
    assert wire["create"] == []
    assert not dest.exists()


def test_the_opener_takes_no_proxy_from_the_environment(monkeypatch):
    """A proxy resolves the target's name itself, out of reach of the check: the
    opener holds no ProxyHandler, so the *_proxy variables are never read."""
    monkeypatch.setenv("https_proxy", "http://10.0.0.5:3128")
    monkeypatch.setenv("http_proxy", "http://10.0.0.5:3128")
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in sync_mod._SAFE_OPENER.handlers)


# F2: git's connection (libcurl, http.curloptResolve)

def test_git_pin_names_the_verified_address_on_port_443(dns):
    assert sync_mod.git_resolve_pin("https://files.example/repo.git") == (
        f"http.curloptResolve=files.example:443:{_PUBLIC_IP}")


def test_git_pin_keeps_an_explicit_port_and_brackets_an_ipv6_address(dns):
    dns["answers"] = [_answers(_PUBLIC_IP6)]
    assert sync_mod.git_resolve_pin("https://files.example:8443/repo.git") == (
        f"http.curloptResolve=files.example:8443:[{_PUBLIC_IP6}]")


def test_git_pin_names_every_verified_address(dns):
    """libcurl tries them in turn, as the urllib connection does."""
    dns["answers"] = [_answers(_PUBLIC_IP6, _PUBLIC_IP)]
    assert sync_mod.git_resolve_pin("https://files.example/repo.git") == (
        f"http.curloptResolve=files.example:443:[{_PUBLIC_IP6}],{_PUBLIC_IP}")


def test_git_runs_without_the_proxy_variables(monkeypatch):
    """A proxy would resolve the remote itself, past the pin."""
    for name in ("https_proxy", "HTTPS_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://10.0.0.5:3128")
    monkeypatch.setenv("NO_PROXY_UNRELATED", "kept")
    env = sync_mod.git_environment()
    assert not any(k.lower() in ("http_proxy", "https_proxy", "all_proxy") for k in env)
    assert env["NO_PROXY_UNRELATED"] == "kept"
    assert env["GIT_ALLOW_PROTOCOL"] == "https"


def test_git_pin_is_none_for_a_literal_ip_remote(dns):
    assert sync_mod.git_resolve_pin(f"https://{_PUBLIC_IP}/repo.git") is None
    assert dns["lookups"] == []


def test_git_pin_refuses_a_host_with_a_private_answer(dns):
    """Without a cached answer, the pin looks the host up and refuses a private answer."""
    dns["answers"] = [_answers("10.0.0.7")]
    with pytest.raises(web_capture.CaptureError):
        sync_mod.git_resolve_pin("https://files.example/repo.git")


def test_git_clone_and_pull_both_carry_the_pin(tmp_path):
    pin = f"http.curloptResolve=files.example:443:{_PUBLIC_IP}"
    clone = sync_mod.git_command({"path": str(tmp_path / "new"), "git": "https://files.example/repo.git"},
                                 pin=pin)
    assert clone[clone.index(pin) - 1] == "-c"
    assert clone.index(pin) < clone.index("clone")
    assert clone[-5:] == ["clone", "--depth", "1", "https://files.example/repo.git", str(tmp_path / "new")]

    existing = tmp_path / "old"
    existing.mkdir()
    (existing / "file").write_text("x", encoding="utf-8")
    pull = sync_mod.git_command({"path": str(existing), "git": "https://files.example/repo.git"}, pin=pin)
    assert pull[pull.index(pin) - 1] == "-c"
    assert pull[-4:] == ["-C", str(existing), "pull", "--ff-only"]


def test_git_command_without_a_pin_is_unchanged(tmp_path):
    cmd = sync_mod.git_command({"path": str(tmp_path / "new"), "git": "https://files.example/repo.git"})
    assert not any("curloptResolve" in tok for tok in cmd)


def test_sync_pins_git_to_the_address_it_checked(dns, wire, tmp_path, monkeypatch):
    runs: list[list[str]] = []

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(sync_mod.subprocess, "run", lambda cmd, **kwargs: runs.append(cmd) or Proc())
    corpus = {"name": "t", "path": str(tmp_path / "c"), "git": "https://files.example/repo.git"}

    ok, _ = sync_mod.sync_corpus(corpus)

    assert ok is True
    cmd = runs[0]
    pin = f"http.curloptResolve=files.example:443:{_PUBLIC_IP}"
    assert cmd[cmd.index(pin) - 1] == "-c"
    assert cmd.index(pin) < cmd.index("clone")


def test_a_remote_rebinding_after_validate_url_is_refused_before_git_runs(dns, tmp_path, monkeypatch):
    """validate_url (in git_remote_refusal) sees a public answer, the pin's own lookup
    a private one: the pin checks what it hands git, so git never runs."""
    dns["answers"] = [_answers(_PUBLIC_IP), _answers("127.0.0.1")]
    runs: list = []
    monkeypatch.setattr(sync_mod.subprocess, "run", lambda *a, **k: runs.append(a))
    corpus = {"name": "t", "path": str(tmp_path / "c"), "git": "https://files.example/repo.git"}

    assert sync_mod.sync_corpus(corpus) == (False, _UNSAFE)
    assert runs == []


def test_a_remote_resolving_to_a_private_address_is_refused_before_git_runs(dns, tmp_path, monkeypatch):
    dns["answers"] = [_answers("10.0.0.7")]
    runs: list = []
    monkeypatch.setattr(sync_mod.subprocess, "run", lambda *a, **k: runs.append(a))
    corpus = {"name": "t", "path": str(tmp_path / "c"), "git": "https://files.example/repo.git"}

    assert sync_mod.sync_corpus(corpus) == (False, _UNSAFE)
    assert runs == []


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_git_ignores_a_proxy_set_in_its_configuration(tmp_path: Path) -> None:
    """F2: a proxy from a git config file would resolve the remote itself, past the
    pinned address; GIT_HARDENING empties it on the command line, which wins."""
    config = tmp_path / "gitconfig"
    config.write_text("[http]\n\tproxy = http://127.0.0.1:9\n"
                      "[remote \"origin\"]\n\tproxy = http://127.0.0.1:9\n", encoding="utf-8")
    env = {**os.environ, "GIT_CONFIG_GLOBAL": str(config), "GIT_CONFIG_NOSYSTEM": "1"}

    def proxy(*flags: str, key: str = "http.proxy") -> str:
        return subprocess.run(["git", *flags, "config", "--get", key],  # noqa: S603, S607
                              env=env, capture_output=True, text=True, check=False).stdout.strip()

    assert proxy() == "http://127.0.0.1:9"      # the config file does set one
    assert proxy(*sync_mod.GIT_HARDENING) == ""
    # A clone's own remote may carry one too; the pull goes to `origin`.
    assert proxy(key="remote.origin.proxy") == "http://127.0.0.1:9"
    assert proxy(*sync_mod.GIT_HARDENING, key="remote.origin.proxy") == ""
