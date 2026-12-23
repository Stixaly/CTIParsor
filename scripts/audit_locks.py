#!/usr/bin/env python3
"""Audit every Python lock for known vulnerabilities (ADR-0075, #1460).

The CI job `dependency-audit` and `make audit` both run this script, so the list of
locks and the accepted vulnerabilities are the same in both.  Each lock of LOCKS is
given to pip-audit on its own (it refuses a package that two -r files both list), as
the file stands, hashes included.  Every lock is audited before the script fails.

pip-audit exits 0 when it could not look a package up, or when it read none.  So the
answer is compared with the pins of the file, and each pin ends in one state:

  verified      pip-audit looked this name and version up
  complemented  pip-audit left it out, and it was looked up on its own: under its public
                version (2.14.0) for a local one that PyPI does not have (torch
                2.14.0+cpu), which says nothing of a flaw of the local build alone
  excluded      its marker is false on TARGET, the image's and CI's platform, whatever
                the machine that runs the audit
  unanalysable  none of these: the script fails

It exits 1 for a vulnerability that requirements/audit-exceptions.toml does not accept,
an exception past its date, a pin without a hash, an unanalysable pin, a lock that is
missing, empty or not in LOCKS, and a scanner that fails.

    python scripts/audit_locks.py        # needs requirements/requirements-audit.lock.txt
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from packaging.markers import Marker
from packaging.utils import canonicalize_name

REQUIREMENTS = Path(__file__).resolve().parent.parent / "requirements"
EXCEPTIONS_FILE = "audit-exceptions.toml"
# Every file scripts/lock.sh writes.  tests/test_issue_1460.py compares the two.
LOCKS = (
    "requirements.lock.txt",
    "requirements-torch.lock.txt",
    "requirements-api.lock.txt",
    "requirements-ci.lock.txt",
    "requirements-audit.lock.txt",
    "requirements-uv.lock.txt",
    "requirements-opencti.lock.txt",
    "requirements-docs.lock.txt",
)
# Where the locks are installed: the images, CI and the venvs of TESTING.md.
TARGET = {
    "implementation_name": "cpython", "implementation_version": "3.14.0", "os_name": "posix",
    "platform_machine": "x86_64", "platform_python_implementation": "CPython", "platform_release": "",
    "platform_system": "Linux", "platform_version": "", "python_full_version": "3.14.0",
    "python_version": "3.14", "sys_platform": "linux",
}
_SCAN_TIMEOUT_S = 300
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)\s*(?:;\s*([^\\]*?))?\s*\\?$")

Key = tuple[str, str]


class AuditError(Exception):
    """A lock could not be audited: its file, the exceptions or the scanner is at fault."""


@dataclass(frozen=True)
class Pin:
    """One `name==version ; marker` of a lock."""

    name: str
    version: str
    marker: str
    hashed: bool

    @property
    def key(self) -> Key:
        """What identifies the pin in pip-audit's answer."""
        return self.name, self.version


@dataclass(frozen=True)
class Accepted:
    """One accepted vulnerability, for one package version, in the locks it names."""

    id: str
    package: str
    version: str
    locks: tuple[str, ...]
    expires: date


@dataclass
class Result:
    """What the audit of one lock found."""

    lock: str
    verified: int = 0
    complemented: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)
    accepted: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def read_pins(path: Path) -> list[Pin]:
    """The pins of a lock written by `uv pip compile`.  Raises AuditError for a missing or empty file
    and for a line that is neither a pin, a hash nor a comment."""
    if not path.is_file():
        raise AuditError("the file is missing")
    raw: list[tuple[str, str, str]] = []
    hashed: set[int] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("--hash=sha256:") and raw:
            hashed.add(len(raw) - 1)
            continue
        match = _PIN.match(text)
        if not match:
            raise AuditError(f"line {number} is not a pin: {text[:80]}")
        raw.append((canonicalize_name(match[1]), match[2], (match[3] or "").strip()))
    if not raw:
        raise AuditError("the file pins no package")
    return [Pin(*pin, hashed=i in hashed) for i, pin in enumerate(raw)]


def load_exceptions(path: Path) -> list[Accepted]:
    """The accepted vulnerabilities.  Raises AuditError when an entry is incomplete: an exception
    without a reason or a date is not an approved one."""
    entries = []
    for number, entry in enumerate(tomllib.loads(path.read_text(encoding="utf-8")).get("exception", []), 1):
        texts = [entry.get(k) for k in ("id", "package", "version", "reason")]
        locks, expires = entry.get("locks"), entry.get("expires")
        if not all(isinstance(t, str) and t.strip() for t in texts):
            raise AuditError(f"{path.name}, entry {number}: id, package, version and reason are required")
        if not isinstance(locks, list) or not locks or not set(locks) <= set(LOCKS):
            raise AuditError(f"{path.name}, entry {number}: locks must name audited locks")
        if not isinstance(expires, date) or isinstance(expires, datetime):
            raise AuditError(f"{path.name}, entry {number}: expires must be a date")
        entries.append(Accepted(entry["id"], canonicalize_name(entry["package"]), entry["version"],
                                tuple(locks), expires))
    return entries


def scan(path: Path) -> list[dict]:
    """pip-audit's answer for one requirements file.  Raises AuditError when it fails: its exit code 1
    means both "vulnerable" and "error", so only a readable answer that agrees with the code counts."""
    command = [sys.executable, "-m", "pip_audit", "-r", str(path), "--no-deps", "--disable-pip",
               "--progress-spinner", "off", "--format", "json"]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=_SCAN_TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        raise AuditError(f"pip-audit did not answer within {_SCAN_TIMEOUT_S} s") from None
    try:
        dependencies = json.loads(done.stdout)["dependencies"]
        vulnerable = any(d.get("vulns") for d in dependencies)
    except (ValueError, KeyError, TypeError, AttributeError):
        last = (done.stderr.strip().splitlines() or ["no message"])[-1]
        raise AuditError(f"pip-audit failed (exit {done.returncode}): {last[:300]}") from None
    if done.returncode != int(vulnerable):
        raise AuditError(f"pip-audit exited {done.returncode}, which its answer does not explain")
    return dependencies


def _look_up_alone(key: Key, scanner: Callable[[Path], list[dict]]) -> dict | None:
    """pip-audit's entry for one package, without its marker and under its public version, or None
    when it has none."""
    name, version = key
    public = version.split("+", 1)[0]
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "public.txt"
        file.write_text(f"{name}=={public}\n", encoding="utf-8")
        for entry in scanner(file):
            if canonicalize_name(entry["name"]) == name and "skip_reason" not in entry:
                return entry
    return None


def _judge(result: Result, key: Key, vulns: list[dict], exceptions: list[Accepted], today: date) -> None:
    """Sort one package's vulnerabilities into the accepted ones and the problems."""
    name, version = key
    for vuln in {v["id"]: v for v in vulns}.values():
        ids = {vuln["id"], *vuln.get("aliases", [])}
        label = f"{vuln['id']} in {name} {version}"
        match = max((e for e in exceptions if e.id in ids and (e.package, e.version) == key
                     and result.lock in e.locks), key=lambda e: e.expires, default=None)
        if match is None:
            fixed = ", ".join(vuln.get("fix_versions") or []) or "no fixed release"
            result.problems.append(f"{label} (fixed in: {fixed})")
        elif today > match.expires:
            result.problems.append(f"{label}: its exception expired on {match.expires}, review it")
        else:
            result.accepted.append(f"{label}, until {match.expires}")


def audit_lock(lock: str, exceptions: list[Accepted], *, folder: Path = REQUIREMENTS, today: date | None = None,
               scanner: Callable[[Path], list[dict]] = scan) -> Result:
    """Audit one lock.  Never raises: a failure is a problem of this lock, and the others are still
    audited."""
    result = Result(lock)
    today = today or datetime.now(timezone.utc).date()
    try:
        pins = read_pins(folder / lock)
        result.problems += [f"{p.name} {p.version} has no hash" for p in pins if not p.hashed]
        answers: dict[Key, list[dict]] = {}
        for entry in scanner(folder / lock):
            if "skip_reason" not in entry:
                answers.setdefault((canonicalize_name(entry["name"]), entry["version"]), []).extend(entry["vulns"])
        for key in dict.fromkeys(p.key for p in pins):
            label = " ".join(key)
            markers = [p.marker for p in pins if p.key == key]
            if key in answers:
                result.verified += 1
                _judge(result, key, answers[key], exceptions, today)
            elif all(m and not Marker(m).evaluate(TARGET) for m in markers):
                result.excluded.append(f"{label} ({' / '.join(markers)})")
            elif (alone := _look_up_alone(key, scanner)) is not None:
                result.complemented.append(f"{label} (looked up as {alone['version']})")
                _judge(result, key, alone["vulns"], exceptions, today)
            else:
                result.problems.append(f"{label} is unanalysable: pip-audit did not look it up")
    except AuditError as exc:
        result.problems.append(str(exc))
    except Exception as exc:  # noqa: BLE001 — one lock's surprise must not hide the others' results
        result.problems.append(f"the audit of this lock failed: {type(exc).__name__}: {str(exc)[:200]}")
    return result


def report(results: list[Result]) -> str:
    """The Markdown summary: one row per lock, then the details."""
    lines = ["| Lock | Result | Verified | Complemented | Excluded | Accepted | Problems |",
             "|---|---|---|---|---|---|---|"]
    lines += [f"| {r.lock} | {'FAIL' if r.problems else 'ok'} | {r.verified} | {len(r.complemented)} "
              f"| {len(r.excluded)} | {len(r.accepted)} | {len(r.problems)} |" for r in results]
    for r in results:
        for title in ("problems", "accepted", "complemented", "excluded"):
            lines += [""] * bool(getattr(r, title)) + [f"- {r.lock}, {title}: {item}" for item in getattr(r, title)]
    return "\n".join(lines) + "\n"


def main(folder: Path = REQUIREMENTS, scanner: Callable[[Path], list[dict]] = scan) -> int:
    """Audit every lock, print the summary, return the exit code."""
    try:
        exceptions = load_exceptions(folder / EXCEPTIONS_FILE)
    except (OSError, ValueError, AuditError) as exc:
        print(f"The exceptions cannot be read: {exc}", file=sys.stderr)
        return 1
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda lock: audit_lock(lock, exceptions, folder=folder, scanner=scanner), LOCKS))
    results += [Result(p.name, problems=["not in LOCKS (scripts/audit_locks.py): nothing audits it"])
                for p in sorted(folder.glob("*.lock.txt")) if p.name not in LOCKS]
    text = report(results)
    print(text)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"### Python locks\n\n{text}")
    return int(any(r.problems for r in results))


if __name__ == "__main__":
    sys.exit(main())
