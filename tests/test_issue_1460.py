"""scripts/audit_locks.py (#1460): the eight locks, the same in CI and `make audit`.

No test reaches the network: pip-audit's answer is given by a fake scanner, or by a
fake subprocess for `scan` itself."""
from __future__ import annotations

import json
import re
import subprocess
import tomllib
from datetime import date, timedelta
from pathlib import Path

import pytest
from packaging.requirements import Requirement

from scripts import audit_locks
from scripts.audit_locks import LOCKS, Accepted, AuditError, audit_lock, load_exceptions, main, read_pins, scan

ROOT = Path(__file__).resolve().parent.parent
REQ = ROOT / "requirements"
HASH = "    --hash=sha256:" + "0" * 64
TODAY = date(2026, 12, 23)


def _lock(folder: Path, *pins: str, name: str = "requirements.lock.txt") -> Path:
    path = folder / name
    path.write_text("# made by uv\n" + "".join(f"{p} \\\n{HASH}\n    # via x\n" for p in pins), encoding="utf-8")
    return path


def _scanner(vulns: dict[str, list[dict]] | None = None, *, unknown: tuple[str, ...] = (),
             absent: tuple[str, ...] = ()):
    """pip-audit as it behaves: a local version is skipped, a pin whose marker is false is left out."""
    def run(path: Path) -> list[dict]:
        out = []
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.match(r"([\w.-]+)==([^\s;]+)", line)
            if not match or "win32" in line or match[1] in absent:
                continue
            name, version = match.groups()
            if "+" in version or name in unknown:
                out.append({"name": name, "skip_reason": "Dependency not found on PyPI"})
            else:
                out.append({"name": name, "version": version, "vulns": (vulns or {}).get(name, [])})
        return out
    return run


def _vuln(id_: str = "CVE-1", *aliases: str) -> dict:
    return {"id": id_, "aliases": list(aliases), "fix_versions": ["9.9"]}


def _audit(folder: Path, scanner, exceptions: list[Accepted] | None = None, lock: str = LOCKS[0]):
    return audit_lock(lock, exceptions or [], folder=folder, today=TODAY, scanner=scanner)


# ── One list, for CI and for make audit ───────────────────────────────────────


def test_the_list_is_every_lock_that_lock_sh_writes():
    written = re.search(r"^for f in (.*); do$", (ROOT / "scripts/lock.sh").read_text(encoding="utf-8"), re.M)
    assert written and sorted(written[1].split()) == sorted(LOCKS)
    assert sorted(p.name for p in REQ.glob("*.lock.txt")) == sorted(LOCKS)
    assert len(LOCKS) == 8


def test_ci_and_make_audit_run_the_same_script_and_no_scanner_of_their_own():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    target = makefile[makefile.index("\naudit:"):makefile.index("## Resolve the requirement ranges")]
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job = ci[ci.index("  dependency-audit:"):ci.index("  dependency-review:")]
    for text in (target, job):
        assert "python scripts/audit_locks.py" in text
        assert "--require-hashes -r requirements/requirements-audit.lock.txt" in text
        assert "--ignore-vuln" not in text and "-m pip_audit" not in text and "continue-on-error" not in text


@pytest.mark.parametrize("lock", LOCKS)
def test_every_real_lock_is_read_whole_with_its_hashes(lock):
    pins = read_pins(REQ / lock)
    lines = (REQ / lock).read_text(encoding="utf-8").splitlines()
    assert len(pins) == sum(1 for line in lines if re.match(r"[A-Za-z0-9].*==", line))
    assert all(p.hashed for p in pins)


# ── What each pin becomes ─────────────────────────────────────────────────────


def test_a_clean_lock_passes(tmp_path):
    _lock(tmp_path, "a==1.0", "B_c==2.0")
    result = _audit(tmp_path, _scanner())
    assert (result.verified, result.problems) == (2, [])


def test_a_local_version_is_looked_up_under_its_public_version(tmp_path):
    _lock(tmp_path, "torch==2.14.0+cpu ; sys_platform != 'nowhere'")
    result = _audit(tmp_path, _scanner())
    assert result.complemented == ["torch 2.14.0+cpu (looked up as 2.14.0)"]
    assert (result.verified, result.problems) == (0, [])


def test_a_vulnerability_of_the_public_version_fails_the_lock(tmp_path):
    _lock(tmp_path, "torch==2.14.0+cpu")
    assert "CVE-1 in torch 2.14.0+cpu" in _audit(tmp_path, _scanner({"torch": [_vuln()]})).problems[0]


@pytest.mark.parametrize("pin", ["ghost==1.0", "ghost==1.0+cpu"])
def test_a_package_the_scanner_does_not_know_fails(tmp_path, pin):
    _lock(tmp_path, "a==1.0", pin)
    result = _audit(tmp_path, _scanner(unknown=("ghost",)))
    assert len(result.problems) == 1 and "unanalysable" in result.problems[0]


def test_a_false_marker_is_excluded_with_its_reason_and_a_true_one_is_not(tmp_path):
    _lock(tmp_path, "a==1.0", "winonly==3.0 ; python_version < '3' and sys_platform == 'win32'",
          "lost==1.0 ; python_version >= '3'")
    result = _audit(tmp_path, _scanner(absent=("lost",)))
    assert result.excluded == ["winonly 3.0 (python_version < '3' and sys_platform == 'win32')"]
    assert result.problems == ["lost 1.0 is unanalysable: pip-audit did not look it up"]


def test_a_marker_is_read_for_the_target_and_not_for_the_machine_that_audits(tmp_path):
    """An audit on Windows or ARM: pip-audit leaves the pin out, and the image installs it."""
    _lock(tmp_path, "nixonly==1.0 ; sys_platform == 'linux' and platform_machine == 'x86_64'")
    calls = []

    def scanner(path: Path) -> list[dict]:
        calls.append(path.name)
        return [] if len(calls) == 1 else [{"name": "nixonly", "version": "1.0", "vulns": [_vuln()]}]

    result = _audit(tmp_path, scanner)
    assert not result.excluded and "CVE-1 in nixonly 1.0" in result.problems[0]


def test_two_answers_for_one_pin_are_added_up(tmp_path):
    _lock(tmp_path, "a==1.0")
    entry = {"name": "a", "version": "1.0"}
    assert _audit(tmp_path, lambda path: [{**entry, "vulns": [_vuln()]}, {**entry, "vulns": []}]).problems


def test_one_package_in_two_conditional_versions_is_judged_twice(tmp_path):
    _lock(tmp_path, "a==1.0 ; python_version < '3' and sys_platform == 'win32'", "a==2.0 ; python_version >= '3'")
    result = _audit(tmp_path, _scanner())
    assert result.verified == 1 and len(result.excluded) == 1 and not result.problems


def test_an_empty_answer_is_not_a_success(tmp_path):
    _lock(tmp_path, "a==1.0")
    assert _audit(tmp_path, lambda path: []).problems


@pytest.mark.parametrize("content", ["", "# only a comment\n"])
def test_an_empty_lock_fails(tmp_path, content):
    (tmp_path / LOCKS[0]).write_text(content, encoding="utf-8")
    assert _audit(tmp_path, _scanner()).problems == ["the file pins no package"]


def test_a_range_and_a_pin_without_a_hash_fail(tmp_path):
    (tmp_path / LOCKS[0]).write_text("a>=1.0\n", encoding="utf-8")
    assert "not a pin" in _audit(tmp_path, _scanner()).problems[0]
    (tmp_path / LOCKS[0]).write_text("a==1.0\n", encoding="utf-8")
    assert _audit(tmp_path, _scanner()).problems == ["a 1.0 has no hash"]


# ── The accepted vulnerabilities ──────────────────────────────────────────────


def _accept(**changes) -> Accepted:
    return Accepted(**{"id": "CVE-1", "package": "a", "version": "1.0", "locks": (LOCKS[0],),
                       "expires": TODAY, **changes})


@pytest.mark.parametrize("vuln", [_vuln("CVE-1"), _vuln("PYSEC-1", "CVE-1")])
def test_an_accepted_vulnerability_passes_by_id_or_alias_until_its_last_day(tmp_path, vuln):
    _lock(tmp_path, "a==1.0")
    result = _audit(tmp_path, _scanner({"a": [vuln]}), [_accept()])
    assert result.problems == [] and len(result.accepted) == 1


@pytest.mark.parametrize("changes", [{"id": "CVE-2"}, {"package": "b"}, {"version": "1.1"}, {"locks": (LOCKS[1],)},
                                     {"expires": date(2026, 12, 22)}])
def test_an_exception_covers_nothing_else(tmp_path, changes):
    _lock(tmp_path, "a==1.0")
    result = _audit(tmp_path, _scanner({"a": [_vuln()]}), [_accept(**changes)])
    assert len(result.problems) == 1 and not result.accepted
    assert ("expired on 2026-12-22" in result.problems[0]) == ("expires" in changes)


def test_a_renewed_exception_wins_over_the_expired_one(tmp_path):
    _lock(tmp_path, "a==1.0")
    both = [_accept(expires=date(2026, 1, 1)), _accept(expires=date(2027, 1, 1))]
    assert _audit(tmp_path, _scanner({"a": [_vuln()]}), both).problems == []


@pytest.mark.parametrize("broken", ['reason = ""', 'locks = ["other.txt"]', "locks = []", 'expires = "2027-01-01"'])
def test_an_incomplete_exception_is_refused(tmp_path, broken):
    entry = {"id": '"CVE-1"', "package": '"a"', "version": '"1"', "reason": '"why"', "locks": f'["{LOCKS[0]}"]',
             "expires": "2027-01-01"}
    key, value = broken.split(" = ")
    entry[key] = value
    path = tmp_path / "e.toml"
    path.write_text("[[exception]]\n" + "".join(f"{k} = {v}\n" for k, v in entry.items()), encoding="utf-8")
    with pytest.raises(AuditError):
        load_exceptions(path)


def test_each_real_exception_names_a_locked_version_and_has_its_row_and_its_osv_rule():
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    osv = tomllib.loads((REQ / "osv-scanner.toml").read_text(encoding="utf-8"))["IgnoredVulns"]
    exceptions = load_exceptions(REQ / "audit-exceptions.toml")
    assert exceptions
    for accepted in exceptions:
        assert accepted.id in security, accepted
        row = next(line for line in security.splitlines() if line.startswith("|") and accepted.id in line)
        assert any(rule["id"] in row and rule["ignoreUntil"] == accepted.expires for rule in osv), accepted
        for lock in accepted.locks:
            assert (accepted.package, accepted.version) in {p.key for p in read_pins(REQ / lock)}, accepted


# ── The scanner ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("code", "stdout", "ok"), [
    (0, {"dependencies": [{"name": "a", "version": "1", "vulns": []}]}, True),
    (1, {"dependencies": [{"name": "a", "version": "1", "vulns": [_vuln()]}]}, True),
    (1, {"dependencies": [{"name": "a", "version": "1", "vulns": []}]}, False),
    (0, {"dependencies": [{"name": "a", "version": "1", "vulns": [_vuln()]}]}, False),
    (1, None, False), (0, None, False), (0, {"other": 1}, False),
])
def test_a_scanner_answer_counts_only_when_it_agrees_with_the_exit_code(monkeypatch, code, stdout, ok):
    done = subprocess.CompletedProcess([], code, json.dumps(stdout) if stdout else "", "ERROR: service down")
    monkeypatch.setattr(audit_locks.subprocess, "run", lambda *a, **k: done)
    if ok:
        assert scan(Path("x")) == stdout["dependencies"]
    else:
        with pytest.raises(AuditError):
            scan(Path("x"))


def test_a_scanner_that_never_answers_is_an_error(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired("pip-audit", kwargs["timeout"])
    monkeypatch.setattr(audit_locks.subprocess, "run", hang)
    with pytest.raises(AuditError, match="did not answer"):
        scan(Path("x"))


# ── The whole run ─────────────────────────────────────────────────────────────


@pytest.fixture()
def folder(tmp_path, monkeypatch):
    for lock in LOCKS:
        _lock(tmp_path, "a==1.0", name=lock)
    (tmp_path / "audit-exceptions.toml").write_text("", encoding="utf-8")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return tmp_path


def test_all_clean_exits_0_and_writes_one_row_per_lock(folder, monkeypatch, capsys):
    summary = folder / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert main(folder, _scanner()) == 0
    out = capsys.readouterr().out
    assert all(f"| {lock} | ok | 1 |" in out and lock in summary.read_text(encoding="utf-8") for lock in LOCKS)


@pytest.mark.parametrize("lock", ["requirements-docs.lock.txt", "requirements-api.lock.txt",
                                  "requirements-opencti.lock.txt", "requirements-torch.lock.txt"])
def test_a_vulnerability_in_a_lock_that_was_not_audited_before_fails(folder, capsys, lock):
    _lock(folder, "bad==1.0", name=lock)
    assert main(folder, _scanner({"bad": [_vuln()]})) == 1
    out = capsys.readouterr().out
    assert f"| {lock} | FAIL |" in out and out.count("| ok |") == 7


def test_a_missing_lock_and_a_scanner_error_do_not_stop_the_others(folder, capsys):
    (folder / LOCKS[0]).unlink()
    fine = _scanner()

    def scanner(path: Path) -> list[dict]:
        if path.name == LOCKS[1]:
            raise AuditError("pip-audit failed (exit 1): service down")
        return fine(path)

    assert main(folder, scanner) == 1
    out = capsys.readouterr().out
    assert "the file is missing" in out and "service down" in out and out.count("| ok |") == 6


def test_an_unforeseen_error_stays_in_its_lock(folder, capsys):
    _lock(folder, "ghost==1.0 ; sys_platform ==", name=LOCKS[2])
    assert main(folder, _scanner(absent=("ghost",))) == 1
    out = capsys.readouterr().out
    assert "InvalidMarker" in out and out.count("| ok |") == 7


def test_the_real_exceptions_let_the_real_pillow_pin_through_until_their_date():
    accepted = load_exceptions(REQ / "audit-exceptions.toml")
    entry = next(e for e in accepted if e.package == "pillow")
    scanner = _scanner({"pillow": [_vuln(entry.id)]})
    for lock in entry.locks:
        assert audit_lock(lock, accepted, today=entry.expires, scanner=scanner).problems == []
        late = audit_lock(lock, accepted, today=entry.expires + timedelta(days=1), scanner=scanner)
        assert ["expired" in p for p in late.problems] == [True]


def test_a_lock_nobody_listed_fails(folder, capsys):
    _lock(folder, "a==1.0", name="requirements-new.lock.txt")
    assert main(folder, _scanner()) == 1
    assert "requirements-new.lock.txt | FAIL" in capsys.readouterr().out


def test_unreadable_exceptions_stop_the_audit(folder, capsys):
    (folder / "audit-exceptions.toml").write_text("[[exception]\n", encoding="utf-8")
    assert main(folder, _scanner()) == 1
    assert "cannot be read" in capsys.readouterr().err


# ── The fixed versions that replace pycti's ───────────────────────────────────


def test_the_opencti_lock_holds_the_overrides_and_is_installed_without_dependency_checks():
    pins = dict(p.key for p in read_pins(REQ / "requirements-opencti.lock.txt"))
    lines = (REQ / "requirements-opencti-overrides.txt").read_text(encoding="utf-8").splitlines()
    overrides = [Requirement(line.split("#")[0]) for line in lines if line.split("#")[0].strip()]
    assert overrides and all(pins[r.name] in r.specifier for r in overrides)
    assert pins["opentelemetry-api"] == pins["opentelemetry-sdk"]      # the SDK requires the API at its own version
    assert "--override requirements-opencti-overrides.txt" in (ROOT / "scripts/lock.sh").read_text(encoding="utf-8")
    for name in (".github/workflows/opencti-qualification.yml", "TESTING.md", "scripts/check_opencti_candidate.sh"):
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            if "install" in line and "-r requirements/requirements-opencti.lock.txt" in line:
                assert "--no-deps" in line and "--require-hashes" in line, (name, line)
