"""scripts/compare_dependency_graph.py (#1462): the locks against GitHub's dependency graph.

No test reaches the network: GitHub's answers are given by a fake `ask`, shaped as the
real ones read on 2026-12-23 (one version per package and per file, pages of 100)."""
from __future__ import annotations

import io
import re
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scripts import compare_dependency_graph as cdg
from scripts.audit_locks import LOCKS, AuditError, read_pins
from scripts.compare_dependency_graph import (
    Accepted,
    Github,
    GraphUnavailable,
    compare,
    inventory_keys,
    load_exceptions,
    main,
    request,
    unused_exceptions,
)

ROOT = Path(__file__).resolve().parent.parent
REQ = ROOT / "requirements"
LOCK = "requirements.lock.txt"
SHA = "a" * 40
OLD = datetime.now(timezone.utc) - timedelta(days=30)
TWO_VERSIONS = ("magika==0.6.2 ; sys_platform == 'win32'", "magika==0.6.3 ; sys_platform != 'win32'")


def _write(folder: Path, *pins: str, lock: str = LOCK) -> Path:
    path = folder / lock
    path.write_text("".join(f"{p} \\\n    --hash=sha256:{'0' * 64}\n" for p in pins), encoding="utf-8")
    return path


def _compare(tmp_path: Path, pins: tuple[str, ...], graph: set, inventory: set | None = frozenset(), accepted=()):
    return compare(LOCK, read_pins(_write(tmp_path, *pins)), graph, inventory, list(accepted))


# ── The comparison ────────────────────────────────────────────────────────────


def test_a_version_hidden_by_another_platform_s_is_a_gap_that_names_it(tmp_path):
    result = _compare(tmp_path, TWO_VERSIONS, {("magika", "0.6.2")})
    assert result.present == 1
    assert result.gaps == ["magika 0.6.3: masked, the graph of this lock holds only 0.6.2; not in the global inventory"]


def test_the_version_linux_does_not_install_is_excluded_not_a_gap(tmp_path):
    result = _compare(tmp_path, TWO_VERSIONS, {("magika", "0.6.3")})
    assert (result.present, result.gaps) == (1, [])
    assert result.excluded == ["magika 0.6.2 (sys_platform == 'win32')"]


def test_a_local_version_is_not_proven_by_its_public_one(tmp_path):
    pins = ("torch==2.14.0 ; sys_platform == 'darwin'", "torch==2.14.0+cpu ; sys_platform != 'darwin'")
    result = _compare(tmp_path, pins, {("torch", "2.14.0")}, {("torch", "2.14.0"), ("torch", "2.14.0+cpu")})
    # the global inventory qualifies the gap, it does not close it
    assert result.gaps == ["torch 2.14.0+cpu: masked, the graph of this lock holds only 2.14.0; "
                           "in the global inventory"]


def test_a_package_the_graph_does_not_hold_is_absent_and_the_reverse_is_told(tmp_path):
    result = _compare(tmp_path, ("a==1.0", "b==2.0"), {("a", "1.0"), ("old", "0.1")}, None)
    assert result.gaps == ["b 2.0: absent; global inventory not read"]
    assert result.unexpected == ["old 0.1"]


def test_an_accepted_gap_keeps_its_reason_and_holds_for_its_version_and_lock_only(tmp_path):
    known = Accepted("magika", "0.6.3", (LOCK,), "one version per file")
    graph = {("magika", "0.6.2")}
    result = _compare(tmp_path, TWO_VERSIONS, graph, accepted=[known])
    assert result.gaps == [] and result.accepted[0].endswith("one version per file")
    for other in (Accepted("magika", "0.6.4", (LOCK,), "x"), Accepted("magika", "0.6.3", (LOCKS[1],), "x")):
        assert _compare(tmp_path, TWO_VERSIONS, graph, accepted=[other]).gaps
    assert unused_exceptions([result], [known]) == []
    closed = _compare(tmp_path, TWO_VERSIONS, {("magika", "0.6.3")}, accepted=[known])
    assert unused_exceptions([closed], [known]) == [f"magika 0.6.3 in {LOCK}"]
    # a lock that could not be compared says nothing of its exceptions
    assert unused_exceptions([cdg.Result(LOCK, unavailable="x")], [known]) == []


def test_the_sbom_is_read_by_purl_with_duplicates_and_escapes():
    def package(ref):
        return {"name": "x", "externalRefs": [{"referenceLocator": ref}]}
    sbom = {"sbom": {"packages": [package("pkg:pypi/pillow@13.0.0"), package("pkg:pypi/pillow@13.0.0"),
                                  package("pkg:pypi/Ruamel_Yaml@0.18"), package("pkg:pypi/torch@2.14.0%2Bcpu"),
                                  package("pkg:pypi/numpy"), package("pkg:npm/react@19.0.0"), {"name": "bare"}]}}
    assert inventory_keys(sbom) == {("pillow", "13.0.0"), ("ruamel-yaml", "0.18"), ("torch", "2.14.0+cpu")}


@pytest.mark.parametrize("answer", [{}, {"sbom": {"packages": []}}, {"sbom": None}, []])
def test_an_sbom_without_python_is_unavailable_not_empty(answer):
    with pytest.raises(GraphUnavailable):
        inventory_keys(answer)


# ── GitHub's answers ──────────────────────────────────────────────────────────


class FakeGithub:
    """GitHub for the eight locks of a folder: `graph` changes what it holds for a lock."""

    def __init__(self, folder: Path, *, changed: datetime = OLD) -> None:
        self.graph = {lock: [(p.name, p.version) for p in read_pins(folder / lock)] for lock in LOCKS}
        self.changed, self.lost, self.flags = changed, 0, {}
        self.down: set[str] = set()
        self.calls: list[str] = []

    def __call__(self, path: str, payload: dict | None = None):
        kind = ("sbom" if path.endswith("/sbom") else "revision" if path.endswith("/commits/main")
                else "date" if "/commits?" in path else "packages" if "id" in payload["variables"] else "manifests")
        self.calls.append(kind)
        if kind in self.down:
            raise GraphUnavailable("GitHub answered HTTP 502")
        if kind == "sbom":
            refs = [{"externalRefs": [{"referenceLocator": f"pkg:pypi/{n}@{v}"}]}
                    for pins in self.graph.values() for n, v in pins]
            return {"sbom": {"packages": refs}}
        if kind == "revision":
            return {"sha": SHA}
        if kind == "date":
            return [{"commit": {"committer": {"date": self.changed.isoformat()}}}]
        if kind == "manifests":
            nodes = [{"id": lock, "filename": f"requirements/{lock}", "parseable": True, "exceedsMaxSize": False,
                      **self.flags} for lock in self.graph]
            return {"data": {"repository": {"dependencyGraphManifests": {
                "pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": nodes}}}}
        pins = self.graph[payload["variables"]["id"]]
        start = int(payload["variables"]["after"] or 0)
        page = pins[start:start + 100][:100 - self.lost]
        return {"data": {"node": {"dependenciesCount": len(pins), "dependencies": {
            "totalCount": len(page),                        # the size of the page, as GitHub answers
            "pageInfo": {"hasNextPage": start + 100 < len(pins), "endCursor": str(start + 100)},
            "nodes": [{"packageName": n, "requirements": f"= {v}"} for n, v in page]}}}}


@pytest.fixture
def folder(tmp_path):
    for lock in LOCKS:
        _write(tmp_path, "a==1.0", lock=lock)
    _write(tmp_path, *TWO_VERSIONS, *(f"p{i}==1.{i}" for i in range(120)))
    (tmp_path / cdg.EXCEPTIONS_FILE).write_text("", encoding="utf-8")
    return tmp_path


def _main(folder: Path, github: FakeGithub, waits: list | None = None, checkout: str = SHA) -> int:
    waits = [] if waits is None else waits
    return main(["o/r"], ask=github, folder=folder, sleep=waits.append, checkout=lambda: checkout)


def test_a_whole_graph_over_two_pages_has_no_gap(folder, capsys):
    github, waits = FakeGithub(folder), []
    assert _main(folder, github, waits) == 0
    out = capsys.readouterr().out
    assert waits == [] and github.calls.count("packages") == 9
    assert f"| {LOCK} | ok | 122 | 0 | 0 | 0 | 0 |" in out and SHA in out
    assert "date" not in github.calls and "may come from that" not in out


def test_a_gap_informs_and_does_not_fail(folder, capsys):
    github = FakeGithub(folder)
    github.graph[LOCK].remove(("magika", "0.6.3"))
    assert _main(folder, github) == 0
    out = capsys.readouterr().out
    assert f"| {LOCK} | gaps | 121 | 1 |" in out and "magika 0.6.3: masked" in out


def test_a_gap_in_a_lock_just_changed_is_retried_then_marked_to_review(folder, capsys):
    github, waits = FakeGithub(folder, changed=datetime.now(timezone.utc) - timedelta(hours=1)), []
    github.graph[LOCK].remove(("magika", "0.6.3"))
    assert _main(folder, github, waits) == 0
    out = capsys.readouterr().out
    assert waits == [20, 40] and "attempt 3 of 3" in out
    assert f"| {LOCK} | to review again |" in out and "less than 24 h ago" in out


@pytest.mark.parametrize("down", ["manifests", "packages", "sbom", "date", "revision"])
def test_a_proof_that_cannot_be_read_is_not_a_missing_package(folder, capsys, down):
    github, waits = FakeGithub(folder), []
    github.graph[LOCK].remove(("magika", "0.6.3"))
    github.down = {down}
    assert _main(folder, github, waits) == 2
    out = capsys.readouterr().out
    assert len(waits) == (0 if down == "revision" else 2) and "HTTP 502" in out and "absent" not in out


def test_an_answer_that_comes_back_ends_the_retries(folder):
    github = FakeGithub(folder)
    github.down = {"manifests"}
    assert main(["o/r"], ask=github, folder=folder, sleep=lambda _s: github.down.clear(), checkout=lambda: SHA) == 0
    assert github.calls.count("manifests") == 2


def test_an_incomplete_graph_is_not_compared(folder, capsys):
    github = FakeGithub(folder)
    github.lost = 1                                         # GitHub sends 99 of a page of 100
    assert _main(folder, github) == 2
    out = capsys.readouterr().out
    assert f"| {LOCK} | not compared |" in out and "incomplete graph: 121 of 122 packages" in out
    assert "| requirements-uv.lock.txt | ok | 1 |" in out   # the others still are


@pytest.mark.parametrize("flags", [{"parseable": False}, {"exceedsMaxSize": True}])
def test_a_file_github_did_not_read_is_not_compared(folder, capsys, flags):
    github = FakeGithub(folder)
    github.flags = flags
    assert _main(folder, github) == 2
    assert "GitHub could not read this file" in capsys.readouterr().out


@pytest.mark.parametrize(("kind", "answer"), [
    ("manifests", {"data": None}),
    ("manifests", {"data": {"repository": None}}),
    ("manifests", {"data": {"repository": {"dependencyGraphManifests": {
        "pageInfo": {"hasNextPage": False}, "nodes": [{"id": "x"}]}}}}),
    ("packages", {"data": {"node": None}}),
    ("packages", {"data": {"node": {"dependenciesCount": 1, "dependencies": {
        "pageInfo": {"hasNextPage": False}, "nodes": [{"packageName": None, "requirements": "= 1.0"}]}}}}),
    ("packages", {"data": {"node": {"dependenciesCount": 1, "dependencies": {
        "pageInfo": {"hasNextPage": False}, "nodes": [{"packageName": "a", "requirements": None}]}}}}),
    ("packages", {"data": {"node": {"dependenciesCount": 1, "dependencies": {
        "pageInfo": {"hasNextPage": False}, "nodes": [None]}}}}),
])
def test_a_misshapen_answer_is_reported_as_not_compared(folder, capsys, kind, answer):
    github = FakeGithub(folder)

    def ask(path, payload=None):
        real = github(path, payload)
        return answer if github.calls[-1] == kind else real
    assert main(["o/r"], ask=ask, folder=folder, sleep=lambda _s: None, checkout=lambda: SHA) == 2
    out = capsys.readouterr().out
    assert f"| {LOCK} | not compared |" in out and "masked" not in out and "absent" not in out


def test_a_lock_the_graph_does_not_list_is_told(folder, capsys):
    github = FakeGithub(folder)
    del github.graph["requirements-uv.lock.txt"]
    assert _main(folder, github) == 2
    assert "requirements-uv.lock.txt, not compared: the graph does not list this file" in capsys.readouterr().out


def test_the_locks_of_another_revision_are_told(folder, capsys):
    assert _main(folder, FakeGithub(folder), checkout="b" * 40) == 0
    assert "not known to be main's" in capsys.readouterr().out


def test_two_manifests_of_one_file_are_read_together(folder):
    github = Github("o/r", FakeGithub(folder))
    node = github.manifests()["requirements/requirements-uv.lock.txt"][0]
    assert github.packages([node, {**node, "id": "requirements-api.lock.txt"}]) == {("a", "1.0")}


def test_the_summary_of_the_job_gets_the_report(folder, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    _main(folder, FakeGithub(folder))
    assert "| Lock | Result |" in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("repo", ["x", "../o/r", "../r", "o/r?x=1", "o/r/s", "https://evil.example/r"])
def test_a_repository_that_is_not_owner_name_is_refused_unread(folder, repo):
    github = FakeGithub(folder)
    assert main([repo], ask=github, folder=folder, sleep=lambda _s: None, checkout=lambda: SHA) == 2
    assert github.calls == []


# ── The request ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("raised", "message"), [
    (urllib.error.HTTPError("u", 403, "no", {}, io.BytesIO(b"secret body")), "GitHub answered HTTP 403"),
    (TimeoutError("t"), "GitHub did not answer: TimeoutError"),
    (urllib.error.URLError("name"), "GitHub did not answer: URLError"),
])
def test_a_failed_request_says_why_without_the_token(monkeypatch, raised, message):
    monkeypatch.setenv("GH_TOKEN", "ghs_secret")

    def fail(sent, timeout):
        assert sent.full_url == "https://api.github.com/x" and sent.get_header("Authorization") == "Bearer ghs_secret"
        raise raised
    monkeypatch.setattr(cdg.urllib.request, "urlopen", fail)
    with pytest.raises(GraphUnavailable, match=f"^{message}$"):
        request("/x")


@pytest.mark.parametrize("body", [b"<html>", b'{"errors": [{"message": "x"}], "data": null}', b"3"])
def test_an_answer_that_is_not_one_is_refused(monkeypatch, body):
    monkeypatch.setattr(cdg.urllib.request, "urlopen", lambda _r, timeout: io.BytesIO(body))
    with pytest.raises(GraphUnavailable):
        request("/x")


# ── The files of the repository ───────────────────────────────────────────────


def test_the_repository_s_exceptions_name_pins_of_their_locks():
    entries = load_exceptions(REQ / cdg.EXCEPTIONS_FILE)
    assert entries
    for entry in entries:
        for lock in entry.locks:
            assert (entry.package, entry.version) in {p.key for p in read_pins(REQ / lock)}, entry


@pytest.mark.parametrize("text", ['version = "1"\nreason = "r"\nlocks = ["requirements.lock.txt"]',
                                  'package = "a"\nversion = "1"\nreason = " "\nlocks = ["requirements.lock.txt"]',
                                  'package = "a"\nversion = "1"\nreason = "r"\nlocks = ["other.txt"]',
                                  'package = "a"\nversion = "1"\nreason = "r"\nlocks = []'])
def test_an_incomplete_exception_is_refused(folder, text):
    path = folder / cdg.EXCEPTIONS_FILE
    path.write_text(f"[[exception]]\n{text}\n", encoding="utf-8")
    with pytest.raises(AuditError):
        load_exceptions(path)
    assert _main(folder, FakeGithub(folder)) == 2


def test_an_exception_written_as_a_table_is_refused(folder):
    (folder / cdg.EXCEPTIONS_FILE).write_text('[exception]\npackage = "a"\n', encoding="utf-8")
    assert _main(folder, FakeGithub(folder)) == 2


def test_the_workflow_reads_main_on_a_schedule_and_can_write_nothing():
    text = (ROOT / ".github/workflows/dependency-graph.yml").read_text(encoding="utf-8")
    assert "schedule:" in text and "pull_request" not in text
    assert re.findall(r"^\s*([a-z-]+): (?:read|write)\b", text, re.M) == ["contents"] and ": write" not in text
    assert "ref: main" in text and "python scripts/compare_dependency_graph.py" in text
