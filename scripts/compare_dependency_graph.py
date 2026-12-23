#!/usr/bin/env python3
"""Compare the Python locks with GitHub's dependency graph (#1462, ADR-0075).

Dependabot alerts on what the graph holds, and the graph keeps ONE version of a package
per file: when a lock pins two under platform markers, the version Linux installs can be
hidden by the one of another platform.  scripts/audit_locks.py audits the files
themselves; this script says what GitHub does not see.

Two proofs are read, and never mixed:

  by manifest   GraphQL `dependencyGraphManifests`: the graph of each lock.  It decides.
  global        the repository's SBOM, which names no file: a package found there comes
                from any lock, so it only qualifies a gap.

Each (normalized name, version) of a lock ends in one state:

  present    the graph of this lock holds this version
  excluded   it does not, and the pin's marker is false on TARGET (audit_locks)
  masked     it holds only other versions of the package, which are named
  absent     it does not hold the package

A graph that cannot be read, or read whole, is "unavailable": its pins are not judged.

The check informs.  It exits 0 with gaps, accepted or not, and 2 when a proof could not
be read, as nothing is then known.  It writes nothing on GitHub.

    GH_TOKEN=... python scripts/compare_dependency_graph.py [owner/repo]
"""
from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packaging.markers import Marker  # noqa: E402
from packaging.utils import canonicalize_name  # noqa: E402

from scripts.audit_locks import LOCKS, REQUIREMENTS, TARGET, AuditError, Key, Pin, read_pins  # noqa: E402

EXCEPTIONS_FILE = "dependency-graph-exceptions.toml"
API = "https://api.github.com"
# GitHub rebuilds the graph some time after a push: a gap in a lock changed since is not yet one.
UPDATE_DELAY = timedelta(hours=24)
ATTEMPTS = 3
RETRY_S = 20
_TIMEOUT_S = 30
_MAX_PAGES = 50
_REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")

_MANIFESTS = """query($owner:String!,$name:String!,$after:String){repository(owner:$owner,name:$name){
dependencyGraphManifests(first:100,after:$after){pageInfo{hasNextPage endCursor}
nodes{id filename parseable exceedsMaxSize}}}}"""
_DEPENDENCIES = """query($id:ID!,$after:String){node(id:$id){... on DependencyGraphManifest{
dependenciesCount dependencies(first:100,after:$after){pageInfo{hasNextPage endCursor}
nodes{packageName requirements}}}}}"""


_SHAPE = "GitHub's answer has not the expected shape"


class GraphUnavailable(Exception):
    """GitHub's answer is missing, unreadable or incomplete: it proves nothing about a package."""


@dataclass(frozen=True)
class Accepted:
    """One gap whose reason is known, for one package version, in the locks it names."""

    package: str
    version: str
    locks: tuple[str, ...]
    reason: str


@dataclass
class Result:
    """What the comparison of one lock found.  `unavailable` is why there was none."""

    lock: str
    present: int = 0
    excluded: list[str] = field(default_factory=list)
    accepted: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    unavailable: str = ""
    recent: bool = False


# ── The comparison (no network) ──────────────────────────────────────────────


def load_exceptions(path: Path) -> list[Accepted]:
    """The gaps whose reason is known.  Raises AuditError when an entry is incomplete."""
    entries = []
    listed = tomllib.loads(path.read_text(encoding="utf-8")).get("exception", [])
    if not isinstance(listed, list):
        raise AuditError(f"{path.name}: write [[exception]], not [exception]")
    for number, entry in enumerate(listed, 1):
        texts = [entry.get(k) for k in ("package", "version", "reason")]
        locks = entry.get("locks")
        if not all(isinstance(t, str) and t.strip() for t in texts):
            raise AuditError(f"{path.name}, entry {number}: package, version and reason are required")
        if not isinstance(locks, list) or not locks or not set(locks) <= set(LOCKS):
            raise AuditError(f"{path.name}, entry {number}: locks must name audited locks")
        entries.append(Accepted(canonicalize_name(entry["package"]), entry["version"], tuple(locks), entry["reason"]))
    return entries


def compare(lock: str, pins: list[Pin], graph: set[Key], inventory: set[Key] | None,
            exceptions: list[Accepted]) -> Result:
    """Judge each pin of a lock against the graph of that lock.  `inventory` is the global one, or None
    when it could not be read: it never makes a pin present."""
    result = Result(lock)
    wanted = {p.key for p in pins}
    for name, version in sorted(wanted):
        if (name, version) in graph:
            result.present += 1
            continue
        markers = [p.marker for p in pins if p.key == (name, version)]
        label = f"{name} {version}"
        if all(m and not Marker(m).evaluate(TARGET) for m in markers):
            result.excluded.append(f"{label} ({' / '.join(markers)})")
            continue
        others = sorted(v for n, v in graph if n == name)
        state = f"masked, the graph of this lock holds only {', '.join(others)}" if others else "absent"
        if inventory is None:
            seen = "global inventory not read"
        else:
            seen = "in" if (name, version) in inventory else "not in"
            seen += " the global inventory"
        known = next((e for e in exceptions if (e.package, e.version) == (name, version) and lock in e.locks), None)
        if known:
            result.accepted.append(f"{label}: {state}; {seen}. {known.reason}")
        else:
            result.gaps.append(f"{label}: {state}; {seen}")
    result.unexpected = [f"{n} {v}" for n, v in sorted(graph - wanted)]
    return result


def unused_exceptions(results: list[Result], exceptions: list[Accepted]) -> list[str]:
    """The exceptions that match no gap any more, among the locks that could be compared."""
    judged = {r.lock: r.accepted for r in results if not r.unavailable}
    return [f"{e.package} {e.version} in {lock}" for e in exceptions for lock in e.locks
            if lock in judged and not any(a.startswith(f"{e.package} {e.version}: ") for a in judged[lock])]


def inventory_keys(sbom: dict) -> set[Key]:
    """The PyPI (name, version) pairs of an SBOM; a package without a version proves nothing."""
    keys = set()
    try:
        for package in sbom["sbom"]["packages"]:
            for ref in package.get("externalRefs") or []:
                match = re.match(r"pkg:pypi/([^@?#]+)@([^?#]+)", ref.get("referenceLocator") or "")
                if match:
                    keys.add((str(canonicalize_name(unquote(match[1]))), unquote(match[2])))
    except (KeyError, TypeError, AttributeError):
        raise GraphUnavailable("the SBOM has not the expected shape") from None
    if not keys:
        raise GraphUnavailable("the SBOM names no Python package")
    return keys


# ── GitHub, read only ────────────────────────────────────────────────────────


def request(path: str, payload: dict | None = None) -> Any:
    """One JSON answer of the API.  Raises GraphUnavailable, without the token or the body."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "dependency-graph-check"}
    if token := os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode() if payload is not None else None
    try:
        with urllib.request.urlopen(  # noqa: S310 — the scheme and the host are API's, a constant
                urllib.request.Request(API + path, data=data, headers=headers), timeout=_TIMEOUT_S) as answer:  # noqa: S310
            body = json.load(answer)
    except urllib.error.HTTPError as exc:
        raise GraphUnavailable(f"GitHub answered HTTP {exc.code}") from None
    except (OSError, http.client.HTTPException) as exc:
        raise GraphUnavailable(f"GitHub did not answer: {type(exc).__name__}") from None
    except ValueError:
        raise GraphUnavailable("GitHub's answer is not JSON") from None
    if not isinstance(body, (dict, list)) or (isinstance(body, dict) and body.get("errors")):
        raise GraphUnavailable("GitHub answered the query with an error")
    return body


class Github:
    """The four reads the check needs, on one repository."""

    def __init__(self, repo: str, ask: Callable[..., dict] = request) -> None:
        self.repo, self._ask = repo, ask

    def _nodes(self, query: str, variables: dict, path: tuple[str, ...]) -> tuple[list[dict], int | None]:
        """Every node of a paginated connection, and the manifest's `dependenciesCount` when asked.  The
        connection's own `totalCount` is no total: GitHub gives the size of the page."""
        nodes: list[dict] = []
        after = total = None
        for _ in range(_MAX_PAGES):
            answer = self._ask("/graphql", {"query": query, "variables": {**variables, "after": after}})
            try:
                page = answer["data"]
                for key in path:
                    total = page.get("dependenciesCount")
                    page = page[key]
                nodes += page["nodes"]
                if not page["pageInfo"]["hasNextPage"]:
                    return nodes, total
                after = page["pageInfo"]["endCursor"]
            except (KeyError, TypeError, AttributeError):
                raise GraphUnavailable(_SHAPE) from None
        raise GraphUnavailable(f"more than {_MAX_PAGES} pages")

    def manifests(self) -> dict[str, list[dict]]:
        """The graph's manifests by path; a path can have several (dependency submission)."""
        owner, name = self.repo.split("/")
        found: dict[str, list[dict]] = {}
        for node in self._nodes(_MANIFESTS, {"owner": owner, "name": name},
                                ("repository", "dependencyGraphManifests"))[0]:
            if not (isinstance(node, dict) and node.get("filename") and node.get("id")):
                raise GraphUnavailable(_SHAPE)
            found.setdefault(node["filename"], []).append(node)
        if not found:
            raise GraphUnavailable("the graph holds no manifest")
        return found

    def packages(self, manifests: list[dict]) -> set[Key]:
        """The (name, version) pairs of one lock.  Raises GraphUnavailable when GitHub did not read the
        file whole, or did not send all it read."""
        keys: set[Key] = set()
        for manifest in manifests:
            if not manifest.get("parseable") or manifest.get("exceedsMaxSize"):
                raise GraphUnavailable("GitHub could not read this file")
            nodes, total = self._nodes(_DEPENDENCIES, {"id": manifest["id"]}, ("node", "dependencies"))
            if len(nodes) != total:
                raise GraphUnavailable(f"incomplete graph: {len(nodes)} of {total} packages")
            for node in nodes:
                name, version = node.get("packageName"), re.sub(r"^=+\s*", "", node.get("requirements") or "")
                if not name or not version:
                    raise GraphUnavailable("GitHub gives a package without its name or version")
                keys.add((str(canonicalize_name(name)), version))
        if not keys:
            raise GraphUnavailable("the graph of this lock is empty")
        return keys

    def inventory(self) -> set[Key]:
        return inventory_keys(self._ask(f"/repos/{self.repo}/dependency-graph/sbom"))

    def revision(self) -> str:
        """The commit main points to."""
        try:
            return str(self._ask(f"/repos/{self.repo}/commits/main")["sha"])
        except (KeyError, TypeError):
            raise GraphUnavailable("main's revision cannot be read") from None

    def last_change(self, lock: str) -> datetime:
        """When main last changed a lock."""
        try:
            commits = self._ask(f"/repos/{self.repo}/commits?sha=main&per_page=1&path=requirements/{lock}")
            return datetime.fromisoformat(commits[0]["commit"]["committer"]["date"])
        except (KeyError, IndexError, TypeError, ValueError):
            raise GraphUnavailable("the date of this lock's last change cannot be read") from None


# ── The run ──────────────────────────────────────────────────────────────────


def check(github: Github, exceptions: list[Accepted], *, folder: Path = REQUIREMENTS,
          now: datetime | None = None) -> tuple[list[Result], str]:
    """Compare every lock once.  Returns the results and why the global inventory is missing, or ""."""
    now = now or datetime.now(timezone.utc)
    inventory, missing = None, ""
    try:
        inventory = github.inventory()
    except GraphUnavailable as exc:
        missing = str(exc)
    try:
        manifests, failure = github.manifests(), ""
    except GraphUnavailable as exc:
        manifests, failure = {}, str(exc)

    def one(lock: str) -> Result:
        try:
            pins = read_pins(folder / lock)
            if failure:
                raise GraphUnavailable(failure)
            if not (nodes := manifests.get(f"requirements/{lock}")):
                raise GraphUnavailable("the graph does not list this file")
            result = compare(lock, pins, github.packages(nodes), inventory, exceptions)
            if result.gaps or result.unexpected:
                result.recent = now - github.last_change(lock) < UPDATE_DELAY
            return result
        except (GraphUnavailable, AuditError) as exc:
            return Result(lock, unavailable=str(exc))
        except Exception as exc:  # noqa: BLE001 — one lock's surprise must not hide the others' results
            return Result(lock, unavailable=f"the comparison failed: {type(exc).__name__}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(one, LOCKS)), missing


def run(github: Github, exceptions: list[Accepted], *, folder: Path = REQUIREMENTS,
        sleep: Callable[[float], None] = time.sleep) -> tuple[list[Result], str, int]:
    """`check`, again while a proof is missing or a gap may come from the graph's update delay, at most
    ATTEMPTS times.  Returns its answer and the number of attempts."""
    for attempt in range(1, ATTEMPTS + 1):
        results, missing = check(github, exceptions, folder=folder)
        if attempt == ATTEMPTS or not (missing or any(r.unavailable or r.recent for r in results)):
            break
        sleep(RETRY_S * attempt)
    return results, missing, attempt


def report(results: list[Result], header: list[str], notes: list[str]) -> str:
    """The Markdown report: one row per lock, then what to look at."""
    lines = [*header, "", "| Lock | Result | Present | Gaps | Accepted | Excluded | Only in the graph |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        if r.unavailable:
            lines.append(f"| {r.lock} | not compared | – | – | – | – | – |")
            continue
        state = ("to review again" if r.recent else "gaps") if r.gaps or r.unexpected else "ok"
        lines.append(f"| {r.lock} | {state} | {r.present} | {len(r.gaps)} | {len(r.accepted)} "
                     f"| {len(r.excluded)} | {len(r.unexpected)} |")
    lines.append("")
    for r in results:
        if r.unavailable:
            lines.append(f"- {r.lock}, not compared: {r.unavailable}")
        if r.recent:
            lines.append(f"- {r.lock}: main changed it less than {UPDATE_DELAY // timedelta(hours=1)} h ago, "
                         "the graph may not be up to date")
        for title, items in (("gap", r.gaps), ("accepted", r.accepted), ("excluded", r.excluded),
                             ("only in the graph", r.unexpected)):
            lines += [f"- {r.lock}, {title}: {item}" for item in items]
    return "\n".join(lines + [f"- {note}" for note in notes]) + "\n"


def _checkout_revision() -> str:
    """The commit the locks are read from, or "unknown"."""
    try:
        done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=_ROOT, capture_output=True, text=True,
                              timeout=30, check=True)
        return done.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def main(argv: list[str], *, ask: Callable[..., dict] = request, folder: Path = REQUIREMENTS,
         sleep: Callable[[float], None] = time.sleep, checkout: Callable[[], str] = _checkout_revision) -> int:
    """Run the check, print the report, return the exit code."""
    repo = argv[0] if argv else os.getenv("GITHUB_REPOSITORY", "Stixaly/CTIParsor")
    if not _REPO.fullmatch(repo):
        print("The repository must be written owner/name", file=sys.stderr)
        return 2
    try:
        exceptions = load_exceptions(folder / EXCEPTIONS_FILE)
    except (OSError, ValueError, AuditError) as exc:
        print(f"The exceptions cannot be read: {exc}", file=sys.stderr)
        return 2
    github, notes, here, undated = Github(repo, ask), [], checkout(), False
    results, missing, attempts = run(github, exceptions, folder=folder, sleep=sleep)
    try:
        revision = github.revision()
        if here != revision:
            notes.append(f"The locks compared are not known to be main's (checkout: {here}): a gap may come from that")
    except GraphUnavailable as exc:
        revision, undated = f"unknown ({exc})", True
    if missing:
        notes.append(f"Global inventory not read: {missing}")
    notes += [f"Exception without a gap, to remove: {item}" for item in unused_exceptions(results, exceptions)]
    header = [f"Checked on {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC, attempt {attempts} of {ATTEMPTS}. "
              f"main: {revision}. Informative: a gap does not fail the check."]
    text = report(results, header, notes)
    print(text)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"### Python locks and GitHub's dependency graph\n\n{text}")
    return 2 if missing or undated or any(r.unavailable for r in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
