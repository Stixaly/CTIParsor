"""Compare the OpenCTI preview (#1142, ADR-0136) with what a real import then does.

    CTIPARSOR_TEST_DATABASE_URL=postgresql://... python scripts/check_opencti_preview.py \
        --token-file FILE [--url http://127.0.0.1:4000] [--image-digest sha256:<64 hex>] [--out DIR]

For a throwaway OpenCTI on loopback only (docker/opencti-test/compose.yaml):
the run writes objects there and never removes them.  Their names carry the
run's own stamp, so a second run on the same instance starts from a clean
state.  The database holds one disposable schema, dropped at the end.

The run seeds OpenCTI with known objects, stores one validated bundle, then
calls CTIParsor's own routes: the preview, the export, the preview again.  Each
object of the bundle is one controlled case of the four states (`new`, `joins`,
`ambiguous`, `unverified`).  What the import did is read back from OpenCTI, by
the object's STIX id and by listing every object of the run, never taken from
the answer of the export.  A second bundle, of more names than one preview may
read, checks the bounds, and three unusable readings must announce nothing new.

Exit 0 when every expectation holds, 1 when one fails, 2 when the run cannot start.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SETTLE_S = 60.0                  # OpenCTI indexes a write after it has answered
MANY_NAMES = 1100                # above PREVIEW_MAX_REQUESTS * PREVIEW_NAMES_PER_REQUEST (1,000)
_LIST = """query List($search: String, $after: ID) {
  stixDomainObjects(search: $search, first: 500, after: $after) {
    edges { node { id entity_type standard_id
      ... on ThreatActor { name aliases } ... on IntrusionSet { name aliases } ... on Campaign { name aliases }
      ... on Malware { name aliases } ... on Tool { name aliases } ... on Sector { name }
      ... on Country { name } ... on Report { name } } }
    pageInfo { hasNextPage endCursor } } }"""
_RENAME = """mutation Rename($id: ID!, $input: [EditInput]!) {
  stixDomainObjectEdit(id: $id) { fieldPatch(input: $input) { id } } }"""
_BY_STIX_ID = "query One($id: String!) { stixDomainObject(id: $id) { id entity_type } }"


@dataclass
class Case:
    """One object of the bundle: what the preview must say of it, and what the import must then do."""
    key: str
    type: str
    name: str
    state: str                               # the state the preview must give
    effect: str                              # created | joined | any
    aliases: list[str] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)
    joins: str | None = None                 # the seed the object must join
    reason: str = ""                         # what a `new` entry's reason must hold
    why: str = ""


@dataclass(frozen=True)
class Seed:
    """One object OpenCTI holds before the run's preview."""
    key: str
    type: str
    name: str
    aliases: tuple[str, ...] = ()
    renamed: str = ""                        # the name an analyst then gives it, in OpenCTI


def seeds(stamp: str) -> list[Seed]:
    n = f"Ctp{stamp}"
    return [
        Seed("by-name", "malware", f"{n} Orchid"),
        Seed("by-alias", "intrusion-set", f"{n} Bramble", (f"{n} Thistle",)),
        Seed("accented", "tool", f"{n} Café"),
        Seed("accented-twin", "malware", f"{n} Rosé"),
        Seed("plain-twin", "malware", f"{n} Rose"),
        Seed("case", "malware", f"{n} Marigold", (f"{n} Saffron",)),
        Seed("actor", "threat-actor", f"{n} Heron"),
        Seed("campaign", "campaign", f"{n} Lantern"),
        Seed("other-type", "tool", f"{n} Twin"),
        Seed("first-of-two", "malware", f"{n} Alder"),
        Seed("second-of-two", "malware", f"{n} Birch"),
        Seed("renamed", "malware", f"{n} Sorrel", renamed=f"{n} Bracken"),
    ]


def cases(stamp: str) -> list[Case]:
    n = f"Ctp{stamp}"
    return [
        Case("new-malware", "malware", f"{n} Nova", "new", "created", fields={"is_family": True}),
        Case("new-actor", "threat-actor", f"{n} Osprey", "new", "created", aliases=[f"{n} Kestrel"]),
        Case("joins-name", "malware", f"{n} Orchid", "joins", "joined", fields={"is_family": True}, joins="by-name"),
        Case("joins-alias", "intrusion-set", f"{n} Thistle", "joins", "joined", joins="by-alias",
             why="the bundle's name is an alias in OpenCTI"),
        Case("new-accent", "tool", f"{n} CAFE", "new", "created", why="OpenCTI holds the name with an accent",
             reason="other accents"),
        Case("joins-case", "malware", f"{n} MARIGOLD", "joins", "joined", fields={"is_family": True}, joins="case",
             why="the names differ by case"),
        Case("joins-plain", "malware", f"{n} ROSE", "joins", "joined", fields={"is_family": True},
             joins="plain-twin", why="two names in OpenCTI, one with an accent"),
        Case("joins-actor", "threat-actor", f"{n} Heron", "joins", "joined", joins="actor"),
        Case("joins-campaign", "campaign", f"{n} Lantern", "joins", "joined", joins="campaign"),
        Case("new-renamed", "malware", f"{n} Sorrel", "new", "created", fields={"is_family": True},
             why="an analyst renamed it in OpenCTI, which does not keep the id of the old name"),
        Case("ambiguous-type", "malware", f"{n} Twin", "ambiguous", "any", fields={"is_family": True},
             why="a Tool holds the name"),
        Case("ambiguous-two", "malware", f"{n} Alder", "ambiguous", "any", aliases=[f"{n} Birch"],
             fields={"is_family": True}, why="the name and the alias lead to two Malware objects"),
        Case("unverified-sector", "identity", f"{n} Sector", "unverified", "any", fields={"identity_class": "class"},
             why="sectors are not read (#1141)"),
        Case("unverified-place", "location", f"{n} Land", "unverified", "any", fields={"country": "FR"},
             why="places are not read (#1141)"),
        Case("unverified-type", "vulnerability", f"{n} CVE", "unverified", "any",
             why="vulnerabilities are not read"),
    ]


def build_bundle(items: list[Case], report_name: str) -> dict:
    """A bundle of the cases and a Report that refers to them, with the ids the pipeline gives."""
    from pipeline import stix_ids

    stamp = "2026-01-01T00:00:00.000Z"
    common = {"spec_version": "2.1", "created": stamp, "modified": stamp}
    objects = []
    for case in items:
        if case.type == "identity":
            key = stix_ids.identity_id(case.name, "class")
        elif case.type == "location":
            key = stix_ids.location_id(case.name)
        else:
            key = stix_ids.named_object_id(case.type, case.name)
        obj = {"type": case.type, "id": key, **common, "name": case.name, **case.fields}
        if case.aliases:
            obj["aliases"] = case.aliases
        objects.append(obj)
    report = {"type": "report", "id": f"report--{uuid4()}", **common, "name": report_name, "published": stamp,
              "report_types": ["threat-report"], "object_refs": [o["id"] for o in objects]}
    return {"type": "bundle", "id": f"bundle--{uuid4()}", "objects": [*objects, report]}


def effect_of(before: set[str], node: dict | None) -> str:
    """What the import did with an object: OpenCTI's node for its STIX id, against the ids there before."""
    if node is None:
        return "absent"
    return "joined" if node["id"] in before else "created"


def judge(case: Case, entry: dict, effect: str, node: dict | None, seeded: dict[str, str]) -> list[str]:
    """Every way this case departs from what the preview must announce and the import must do."""
    wrong = []
    if entry["state"] != case.state:
        wrong.append(f"the preview says {entry['state']}, {case.state} expected")
    if case.effect != "any" and effect != case.effect:
        wrong.append(f"the import {effect} the object, {case.effect} expected")
    if entry["state"] == "new" and effect != "created":
        wrong.append(f"announced as new, but the import says {effect}")
    if entry["state"] == "new" and case.reason not in (entry.get("reason") or ""):
        wrong.append(f"new without its reason ({case.reason})")
    if case.joins is not None:
        target = seeded[case.joins]
        if entry.get("opencti_id") != target:
            wrong.append("the preview names another object than the one that holds the name")
        if node is None or node["id"] != target:
            wrong.append("the import did not reach the object the preview named")
    if entry["state"] in ("ambiguous", "unverified") and (entry.get("opencti_id") or entry.get("opencti_name")):
        wrong.append("an unsettled object must not be given an OpenCTI name")
    if entry["state"] == "unverified" and not entry.get("reason"):
        wrong.append("unverified without a reason")
    return wrong


class Meter:
    """The GraphQL calls of the client between two readings, and how long they took."""

    def __init__(self) -> None:
        self.calls = 0

    @contextmanager
    def count(self, client_class: Any) -> Iterator[None]:
        real = client_class.graphql
        meter = self

        def counted(self: Any, *args: Any, **kwargs: Any) -> Any:
            meter.calls += 1
            return real(self, *args, **kwargs)

        with patch.object(client_class, "graphql", counted):
            yield

    def timed(self, act: Callable[[], Any]) -> tuple[Any, int, float]:
        start, before = time.monotonic(), self.calls
        answer = act()
        return answer, self.calls - before, round(time.monotonic() - start, 2)


@contextmanager
def disposable_schema(url: str) -> Iterator[Any]:
    """`api.db` on a schema of its own, dropped at the end (what the tests' temp_db does)."""
    import psycopg

    import api.db as db

    schema = "t_" + uuid4().hex[:12]
    db.DATABASE_URL, db._PG_SCHEMA = url, schema
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')
    try:
        db.reset_connections()
        db.init_db()
        yield db
    finally:
        db.reset_connections()
        with psycopg.connect(url, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA "{schema}" CASCADE')


class Destination:
    """The throwaway OpenCTI, read and seeded through CTIParsor's own client."""

    def __init__(self, url: str, token: str) -> None:
        from api.opencti_client import OpenCTIClient
        self.client = OpenCTIClient(url, token=token)

    def ask(self, query: str, variables: dict) -> dict:
        answer = self.client.graphql(query, variables)
        if not isinstance(answer, dict) or answer.get("errors") or not isinstance(answer.get("data"), dict):
            raise RuntimeError(f"OpenCTI refused a query: {str(answer)[:300]}")
        return answer["data"]

    def named(self, stamp: str) -> dict[str, dict]:
        """Every domain object of the run, by OpenCTI id."""
        found: dict[str, dict] = {}
        after = None
        while True:
            page = self.ask(_LIST, {"search": f"Ctp{stamp}", "after": after})["stixDomainObjects"]
            for edge in page["edges"]:
                node = edge["node"]
                if f"Ctp{stamp}" in " ".join([node.get("name") or "", *(node.get("aliases") or [])]):
                    found[node["id"]] = node
            if not page["pageInfo"]["hasNextPage"] or not page["edges"]:
                return found
            after = page["pageInfo"]["endCursor"]

    def settled(self, stamp: str, at_least: int, *, strict: bool = True) -> dict[str, dict]:
        """`named` once two readings agree and hold `at_least` objects.  Not `strict`: the last
        reading when they never come, for the comparison to say which one is missing."""
        deadline, last = time.monotonic() + SETTLE_S, None
        while time.monotonic() < deadline:
            now = self.named(stamp)
            if now == last and len(now) >= at_least:
                return now
            last = now
            time.sleep(2)
        if not strict and last is not None:
            return last
        raise RuntimeError(f"OpenCTI did not settle: {len(last or {})} objects, at least {at_least} expected")

    def by_stix_id(self, stix_id: str) -> dict | None:
        return self.ask(_BY_STIX_ID, {"id": stix_id})["stixDomainObject"]

    def seed(self, items: list[Seed]) -> None:
        bundle = {"type": "bundle", "objects": build_bundle(
            [Case(s.key, s.type, s.name, "", "", aliases=list(s.aliases),
                  fields={"is_family": True} if s.type == "malware" else {}) for s in items], "seed")["objects"][:-1]}
        result = self.client.push_bundle(json.dumps(bundle).encode())
        if result["refused"] or len(result["imported"]) != len(items):
            raise RuntimeError(f"OpenCTI refused a seed: {result['refused']}")
        for item, obj in zip(items, bundle["objects"], strict=True):
            if item.renamed:
                node = self.by_stix_id(obj["id"])
                if node is None:
                    raise RuntimeError(f"OpenCTI does not hold the seed {item.key}")
                self.ask(_RENAME, {"id": node["id"], "input": [{"key": "name", "value": [item.renamed]}]})


def store_job(db: Any, job_id: str, bundle: dict) -> str:
    """A job whose bundle the real Stage 5 validated; the exact bytes stored are returned."""
    from pipeline.stage5_validation import VALIDATED, validate_bundle

    text = json.dumps(bundle)
    verdict = validate_bundle(text)
    if verdict.status != VALIDATED:
        raise RuntimeError(f"the bundle of {job_id} is {verdict.status}: {verdict.errors[:3]}")
    now = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, tlp_level, bundle_json, bundle_validation, "
                     "bundle_review_revision, created_at, updated_at) "
                     "VALUES (?,'report.txt','completed','CLEAR',?,?,0,?,?)",
                     (job_id, text, VALIDATED, now, now))
    return text


def stored(db: Any, job_id: str) -> str:
    with db.get_conn() as conn:
        return conn.execute("SELECT bundle_json FROM jobs WHERE id=?", (job_id,)).fetchone()[0]


def run(url: str, token: str, db: Any, stamp: str) -> dict:
    """The whole comparison; the report's content, with one line per failed expectation in `failures`."""
    from fastapi.testclient import TestClient

    import api.main
    from api import opencti_client

    failures: list[str] = []
    meter = Meter()
    there = Destination(url, token)
    report: dict[str, Any] = {"stamp": stamp, "opencti_version": there.client.platform_version(), "url": url}

    seed_items, items = seeds(stamp), cases(stamp)
    there.seed(seed_items)
    before = there.settled(stamp, len(seed_items))
    by_name = {node["name"]: key for key, node in before.items()}
    seeded = {s.key: by_name[s.renamed or s.name] for s in seed_items}

    now = db.now_iso()
    with db.get_conn() as conn:
        for name, address in (("opencti", url), ("closed", "http://127.0.0.1:9")):
            conn.execute("INSERT INTO export_destinations (name, url, max_tlp, created_at, updated_at) "
                         "VALUES (?,?,'RED',?,?)", (name, address, now, now))
    bundle = build_bundle(items, f"Ctp{stamp} report")
    text = store_job(db, "cases", bundle)
    ids = {case.key: obj["id"] for case, obj in zip(items, bundle["objects"], strict=False)}

    with (patch("api.main.init_db"), patch("api.queue_loop.start_embedded"),
          TestClient(api.main.app, base_url="http://localhost") as client, meter.count(opencti_client.OpenCTIClient)):

        def post(path: str, job: str, destination: str = "opencti") -> dict:
            api.main.limiter.reset()
            answer = client.post(f"/api/jobs/{job}/export/opencti{path}", json={"destination": destination})
            if answer.status_code != 200:
                raise RuntimeError(f"{path or '/export'} answered {answer.status_code}: {answer.text[:300]}")
            return answer.json()

        first, calls, seconds = meter.timed(lambda: post("/preview", "cases"))
        report["preview"] = {"requests": calls, "seconds": seconds, "counts": first["counts"],
                             "names": sum(1 + len(c.aliases) for c in items if c.state != "unverified")}
        if there.named(stamp) != before:
            failures.append("the preview changed OpenCTI")
        if stored(db, "cases") != text:
            failures.append("the preview rewrote the stored bundle")

        pushed, calls, seconds = meter.timed(lambda: post("", "cases"))
        report["export"] = {"requests": calls, "seconds": seconds, "status": pushed["status"],
                            "refused": (pushed.get("result") or {}).get("refused", [])}
        if stored(db, "cases") != text:
            failures.append("the export rewrote the stored bundle")
        after = there.settled(stamp, len(before) + sum(c.effect == "created" for c in items), strict=False)
        entries = {entry["stix_id"]: entry for entry in first["objects"]}
        report["cases"] = []
        created: set[str] = set()
        for case in items:
            entry, node = entries[ids[case.key]], there.by_stix_id(ids[case.key])
            effect = effect_of(set(before), node)
            wrong = judge(case, entry, effect, node, seeded)
            failures += [f"{case.key}: {line}" for line in wrong]
            held = after.get(node["id"], {}) if node else {}
            if effect == "created" and held:
                created.add(held["id"])
            report["cases"].append({
                "case": case.key, "type": case.type, "name": case.name, "aliases": case.aliases, "why": case.why,
                "preview": entry["state"], "reason": entry.get("reason"), "announced": entry.get("opencti_name"),
                "import": effect, "opencti_name": held.get("name"), "opencti_type": held.get("entity_type"),
                "opencti_aliases": held.get("aliases"),
                "name_before": before.get(node["id"], {}).get("name") if node else None, "wrong": wrong,
            })
        report["created"] = len(after) - len(before)
        report["renamed"] = [{"before": node["name"], "after": after[key]["name"]}
                             for key, node in before.items() if key in after and after[key]["name"] != node["name"]]
        report["gone"] = [node["name"] for key, node in before.items() if key not in after]

        if report["gone"]:
            failures.append(f"the import removed {report['gone']}")
        extra = [node for key, node in after.items() if key not in before and key not in created]
        if [node["entity_type"] for node in extra] != ["Report"]:      # the bundle's own Report
            failures.append("the import created objects that no case accounts for")

        # A second preview: what was new is there now.
        again = {entry["stix_id"]: entry["state"] for entry in post("/preview", "cases")["objects"]}
        for case in items:
            if case.state == "new" and again[ids[case.key]] != "joins":
                failures.append(f"{case.key}: {again[ids[case.key]]} after its own import, joins expected")

        # The bounds: more names than one preview may read, the rest is never `new`.
        many = [Case(f"n{i}", "tool", f"Ctp{stamp} many {i:04d}", "", "") for i in range(MANY_NAMES)]
        store_job(db, "many", build_bundle(many, f"Ctp{stamp} many"))
        answer, calls, seconds = meter.timed(lambda: post("/preview", "many"))
        report["bounds"] = {"names": MANY_NAMES, "requests": calls, "seconds": seconds, "counts": answer["counts"],
                            "max_requests": opencti_client.PREVIEW_MAX_REQUESTS,
                            "max_seconds": opencti_client.PREVIEW_TIMEOUT_S}
        if calls > opencti_client.PREVIEW_MAX_REQUESTS:
            failures.append(f"{calls} requests for one preview")
        if seconds > opencti_client.PREVIEW_TIMEOUT_S + 2:
            failures.append(f"{seconds} s for one preview")
        room = opencti_client.PREVIEW_MAX_REQUESTS * opencti_client.PREVIEW_NAMES_PER_REQUEST
        if answer["counts"]["new"] > room or answer["counts"]["unverified"] < MANY_NAMES - room:
            failures.append("names beyond the budget are not all unverified")

        # A reading that cannot be made announces nothing new.
        def unusable(label: str, destination: str = "opencti") -> None:
            got, calls, seconds = meter.timed(lambda: post("/preview", "cases", destination))
            report.setdefault("unreadable", []).append({
                "cause": label, "requests": calls, "seconds": seconds, "counts": got["counts"],
                "reason": next(e["reason"] for e in got["objects"] if e["stix_id"] == ids["new-malware"])})
            if got["counts"]["unverified"] != len(got["objects"]):
                failures.append(f"{label}: {got['counts']}, every object unverified expected")

        unusable("nothing listens at the destination", "closed")
        with patch("api.routes.export.read_token", lambda: str(uuid4())):
            unusable("the token is refused")
        with patch.object(opencti_client, "PREVIEW_TIMEOUT_S", 0.0):
            unusable("no time left")
    report["failures"] = failures
    return report


def markdown(report: dict) -> str:
    def cell(value: Any) -> str:
        return str(value if value not in (None, "", []) else "—").replace("|", "\\|").replace("\n", " ")

    stamp = f"Ctp{report['stamp']} "
    lines = [
        "# OpenCTI preview against the real import", "",
        f"- OpenCTI {report['opencti_version']}, image digest {cell(report.get('image_digest'))}",
        f"- CTIParsor {cell(report.get('revision'))}",
        f"- {report.get('date', '')}; the names carry the prefix `{stamp.strip()}`, left out below",
        f"- Result: {'every expectation holds' if not report['failures'] else 'FAILED'}", "",
        "| Case | Object of the bundle | Preview | Import | What OpenCTI holds for it afterwards |",
        "|---|---|---|---|---|"]
    for row in report["cases"]:
        name = row["name"].replace(stamp, "")
        if row["aliases"]:
            name += " (alias " + ", ".join(a.replace(stamp, "") for a in row["aliases"]) + ")"
        said = row["preview"] + (f" ({row['announced'].replace(stamp, '')})" if row["announced"] else "") \
            + (f": {row['reason']}" if row["reason"] else "")
        held = " ".join(filter(None, [row["opencti_type"], (row["opencti_name"] or "").replace(stamp, "")]))
        if held and row["opencti_aliases"]:
            held += " (aliases " + ", ".join(a.replace(stamp, "") for a in row["opencti_aliases"]) + ")"
        lines.append(f"| {cell(row['case'])} | {cell(row['type'])} {cell(name)} | {cell(said)} "
                     f"| {cell(row['import'])} | {cell(held)} |")
    preview, export, bounds = report["preview"], report["export"], report["bounds"]
    lines += [
        "", f"Objects created: {report['created']}. Renamed: {cell(report['renamed'])}. "
            f"Gone: {cell(report['gone'])}. Refused by the import: {cell(export['refused'])}.", "",
        "| Reading | Requests | Seconds | new / joins / ambiguous / unverified |", "|---|---:|---:|---|"]

    def counted(label: str, part: dict) -> str:
        c = part["counts"]
        return (f"| {cell(label)} | {part['requests']} | {part['seconds']} | {c['new']} / {c['joins']} / "
                f"{c['ambiguous']} / {c['unverified']} |")

    lines.append(counted(f"the cases ({preview['names']} names)", preview))
    lines.append(counted(f"{bounds['names']} names (at most {bounds['max_requests']} requests, "
                         f"{bounds['max_seconds']} s)", bounds))
    lines += [counted(f"{part['cause']}: \"{part['reason']}\"", part) for part in report["unreadable"]]
    lines.append(f"| the export | {export['requests']} | {export['seconds']} | — |")
    if report["failures"]:
        lines += ["", "## Failed", "", *(f"- {cell(line)}" for line in report["failures"])]
    return "\n".join(lines) + "\n"


def revision() -> str:
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True).stdout.strip()
    head = git("rev-parse", "HEAD")
    if not head:
        return "unknown"
    return head + (" (modified)" if git("status", "--porcelain", "--untracked-files=no") else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--url", default="http://127.0.0.1:4000")
    parser.add_argument("--token-file", type=Path, required=True, help="the admin token alone, chmod 600")
    parser.add_argument("--image-digest", help="opencti/platform's digest, for the report")
    parser.add_argument("--revision", help="CTIParsor's commit, when git cannot be read here")
    parser.add_argument("--out", type=Path, help="default: output/opencti-preview/<UTC time>")
    args = parser.parse_args(argv)
    database = (os.getenv("CTIPARSOR_TEST_DATABASE_URL") or "").strip()
    if not re.fullmatch(r"http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/?", args.url):
        print("check_opencti_preview: a throwaway OpenCTI on loopback only", file=sys.stderr)
        return 2
    if not database:
        print("check_opencti_preview: set CTIPARSOR_TEST_DATABASE_URL (a disposable PostgreSQL)", file=sys.stderr)
        return 2
    os.environ.update(OPENCTI_TOKEN_FILE=str(args.token_file), OPENCTI_DEV_ALLOWLIST="127.0.0.1,localhost,[::1]",
                      OPENCTI_RETRY_BACKOFF_S="0", AUTH_MODE="off", PYTHON_DOTENV_DISABLED="1")
    stamp = uuid4().hex[:8]
    try:
        with tempfile.TemporaryDirectory() as state:
            os.environ["CTIPARSOR_STATE_DIR"] = state
            from api.opencti_client import read_token
            with disposable_schema(database) as db:
                report = run(args.url, read_token(), db, stamp)
    except Exception as exc:
        print(f"check_opencti_preview: the run could not finish: {type(exc).__name__}: {str(exc)[:400]}",
              file=sys.stderr)
        return 2
    report |= {"image_digest": args.image_digest, "revision": args.revision or revision(),
               "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "script_sha256": sha256(Path(__file__).read_bytes()).hexdigest()}
    out = args.out or ROOT / "output" / "opencti-preview" / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    text = markdown(report)
    (out / "report.md").write_text(text, encoding="utf-8")
    print(text)
    print(f"report: {out}")
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
