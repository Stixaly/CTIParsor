"""A rebuild keeps the ids and dates of what did not change (#1848, ADR-0066 amendment).

Unit tests of pipeline/bundle_continuity.py on JSON dicts, then the finalize against
the database (`temp_db`): two builds of unchanged rows keep what they had, and a
change keeps what did not change.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import api.worker as worker
from api.baseline_store import intake_json
from api.paths import output_dir, uploads_dir
from pipeline import baseline_stix
from pipeline import bundle_continuity as continuity
from pipeline.stage5_validation import VALIDATED, ValidationResult

BASELINES = Path(__file__).parent / "fixtures" / "baselines"
RAW = (BASELINES / "opencti_report.json").read_bytes()
INTRUSION_SET = "intrusion-set--4f4f0eaf-960c-43f3-9319-4fb9a8d3ae7c"
WELLMESS = "malware--ce12e6b1-5ad7-4fc6-a2ed-2a3ca268a445"
REL_MATCHED = "relationship--fa5f98bc-0a81-4516-a4d7-cdf4bb46be3f"
REPORT_ID = "report--8bfd99f1-1304-415f-9ea8-597445d831da"

WHEN = "2026-01-01T00:00:00.000Z"
NOW = "2027-01-02T10:00:00.000Z"
A, B = "intrusion-set--a", "malware--b"


# ── Unit: the functions on JSON dicts ────────────────────────────────────────

def _obj(oid: str, otype: str, **props) -> dict:
    return {"type": otype, "id": oid, "created": WHEN, "modified": WHEN, **props}


def _rel(oid: str, source: str = A, target: str = B, **props) -> dict:
    return _obj(oid, "relationship", relationship_type="uses", source_ref=source, target_ref=target, **props)


def _doc(*objects: dict) -> dict:
    return {"type": "bundle", "id": "bundle--0", "objects": list(objects)}


def _ledger(objects: dict | None = None, **extra) -> dict:
    return {"objects": objects or {}, **extra}


def _ids(doc: dict) -> list[str]:
    return [o["id"] for o in doc["objects"]]


def test_the_id_of_a_rejected_imported_relationship_goes_to_no_other_one():
    # The analyst's own relationship was rejected; a relationship of the report with the same ends is not it.
    prev = _doc(_rel("relationship--imported"))
    doc = _doc(_rel("relationship--new"))

    continuity.keep_identity(doc, None, prev, _ledger({"relationship--imported": {"origin": "baseline"}}),
                             untouched=frozenset())

    assert _ids(doc) == ["relationship--new"]


def test_a_previous_modified_older_than_the_created_kept_is_not_put_back():
    prev = _doc(_rel("relationship--r", created="2026-06-01T00:00:00.000Z"))        # `modified` is WHEN, before it
    doc = _doc(_rel("relationship--r", created="2026-06-01T00:00:00.000Z", modified=NOW))

    continuity.keep_unchanged(doc, prev, untouched=frozenset())

    assert doc["objects"][0]["modified"] == NOW


def test_thousands_of_duplicates_are_compared_once_each(monkeypatch):
    calls = []
    real = continuity._fingerprint
    monkeypatch.setattr(continuity, "_fingerprint", lambda *a: calls.append(1) or real(*a))
    prev = _doc(*(_rel(f"relationship--p{i}", description=str(i)) for i in range(300)))
    doc = _doc(*(_rel(f"relationship--n{i}", description=str(299 - i)) for i in range(300)))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == [f"relationship--p{299 - i}" for i in range(300)]
    assert len(calls) == 600


def test_the_dates_of_an_old_row_have_the_same_ids_on_each_read():
    from pipeline.temporal import legacy_assertions

    first, again = (legacy_assertions("2022-04-08T00:00:00+00:00", "2022-04-08T00:00:00+00:00") for _ in range(2))

    assert [a.id for a in first] == [a.id for a in again]
    assert first[0].id != first[1].id          # the start and the end are two assertions


def test_a_process_takes_the_previous_id_when_it_is_the_only_one_that_says_the_same():
    prev = _doc(_obj("process--old", "process", pid=7, command_line="cmd"))
    doc = _doc(_obj("process--new", "process", pid=7, command_line="cmd"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["process--old"]


def test_processes_that_match_twice_keep_their_new_ids():
    prev = _doc(_obj("process--o1", "process", pid=7), _obj("process--o2", "process", pid=7))
    doc = _doc(_obj("process--n", "process", pid=7))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["process--n"]


def test_a_relationship_takes_the_previous_id_by_its_triple():
    prev = _doc(_obj("malware--m", "malware", name="M"), _rel("relationship--old", target="malware--m"))
    doc = _doc(_obj("malware--m", "malware", name="M"), _rel("relationship--new", target="malware--m"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["malware--m", "relationship--old"]


def test_duplicate_triples_pair_the_ones_that_say_the_same_first():
    prev = _doc(_rel("relationship--p1", description="first"), _rel("relationship--p2", description="second"))
    doc = _doc(_rel("relationship--n1", description="second"), _rel("relationship--n2", description="first"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["relationship--p2", "relationship--p1"]


def test_duplicate_triples_pair_the_last_one_left_on_each_side():
    prev = _doc(_rel("relationship--p1", description="a"), _rel("relationship--p2", description="b"))
    doc = _doc(_rel("relationship--n1", description="a"), _rel("relationship--n2", description="c"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["relationship--p1", "relationship--p2"]


def test_duplicate_triples_that_differ_keep_their_new_ids():
    prev = _doc(_rel("relationship--p1", description="a"), _rel("relationship--p2", description="b"))
    doc = _doc(_rel("relationship--n1", description="c"), _rel("relationship--n2", description="d"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["relationship--n1", "relationship--n2"]


def test_an_id_both_bundles_hold_is_matched_with_itself_and_its_previous_id_is_not_given_twice():
    prev = _doc(_rel("relationship--same"), _rel("relationship--old"))
    doc = _doc(_rel("relationship--same"), _rel("relationship--new"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())

    assert _ids(doc) == ["relationship--same", "relationship--old"]


def test_the_report_takes_the_previous_report_id_when_each_side_has_one():
    prev = _doc(_obj("report--old", "report", name="R"))
    doc = _doc(_obj("report--new", "report", name="R", object_refs=[]))
    new_ledger = _ledger({"report--new": {"origin": "report"}})
    old_ledger = _ledger({"report--old": {"origin": "report"}})

    continuity.keep_identity(doc, new_ledger, prev, old_ledger, untouched=frozenset())

    assert _ids(doc) == ["report--old"]
    assert list(new_ledger["objects"]) == ["report--old"]


def test_the_report_keeps_its_id_when_a_side_has_two_reports_or_a_baseline_report():
    prev = _doc(_obj("report--old", "report", name="R"), _obj("report--old2", "report", name="S"))
    doc = _doc(_obj("report--new", "report", name="R"))
    new_ledger = _ledger({"report--new": {"origin": "report"}})
    old_ledger = _ledger({"report--old": {"origin": "report"}, "report--old2": {"origin": "report"}})

    continuity.keep_identity(doc, new_ledger, prev, old_ledger, untouched=frozenset())
    assert _ids(doc) == ["report--new"]

    prev = _doc(_obj("report--old", "report", name="R"))
    doc = _doc(_obj("report--new", "report", name="R"))
    old_ledger = _ledger({"report--old": {"origin": "baseline_report_upsert"}})
    continuity.keep_identity(doc, new_ledger, prev, old_ledger, untouched=frozenset())
    assert _ids(doc) == ["report--new"]


def test_a_new_id_is_renamed_in_every_reference_and_in_the_ledger():
    prev = _doc(_rel("relationship--old"))
    doc = _doc(
        _obj("report--r", "report", name="R", object_refs=["relationship--new", A]),
        _rel("relationship--new"),
        _rel("relationship--later", source="relationship--new", target=B,
             x_inferred_from=["relationship--new"], extensions={"x": {"ref": "relationship--new"}}),
    )
    ledger = _ledger({"relationship--new": {"origin": "entity"}, "report--r": {"origin": "report"}},
                     entities=[{"stix_id": "relationship--new", "value": "relationship--new"}])

    continuity.keep_identity(doc, ledger, prev, None, untouched=frozenset())

    text = json.dumps(doc)
    assert "relationship--new" not in text and "relationship--old" in text
    assert "relationship--new" not in json.dumps(ledger) and "relationship--old" in json.dumps(ledger)
    assert list(ledger["objects"]) == ["relationship--old", "report--r"]
    assert doc["objects"][0]["object_refs"] == ["relationship--old", A]          # order unchanged
    assert doc["objects"][2]["x_inferred_from"] == ["relationship--old"]
    assert doc["objects"][2]["extensions"] == {"x": {"ref": "relationship--old"}}


def test_objects_are_compared_with_the_stamps_they_carry_at_the_same_point():
    """keep_identity sees the bundle after the export stamp: a stored object with a stamp pairs only
    with a new object carrying the same stamp (the worker runs it after stamp_export_props)."""
    prev = _doc(_obj("process--old", "process", pid=7, x_ctiparsor_review_status="human"))
    unstamped = _doc(_obj("process--new", "process", pid=7))
    stamped = _doc(_obj("process--new", "process", pid=7, x_ctiparsor_review_status="human"))

    continuity.keep_identity(unstamped, None, prev, None, untouched=frozenset())
    assert _ids(unstamped) == ["process--new"]

    continuity.keep_identity(stamped, None, prev, None, untouched=frozenset())
    assert _ids(stamped) == ["process--old"]


def test_untouched_objects_keep_their_ids_on_both_sides():
    prev = _doc(_rel("relationship--old"))
    doc = _doc(_rel("relationship--new"))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset({"relationship--new"}))
    assert _ids(doc) == ["relationship--new"]

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset({"relationship--old"}))
    assert _ids(doc) == ["relationship--new"]


def test_created_is_the_previous_one_when_it_is_not_later_than_the_new_modified():
    prev = _doc(_obj("malware--m", "malware", name="M", created="2025-12-01T00:00:00.000Z"))
    doc = _doc(_obj("malware--m", "malware", name="M", created=NOW, modified=NOW))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())
    assert doc["objects"][0]["created"] == "2025-12-01T00:00:00.000Z"

    prev = _doc(_obj("malware--m", "malware", name="M", created="2027-06-01T00:00:00.000Z"))
    doc = _doc(_obj("malware--m", "malware", name="M", created=NOW, modified=NOW))
    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())
    assert doc["objects"][0]["created"] == NOW


@pytest.mark.parametrize(("old_basis", "new_basis", "kept"), [
    ("build_time", "build_time", True),
    ("report_published", "build_time", False),
    ("build_time", "report_published", False),
])
def test_a_published_date_is_kept_only_when_both_ledgers_say_build_time(old_basis, new_basis, kept):
    prev = _doc(_obj("report--r", "report", name="R", published=WHEN))
    doc = _doc(_obj("report--r", "report", name="R", published=NOW))
    new_ledger = _ledger({"report--r": {"origin": "report", "published_basis": new_basis}})
    old_ledger = _ledger({"report--r": {"origin": "report", "published_basis": old_basis}})

    continuity.keep_identity(doc, new_ledger, prev, old_ledger, untouched=frozenset())

    assert doc["objects"][0]["published"] == (WHEN if kept else NOW)


@pytest.mark.parametrize(("old_basis", "new_basis", "kept"), [
    ("build_time", "build_time", True),
    ("report_published", "build_time", False),
])
def test_an_indicator_valid_from_is_kept_only_when_both_ledgers_say_build_time(old_basis, new_basis, kept):
    prev = _doc(_obj("indicator--i", "indicator", valid_from=WHEN, pattern="[ipv4-addr:value = '1.2.3.4']"))
    doc = _doc(_obj("indicator--i", "indicator", valid_from=NOW, pattern="[ipv4-addr:value = '1.2.3.4']"))
    new_ledger = _ledger({"indicator--i": {"origin": "ioc_indicator", "valid_from_basis": new_basis}})
    old_ledger = _ledger({"indicator--i": {"origin": "ioc_indicator", "valid_from_basis": old_basis}})

    continuity.keep_identity(doc, new_ledger, prev, old_ledger, untouched=frozenset())

    assert doc["objects"][0]["valid_from"] == (WHEN if kept else NOW)


def test_keep_unchanged_puts_back_the_modified_of_an_object_that_says_the_same():
    prev = _doc(_obj("malware--a", "malware", name="A", modified=WHEN,
                     x_ctiparsor_enrichment={"built_at": WHEN, "counts": 1}))
    doc = _doc(_obj("malware--a", "malware", name="A", modified=NOW,
                    x_ctiparsor_enrichment={"built_at": NOW, "counts": 1}))

    continuity.keep_unchanged(doc, prev, untouched=frozenset())

    assert doc["objects"][0]["modified"] == WHEN
    assert doc["objects"][0]["x_ctiparsor_enrichment"] == {"built_at": WHEN, "counts": 1}


def test_keep_unchanged_keeps_the_new_modified_of_a_changed_object_or_verdict():
    prev = _doc(_obj("report--r", "report", name="R", x_ctiparsor_validation="validated"),
                _obj("malware--a", "malware", name="A"))
    doc = _doc(_obj("report--r", "report", name="R", modified=NOW, x_ctiparsor_validation="invalid"),
               _obj("malware--a", "malware", name="B", modified=NOW))

    continuity.keep_unchanged(doc, prev, untouched=frozenset())

    assert [o["modified"] for o in doc["objects"]] == [NOW, NOW]


def test_keep_unchanged_skips_untouched_objects():
    prev = _doc(_obj("malware--a", "malware", name="A"))
    doc = _doc(_obj("malware--a", "malware", name="A", modified=NOW))

    continuity.keep_unchanged(doc, prev, untouched=frozenset({"malware--a"}))

    assert doc["objects"][0]["modified"] == NOW


def test_an_object_the_new_bundle_lacks_does_not_come_back():
    prev = _doc(_rel("relationship--rejected", description="the analyst said no"), _obj("malware--m", "malware"))
    doc = _doc(_obj("malware--m", "malware", modified=NOW))

    continuity.keep_identity(doc, None, prev, None, untouched=frozenset())
    continuity.keep_unchanged(doc, prev, untouched=frozenset())

    assert _ids(doc) == ["malware--m"]
    assert doc["objects"][0]["modified"] == WHEN


@pytest.mark.parametrize("previous", [None, "not a bundle", 3, [1, 2], {"objects": "x"},
                                      {"objects": [None, "s", {"type": "malware"}]}])
def test_a_damaged_previous_bundle_changes_nothing(previous):
    doc = _doc(_rel("relationship--n"), _obj("malware--m", "malware", name="M", modified=NOW))
    before = copy.deepcopy(doc)
    ledger = _ledger({"relationship--n": {"origin": "entity"}})

    continuity.keep_identity(doc, ledger, previous, previous, untouched=frozenset())
    continuity.keep_unchanged(doc, previous, untouched=frozenset())

    assert doc == before
    assert ledger == _ledger({"relationship--n": {"origin": "entity"}})


@pytest.mark.parametrize("previous_ledger", [None, "x", [], {"objects": []}, {"objects": {1: {}, "m": 3}}])
def test_a_damaged_previous_ledger_keeps_the_ids_but_no_build_time(previous_ledger):
    prev = _doc(_obj("report--r", "report", name="R", published=WHEN))
    doc = _doc(_obj("report--r", "report", name="R", published=NOW))
    new_ledger = _ledger({"report--r": {"origin": "report", "published_basis": "build_time"}})

    continuity.keep_identity(doc, new_ledger, prev, previous_ledger, untouched=frozenset())

    assert doc["objects"][0]["published"] == NOW
    assert doc["objects"][0]["created"] == WHEN


# ── The finalize: the database ───────────────────────────────────────────────

REPORT_TEXT = "APT29 used SUNBURST and WellMess."
DATED_TEXT = "Published 2026-03-04\nAPT29 used SUNBURST and WellMess."


@pytest.fixture()
def db(temp_db):
    uploads_dir().mkdir(parents=True)
    output_dir().mkdir(parents=True)
    return temp_db


def _job(db, job_id: str = "j1848", *, report_text: str = REPORT_TEXT, pipeline_mode: str = "full") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (job_id, "APT report.txt", "reviewing", pipeline_mode, report_text, ts, ts),
        )
        conn.commit()
    return job_id


def _entity(db, job_id, value, etype, *, accepted=1, origin=None, held_reason=None, source="llm"):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO entities (id, job_id, value, entity_type, accepted, decision_origin, held_reason, source, "
            "confidence) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"{job_id}-{etype}-{value}", job_id, value, etype, accepted, origin, held_reason, source, 0.95),
        )
        conn.commit()


def _relation(db, job_id, src, verb, tgt, *, accepted, origin=None, held_reason=None):
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted, "
            "decision_origin, held_reason) VALUES (?,?,?,?,?,?,?,?)",
            (f"{job_id}-{src}-{verb}-{tgt}", job_id, src, verb, tgt, accepted, origin, held_reason),
        )
        conn.commit()


def _rows(db, job_id):
    _entity(db, job_id, "APT29", "threat_actor", accepted=1, origin="human")
    _entity(db, job_id, "SUNBURST", "malware", accepted=1, origin="auto_policy")
    _entity(db, job_id, "WellMess", "malware", accepted=None)
    _entity(db, job_id, "203.0.113.9", "ipv4", accepted=1, origin="human", source="ioc")
    _relation(db, job_id, "APT29", "uses", "SUNBURST", accepted=1, origin="default")
    _relation(db, job_id, "APT29", "uses", "WellMess", accepted=None)


def _stage5_validated(monkeypatch):
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle",
                        lambda text, **kw: ValidationResult(VALIDATED))


def _objects(bundle_json: str) -> list[dict]:
    return json.loads(bundle_json)["objects"]


def _names(objects: list[dict]) -> dict[str, str]:
    return {o["id"]: o.get("name") or o.get("value") or "" for o in objects}


def _rel_ids(bundle_json: str) -> dict[tuple[str, str, str], dict]:
    """Each relationship by (source name, type, target name)."""
    objects = _objects(bundle_json)
    names = _names(objects)
    return {(names.get(o["source_ref"]), o["relationship_type"], names.get(o["target_ref"])): o
            for o in objects if o["type"] == "relationship"}


def _report(bundle_json: str) -> dict:
    return next(o for o in _objects(bundle_json) if o["type"] == "report")


def _keeps(bundle_json: str) -> dict[str, dict]:
    keys = ("created", "modified", "published", "valid_from")
    return {o["id"]: {k: o[k] for k in keys if k in o} for o in _objects(bundle_json)}


def _set_accepted(db, job_id: str, src: str, verb: str, tgt: str, value) -> None:
    with db.get_conn() as conn:
        conn.execute("UPDATE relationships SET accepted=? WHERE job_id=? AND source_value=? "
                     "AND relationship_type=? AND target_value=?", (value, job_id, src, verb, tgt))
        conn.commit()


def _row(db, job_id: str = "j1848") -> dict:
    with db.get_conn() as conn:
        return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


@pytest.mark.parametrize("report_text", [REPORT_TEXT, DATED_TEXT], ids=["no-source-date", "source-date"])
def test_finalize_twice_without_change_keeps_every_id_and_date(db, monkeypatch, report_text):
    _stage5_validated(monkeypatch)
    job = _job(db, report_text=report_text)
    _rows(db, job)

    first = worker.re_run_final_stages(job, quick=True, mode="all")
    second = worker.re_run_final_stages(job, quick=True, mode="all")

    assert len(_objects(first)) > 4
    assert _keeps(second) == _keeps(first)
    ledger_keys = set(json.loads(_row(db, job)["bundle_ledger_json"])["objects"])
    assert ledger_keys <= set(_keeps(second))


def test_rejecting_a_relationship_removes_only_it(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _rows(db, job)
    before = worker.re_run_final_stages(job, quick=True, mode="all")
    _set_accepted(db, job, "APT29", "uses", "SUNBURST", 0)

    after = worker.re_run_final_stages(job, quick=True, mode="all")

    rels_before, rels_after = _rel_ids(before), _rel_ids(after)
    assert ("APT29", "uses", "SUNBURST") in rels_before
    assert ("APT29", "uses", "SUNBURST") not in rels_after
    assert set(rels_after) == set(rels_before) - {("APT29", "uses", "SUNBURST")}
    for key, obj in rels_after.items():
        old = rels_before[key]
        assert (obj["id"], obj["created"], obj["modified"]) == (old["id"], old["created"], old["modified"]), key
    report_before, report_after = _report(before), _report(after)
    assert (report_after["id"], report_after["created"]) == (report_before["id"], report_before["created"])
    assert report_after["modified"] != report_before["modified"]
    assert report_after["object_refs"] != report_before["object_refs"]


def test_the_reviewed_only_export_has_the_same_relationship_ids(db, monkeypatch):
    _stage5_validated(monkeypatch)
    job = _job(db)
    _rows(db, job)
    stored = worker.re_run_final_stages(job, quick=True, mode="all")

    reviewed = worker.build_export_bundle(job, "reviewed_only")

    all_rels, reviewed_rels = _rel_ids(stored), _rel_ids(reviewed["bundle_json"])
    assert ("APT29", "uses", "SUNBURST") in reviewed_rels
    assert ("APT29", "uses", "WellMess") not in reviewed_rels          # pending: not in reviewed_only
    for key in reviewed_rels:
        assert reviewed_rels[key]["id"] == all_rels[key]["id"], key


def test_an_enrich_job_keeps_the_received_ids_and_its_ids_on_a_second_finalize(db, monkeypatch):
    _stage5_validated(monkeypatch)
    _job(db, pipeline_mode="enrich", report_text="APT29 used WellMess.")
    index, intake, _ = baseline_stix.intake(RAW, validate=False)
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO job_baselines (job_id, sha256, size_bytes, report_id, bundle_json, index_json, "
            "intake_json, validated, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("j1848", intake.sha256, len(RAW), intake.scope_report_id, RAW.decode("utf-8"), index.to_json(),
             intake_json(intake), 1, ts, ts))
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status, "
                     "baseline_stix_id) VALUES (?,?,?,?,?,?,?,?)",
                     ("e-apt", "j1848", "APT29", "threat_actor", 1, "llm", "matched", INTRUSION_SET))
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status, "
                     "baseline_stix_id) VALUES (?,?,?,?,?,?,?,?)",
                     ("e-wm", "j1848", "WellMess", "malware", 1, "llm", "baseline_in_text", WELLMESS))
        conn.execute("INSERT INTO relationships (id, job_id, source_value, relationship_type, target_value, accepted, "
                     "enrichment_status, baseline_stix_id) VALUES (?,?,?,?,?,?,?,?)",
                     ("r-matched", "j1848", "APT29", "uses", "WellMess", 1, "matched", REL_MATCHED))
        conn.commit()

    first = worker.re_run_final_stages("j1848", quick=True, mode="all")
    second = worker.re_run_final_stages("j1848", quick=True, mode="all")

    # The re-issued baseline Report is untouched (written as received): its `modified` is the build's stamp.
    received = {INTRUSION_SET, WELLMESS, REL_MATCHED}
    assert received <= set(_keeps(first))
    assert set(_keeps(second)) == set(_keeps(first))
    assert {i: {k: v for k, v in d.items() if k != "modified"} for i, d in _keeps(second).items()} == \
        {i: {k: v for k, v in d.items() if k != "modified"} for i, d in _keeps(first).items()}
    assert all(_keeps(second)[i] == _keeps(first)[i] for i in _keeps(first) if i != REPORT_ID)


def _triples(bundle_json: str) -> list[tuple[tuple[str, str, str], str]]:
    """Every relationship as ((source name, type, target name), id), duplicates kept."""
    objects = _objects(bundle_json)
    names = _names(objects)
    return sorted(((names.get(o["source_ref"]), o["relationship_type"], names.get(o["target_ref"])), o["id"])
                  for o in objects if o["type"] == "relationship")


def test_a_process_keeps_its_id_on_a_second_finalize_and_in_the_reviewed_export(db, monkeypatch):
    """A process is paired by what it says (its fingerprint), so the stamps the stored bundle carries
    must be on the new one too: Stage 4 merges the rows of one triple, so this is the integration case."""
    _stage5_validated(monkeypatch)
    job = _job(db)
    _rows(db, job)
    _entity(db, job, "whoami /all", "command_line", accepted=1, origin="human")

    first = worker.re_run_final_stages(job, quick=True, mode="all")
    second = worker.re_run_final_stages(job, quick=True, mode="all")

    processes = [o["id"] for o in _objects(first) if o["type"] == "process"]
    assert processes, "the bundle holds no process"
    assert [o["id"] for o in _objects(second) if o["type"] == "process"] == processes
    assert _triples(second) == _triples(first)
    assert _keeps(second) == _keeps(first)

    # The other export mode: an accepted row ships in both, so the process keeps its id there too.
    reviewed = worker.build_export_bundle(job, "reviewed_only")["bundle_json"]
    assert [o["id"] for o in _objects(reviewed) if o["type"] == "process"] == processes
