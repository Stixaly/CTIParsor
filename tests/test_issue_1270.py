"""Issue #1270 (P2): two baseline-enrichment defects (ADR-0090 invariants I2/I4).

1. `pipeline/baseline_stix.py::_remap_target` returned only the *first* kept
   Indicator of an entry.  With a compound Indicator listed before the exact
   one, an exact CTIParsor Indicator never matched (the `_same_indicator` guard
   in `merge_baseline` rejected the first candidate and nothing tried the
   second), so a duplicate exact Indicator shipped (3 Indicators instead of 2).
2. `api/worker.py`'s second `stamp_export_props` pass (the validation verdict,
   after Stage 5) omitted `ledger=`, unlike pass 1 and unlike
   `api/routes/jobs.py`: a Report kept from the baseline (ledger origin
   `baseline`) was mutated with `x_ctiparsor_export_mode` /
   `x_ctiparsor_validation`, though it must ship as received (invariant I2).

The remap tests are pure pipeline; the worker test runs the real
`re_run_final_stages` on the job store (`temp_db`), Stage 5 standing in, as in
tests/test_baseline_e2e.py.
"""
from __future__ import annotations

import json

import pytest
import stix2

import api.worker as worker
from api.baseline_store import intake_json
from api.paths import uploads_dir
from pipeline import baseline_stix as bs
from pipeline import bundle_export
from pipeline.stage5_validation import VALIDATED, ValidationResult
from tests.test_stage4_reference import _stage4_defaults

IP = "185.220.101.4"                     # global, so not held back as benign
EXACT_PATTERN = f"[ipv4-addr:value = '{IP}']"
COMPOUND_PATTERN = f"[ipv4-addr:value = '{IP}' AND network-traffic:dst_port = 443]"

SCO = "ipv4-addr--11111111-1111-4111-8111-111111111111"
COMPOUND = "indicator--22222222-2222-4222-8222-222222222222"
EXACT = "indicator--33333333-3333-4333-8333-333333333333"
REL1 = "relationship--66666666-6666-4666-8666-666666666666"
REL2 = "relationship--77777777-7777-4777-8777-777777777777"
R1 = "report--44444444-4444-4444-8444-444444444444"      # the scope report, re-issued
R2 = "report--55555555-5555-4555-8555-555555555555"      # kept as received (origin "baseline")


def _build_baseline(*indicator_specs: tuple[str, str], reports: bool = False,
                    excluded: frozenset[str] = frozenset()) -> tuple[bs.BaselineBuild, bytes]:
    """A baseline bundle: the SCO, the (id, pattern) Indicators in the given
    order (each based-on the SCO, so they share its entry), and optionally the
    two Reports — R1 lists R2, so the intake's scope from R1 holds both."""
    objects: list = [stix2.IPv4Address(value=IP, id=SCO)]
    rels = [REL1, REL2]
    for i, (iid, pattern) in enumerate(indicator_specs):
        objects.append(stix2.Indicator(name=f"baseline ind {i}", pattern_type="stix", id=iid, pattern=pattern))
        objects.append(stix2.Relationship(source_ref=iid, relationship_type="based-on",
                                         target_ref=SCO, id=rels[i]))
    if reports:
        r2 = stix2.Report(name="Secondary report", published="2026-01-02T00:00:00.000Z", id=R2, object_refs=[SCO])
        r1 = stix2.Report(name="Scope report", published="2026-01-01T00:00:00.000Z", id=R1,
                          object_refs=[o.id for o in objects] + [R2])
        objects += [r1, r2]
    raw = stix2.Bundle(objects=objects, allow_custom=True).serialize().encode()
    index, intake, parsed = bs.intake(raw, report_id=R1 if reports else None, validate=False)
    assert index is not None
    build = bs.BaselineBuild(index=index, objects={o["id"]: o for o in parsed["objects"]}, excluded=excluded)
    return build, raw


def _ctiparsor_exact_indicator() -> stix2.Indicator:
    return stix2.Indicator(name="Indicator: 185.220.101.4", pattern_type="stix", pattern=EXACT_PATTERN)


# ── 1. _remap_target covers every kept Indicator, not only the first ───────

def test_the_exact_indicator_is_remapped_to_the_exact_one_beside_a_compound_issue_1270():
    """The entry holds [compound, exact]: CTIParsor's exact Indicator must become
    the baseline's exact one, not ship as a third (duplicate) Indicator."""
    build, _ = _build_baseline((COMPOUND, COMPOUND_PATTERN), (EXACT, EXACT_PATTERN))
    new = _ctiparsor_exact_indicator()
    objects = [new]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {new.id: EXACT}
    shipped = sorted(o.id for o in objects if o.type == "indicator")
    assert shipped == sorted([COMPOUND, EXACT])          # 2 Indicators, not 3


def test_the_exact_indicator_first_still_remaps_issue_1270():
    """Order [exact, compound]: same remap — the choice is by pattern, not position."""
    build, _ = _build_baseline((EXACT, EXACT_PATTERN), (COMPOUND, COMPOUND_PATTERN))
    new = _ctiparsor_exact_indicator()
    objects = [new]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {new.id: EXACT}
    assert sorted(o.id for o in objects if o.type == "indicator") == sorted([COMPOUND, EXACT])


def test_no_kept_indicator_matches_means_no_remap_issue_1270():
    """#484 stands: with only the compound Indicator kept, an exact CTIParsor
    Indicator does not merge — both ship."""
    build, _ = _build_baseline((COMPOUND, COMPOUND_PATTERN))
    new = _ctiparsor_exact_indicator()
    objects = [new]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {}
    assert new.id in [o.id for o in objects]


def test_a_compound_indicator_never_remaps_even_beside_the_same_compound_issue_1270():
    """#484 locked: `_same_indicator` wants a single comparison on both sides, so
    a compound CTIParsor Indicator ships beside the baseline's compound one — the
    new selection must not loosen that."""
    build, _ = _build_baseline((COMPOUND, COMPOUND_PATTERN), (EXACT, EXACT_PATTERN))
    new = stix2.Indicator(name="compound new", pattern_type="stix", pattern=COMPOUND_PATTERN)
    objects = [new]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {}
    assert new.id in [o.id for o in objects]


def test_a_rejected_compound_indicator_leaves_the_exact_one_to_remap_to_issue_1270():
    """The `i in kept` filter still applies: the analyst rejected the compound
    Indicator, the exact one is kept and is the remap target."""
    build, _ = _build_baseline((COMPOUND, COMPOUND_PATTERN), (EXACT, EXACT_PATTERN),
                               excluded=frozenset({COMPOUND}))
    new = _ctiparsor_exact_indicator()
    objects = [new]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {new.id: EXACT}


# ── 2. stamp_export_props with the ledger (both worker passes) ──────────────

def test_both_stamp_passes_with_the_ledger_leave_a_baseline_report_as_received_issue_1270():
    """The doc the worker stamps: r1 re-issued (origin `baseline_report_upsert`),
    r2 kept from the baseline (origin `baseline`).  Pass 1 (mode, summary, status)
    and pass 2 (verdict) both carry the ledger, so r2 ships as received (I2)."""
    doc = {"objects": [{"type": "report", "id": R1}, {"type": "report", "id": R2}]}
    ledger = {"objects": {R1: {"origin": "baseline_report_upsert"}, R2: {"origin": "baseline"}}}

    bundle_export.stamp_export_props(doc, mode="all", summary={"kept": 1}, status_map={}, ledger=ledger)
    bundle_export.stamp_export_props(doc, mode="all", verdict="validated", ledger=ledger)

    r1, r2 = doc["objects"]
    assert r1[bundle_export.PROP_EXPORT_MODE] == "all"
    assert r1[bundle_export.PROP_VALIDATION] == "validated"
    assert bundle_export.PROP_EXPORT_MODE not in r2
    assert bundle_export.PROP_VALIDATION not in r2


# ── 3. End to end: the worker's finalize on the job store ───────────────────

@pytest.fixture()
def stage4_pinned():
    with _stage4_defaults():
        yield


def _job(db, job_id: str = "j1270") -> str:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute("INSERT INTO jobs (id, original_filename, status, pipeline_mode, report_text, created_at, "
                     "updated_at) VALUES (?,?,?,?,?,?,?)",
                     (job_id, "note.txt", "reviewing", "enrich",
                      f"Host {IP} beacons to port 443.", ts, ts))
        conn.commit()
    return job_id


def _store_baseline(db, job_id: str, raw: bytes, index: bs.BaselineIndex, intake) -> None:
    ts = db.now_iso()
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO job_baselines (job_id, sha256, size_bytes, report_id, bundle_json, index_json, "
            "intake_json, validated, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (job_id, intake.sha256, len(raw), R1, raw.decode("utf-8"), index.to_json(),
             intake_json(intake), 1, ts, ts))
        conn.commit()


def _entity(db, job_id: str, value: str, etype: str, *, bid: str) -> None:
    with db.get_conn() as conn:
        conn.execute("INSERT INTO entities (id, job_id, value, entity_type, accepted, source, enrichment_status, "
                     "baseline_stix_id) VALUES (?,?,?,?,?,?,?,?)",
                     (f"{job_id}-{etype}-{value}", job_id, value, etype, 1, "llm", "matched", bid))
        conn.commit()


def test_worker_finalize_remaps_the_duplicate_and_leaves_the_kept_baseline_report_alone_issue_1270(
        temp_db, monkeypatch, stage4_pinned):
    """One enrich finalize over a baseline of [SCO, compound, exact, 2 Reports]:
    the document's exact Indicator remaps onto the baseline's exact one (2
    Indicators ship), and the secondary baseline Report r2 keeps no export
    property after the pass-2 stamp (the re-issued r1 does)."""
    uploads_dir().mkdir(parents=True)          # under tmp_path (conftest)
    build, raw = _build_baseline((COMPOUND, COMPOUND_PATTERN), (EXACT, EXACT_PATTERN), reports=True)
    index, intake, _ = bs.intake(raw, report_id=R1, validate=False)
    assert index is not None
    _job(temp_db)
    _store_baseline(temp_db, "j1270", raw, index, intake)
    _entity(temp_db, "j1270", IP, "ipv4", bid=SCO)
    monkeypatch.setattr("pipeline.stage5_validation.validate_bundle",
                        lambda text: ValidationResult(VALIDATED, []))

    out = worker.re_run_final_stages("j1270", quick=True)

    doc = json.loads(out)
    by_id = {o["id"]: o for o in doc["objects"]}
    indicators = sorted(o["id"] for o in doc["objects"] if o["type"] == "indicator")
    assert indicators == sorted([COMPOUND, EXACT])            # the duplicate is remapped, not shipped
    assert R2 in by_id                                        # the secondary Report ships as received
    assert bundle_export.PROP_EXPORT_MODE not in by_id[R2]    # pass 2 carried the ledger (I2)
    assert bundle_export.PROP_VALIDATION not in by_id[R2]
    assert by_id[R1][bundle_export.PROP_EXPORT_MODE] == "all"
    assert by_id[R1][bundle_export.PROP_VALIDATION] == "validated"
