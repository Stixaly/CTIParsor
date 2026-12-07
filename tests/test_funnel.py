"""The funnel (issue #967, ADR-0109) on fixture records — a run record plus a gold,
no pipeline run, no model: the pertes / bruit tables each layer must produce, the
per-stage volumes, the removal audit, funnel-compare, and the CLI wiring."""
import json
import sys
from types import SimpleNamespace

import pytest

from evaluation import funnel as fn
from pipeline.funnel import aggregate_volumes, audit_removals, stage_of_source, stage_volumes

# ── Fixtures: one run record (inhouse-style, with a ledger) and one gold ──────

def _pred() -> dict:
    return {
        "doc_id": "d1",
        # Real shape of a stored stage report: the counts are nested under "counts",
        # the details (discarded_iocs, dropped_by_3b, ...) are merged flat at the root.
        "stages": [
            {"stage": "2", "status": "ran", "reason": "", "seconds": 0.1,
             "counts": {"entities": 4},
             "discarded_iocs": {"version_number": 1},
             "discarded_ioc_examples": {"version_number": ["3", "2.17.1.0"]}},
            {"stage": "2b", "status": "ran", "reason": "",
             "counts": {"entities": 1, "policy_ordinary_word": 2}},
            {"stage": "2c", "status": "ran", "reason": "", "counts": {"candidates": 3}},
            {"stage": "3", "status": "ran", "counts": {"llm_calls": 2},
             "dropped_by_3b": [{"kind": "name", "reason": "not_in_text", "value": "GhostAPT",
                                "name_type": "threat_actor"}]},
            {"stage": "3d", "status": "ran", "counts": {"ok": 2, "held": 1}},
            {"stage": "3f", "status": "ran", "counts": {"ok": 2, "rejected": 1}},
            {"stage": "3doc", "status": "ran", "counts": {"relationships": 1},
             "dropped_by_3b": [{"kind": "relationship", "reason": "endpoint_not_in_text",
                                "triple": ["A", "uses", "B"]}]},
            {"stage": "4", "status": "ran", "counts": {"objects": 8, "iocs": 3, "with_indicator": 2}},
            {"stage": "4b", "status": "ran", "counts": {"aliases_merged": 1}},
        ],
        "entities": [
            {"type": "malware", "value": "Emotet", "source": "gazetteer"},
            {"type": "threat_actor", "value": "APT29", "source": "llm"},
            {"type": "malware", "value": "GhostMal", "source": "llm"},
            {"type": "tool", "value": "Invented", "source": "llm"},
            {"type": "domain", "value": "evil.com", "source": "ioc"},
            {"type": "domain", "value": "noise.biz", "source": "ioc"},
            {"type": "sha256", "value": "AB" * 32, "source": "ioc"},
        ],
        "ttp_ids": ["T1105", "T1566.001", "T1027"],
        "ttp_candidates": ["T1105", "T1566.001", "T1059"],
        "ttp_review": [{"mitre_id": "T1059.001", "reason": "quote not found"}],
        "relations": [
            {"source": "APT29", "type": "uses", "target": "Emotet"},
            {"source": "APT29", "type": "uses", "target": "GhostMal"},
        ],
        # A claim 3d held is in rel_review only, not in the verified relations.
        "rel_review": [{"source": "APT29", "type": "drops", "target": "X", "reason": "no quote"}],
        "bundle_relations": [
            {"source": "APT29", "type": "uses", "target": "Emotet"},
            {"source": "APT29", "type": "targets", "target": "France", "policy_rule": "r1"},
            {"source": "Emotet", "type": "communicates-with", "target": "evil.com"},
        ],
        "bundle_indicated": [{"type": "domain-name", "value": "evil.com"}],
        "ledger": {
            "version": 1,
            "objects": {},
            "entities": [
                {"value": "Emotet", "entity_type": "malware", "outcome": "emitted", "stix_id": "malware--1"},
                {"value": "GhostMal", "entity_type": "malware", "outcome": "dropped",
                 "reason": "ambiguous_name"},
                {"value": "Ingress Tool Transfer", "entity_type": "ttp", "outcome": "emitted",
                 "mitre_id": "T1105"},
            ],
            "relationships": [
                {"source_value": "APT29", "relationship_type": "drops", "target_value": "X",
                 "outcome": "dropped", "reason": "invalid"},
                {"source_value": "APT29", "relationship_type": "uses", "target_value": "GhostMal",
                 "outcome": "dropped", "reason": "invalid"},
            ],
            "removed": [{"stix_id": "x--1", "kind": "object", "reason": "alias_merge", "replaced_by": "x--2"}],
        },
    }


def _gold() -> dict:
    return {
        "iocs": [
            {"key": ("domain", "evil.com"), "element": "domain evil.com"},
            {"key": ("sha256", "ab" * 32), "element": "sha256 ab…"},
            {"key": ("ipv4", "1.2.3.4"), "element": "ipv4 1.2.3.4"},
            {"key": ("url", "http://site/2.17.1.0"), "element": "url http://site/2.17.1.0"},
        ],
        "entities": [
            {"key": ("malware", "emotet"), "element": "Emotet", "type": "malware", "forms": {"emotet"}},
            {"key": ("threat_actor", "ghostapt"), "element": "GhostAPT", "type": "threat_actor",
             "forms": {"ghostapt"}},
            {"key": ("malware", "ghostmal"), "element": "GhostMal", "type": "malware", "forms": {"ghostmal"}},
            {"key": ("tool", "mimikatz"), "element": "Mimikatz", "type": "tool", "forms": {"mimikatz"}},
            {"key": ("threat_actor", "apt29"), "element": "APT29", "type": "threat_actor",
             "forms": {"apt29", "cozy bear"}},
        ],
        "techniques": [
            {"element": "T1105", "kinds": ["explicit"]},
            {"element": "T1059.001", "kinds": ["explicit"]},
            {"element": "T1566.001", "kinds": ["implicit"]},
            {"element": "T1486", "kinds": ["explicit"]},
            {"element": "T1086", "kinds": ["explicit"]},
        ],
        "relations": [
            {"key": ("apt29", "uses", "emotet"), "element": "APT29 uses Emotet"},
            {"key": ("apt29", "drops", "x"), "element": "APT29 drops X"},
            {"key": ("emotet", "uses", "apt29"), "element": "Emotet uses APT29"},
            {"key": ("apt29", "uses", "ghostmal"), "element": "APT29 uses GhostMal"},
        ],
    }


CANON = {"T1105": "T1105", "T1059.001": "T1059.001", "T1566.001": "T1566.001", "T1566": "T1566",
         "T1486": "T1486", "T1027": "T1027", "T1086": None}.get
ENTITY_TYPES = ["malware", "threat_actor", "tool"]


def _report(pred=None) -> dict:
    return fn.run_funnel("r1", "inhouse", {"d1": pred or _pred()},
                         {"d1": {"layers": _gold(), "entity_types": ENTITY_TYPES}},
                         CANON, {"release": "20.0"})


def _pertes(report, layer) -> dict:
    return {r["element"]: r for r in report["layers"][layer]["pertes"]}


def _bruit(report, layer) -> dict:
    return {r["element"]: r for r in report["layers"][layer]["bruit"]}


# ── Per-layer tables ─────────────────────────────────────────────────────────

def test_funnel_pertes_and_bruit_per_layer():
    report = _report()

    ent = _pertes(report, "entities")
    assert ent["GhostAPT"]["cause"] == fn.CAUSE_FILTERED_3B and ent["GhostAPT"]["last_stage"] == "3b"
    assert ent["GhostMal"]["cause"] == fn.CAUSE_REMOVED_ADR0091
    assert ent["GhostMal"]["last_stage"] == "4" and ent["GhostMal"]["reason"] == "ambiguous_name"
    assert ent["Mimikatz"]["cause"] == fn.CAUSE_NEVER_PROPOSED and ent["Mimikatz"]["last_stage"] is None
    assert "Emotet" not in ent and "APT29" not in ent
    assert ent["GhostMal"]["trace"] == [
        {"stage": "3", "event": "proposé", "source": "llm"},
        {"stage": "4", "event": "dropped", "reason": "ambiguous_name"},
    ]
    bent = _bruit(report, "entities")
    assert set(bent) == {"Invented"}
    assert bent["Invented"]["introduced_by"] == "3" and bent["Invented"]["source"] == "llm"

    ioc = _pertes(report, "iocs")
    assert ioc["ipv4 1.2.3.4"]["cause"] == fn.CAUSE_NEVER_PROPOSED and ioc["ipv4 1.2.3.4"]["last_stage"] == "2"
    assert ioc["url http://site/2.17.1.0"]["cause"] == fn.CAUSE_FILTERED_2
    assert "version_number" in ioc["url http://site/2.17.1.0"]["reason"]
    assert "domain evil.com" not in ioc and "sha256 ab…" not in ioc
    biocs = _bruit(report, "iocs")
    assert set(biocs) == {"domain noise.biz"}
    assert biocs["domain noise.biz"]["barriers"] == ["4 : observable seul (pas d'Indicator)"]

    tech = _pertes(report, "techniques")
    assert tech["T1059.001"]["cause"] == fn.CAUSE_NOT_SELECTED_3F
    assert tech["T1059.001"]["reason"] == "quote not found" and tech["T1059.001"]["last_stage"] == "3f"
    assert tech["T1486"]["cause"] == fn.CAUSE_NEVER_PROPOSED and tech["T1486"]["last_stage"] == "2c"
    assert tech["T1086"]["cause"] == fn.CAUSE_OUT_OF_TAXONOMY
    assert "T1105" not in tech and "T1566" not in tech and "T1566.001" not in tech
    btech = _bruit(report, "techniques")
    assert set(btech) == {"T1027"}
    assert btech["T1027"]["introduced_by"] == "3" and "3f retenu" in btech["T1027"]["barriers"]

    rel = _pertes(report, "relations")
    assert rel["APT29 drops X"]["cause"] == fn.CAUSE_NOT_VERIFIED_3D
    assert rel["APT29 drops X"]["reason"] == "no quote" and rel["APT29 drops X"]["last_stage"] == "3d"
    assert rel["APT29 uses GhostMal"]["cause"] == fn.CAUSE_LOST_AT_MAPPING
    assert rel["APT29 uses GhostMal"]["reason"] == "invalid" and rel["APT29 uses GhostMal"]["last_stage"] == "4"
    assert rel["Emotet uses APT29"]["cause"] == fn.CAUSE_NEVER_PROPOSED
    assert rel["Emotet uses APT29"]["last_stage"] == "3"
    assert "APT29 uses Emotet" not in rel
    brel = _bruit(report, "relations")
    assert brel["APT29 targets France"]["introduced_by"] == "4"
    assert "policy_pin" in brel["APT29 targets France"]["source"]
    assert brel["Emotet communicates-with evil.com"]["introduced_by"] == "4b/4c"


def test_a_normalisation_gap_is_a_perte_with_the_predicted_form():
    pred = _pred()
    pred["entities"] = [e for e in pred["entities"] if e["value"] != "Emotet"]
    pred["entities"].append({"type": "malware", "value": "Emotet Loader", "source": "llm"})
    gold = _gold()
    gold["entities"] = [g for g in gold["entities"] if g["element"] != "Emotet"]
    gold["entities"].append({"key": ("malware", "emotet"), "element": "Emotet", "type": "malware",
                              "forms": {"emotet"}})
    report = fn.run_funnel("r1", "inhouse", {"d1": pred},
                           {"d1": {"layers": gold, "entity_types": ENTITY_TYPES}}, CANON, {"release": "20.0"})
    ent = _pertes(report, "entities")
    assert ent["Emotet"]["cause"] == fn.CAUSE_NORMALIZATION_GAP
    assert "Emotet Loader" in ent["Emotet"]["reason"]


def test_run_funnel_aggregates_volumes_and_lists_failed_documents():
    pred2 = _pred()
    pred2["error"] = "boom"
    report = fn.run_funnel("r1", "inhouse", {"d1": _pred(), "d2": pred2},
                           {"d1": {"layers": _gold(), "entity_types": ENTITY_TYPES},
                            "d2": {"layers": _gold(), "entity_types": ENTITY_TYPES}},
                           CANON, {"release": "20.0"})
    assert report["documents"] == 1 and report["documents_failed"] == ["d2"]
    assert report["removal_audit"] == []
    vols = {v["stage"]: v for v in report["volumes"]}
    assert vols["2"]["out"] == 4 and vols["2"]["removed"] == {"version_number": 1}
    assert vols["4"]["removed"] == {"ambiguous_name": 1, "invalid": 2}
    assert vols["4b"]["removed"] == {"alias_merge": 1}
    assert vols["3"]["removed"] == {"not_in_text": 1}
    assert vols["3d"]["removed"] == {"held_for_review": 1}
    assert vols["3f"]["removed"] == {"rejected_by_selection": 1}
    assert vols["3doc"]["removed"] == {"endpoint_not_in_text": 1}
    assert vols["2b"]["removed"] == {"policy_ordinary_word": 2}


# ── Volumes and the no-reason audit (the no-gold half, also served by the API) ─

def test_stage_volumes_one_row_per_stage_in_pipeline_order():
    rows = stage_volumes(_pred()["stages"], _pred()["ledger"])
    assert [r["stage"] for r in rows] == ["2", "2b", "2c", "3", "3d", "3f", "3doc", "4", "4b"]
    by = {r["stage"]: r for r in rows}
    assert by["2c"]["out"] == 3                      # candidates
    assert by["4"]["out"] == 8 and by["4"]["label"] == "STIX mapping"
    assert by["2"]["counts"]["entities"] == 4


def test_stage_volumes_reads_the_nested_counts_of_a_stored_stage_report():
    # The real stored shape keeps "counts" nested (StageOutcome.as_dict merges only
    # the details flat): out and the count-based removals must come from it.
    rows = stage_volumes(_pred()["stages"], _pred()["ledger"])
    by = {r["stage"]: r for r in rows}
    assert by["2"]["out"] == 4 and by["2"]["counts"] == {"entities": 4}
    assert by["3f"]["removed"] == {"rejected_by_selection": 1}
    assert by["3doc"]["out"] == 1 and by["3doc"]["removed"] == {"endpoint_not_in_text": 1}


def test_a_short_discarded_value_is_not_attributed_to_a_longer_gold_ioc():
    ioc = _pertes(_report(), "iocs")
    # "3" was refused by the regex, but it must not explain ipv4 1.2.3.4.
    assert ioc["ipv4 1.2.3.4"]["cause"] == fn.CAUSE_NEVER_PROPOSED
    assert ioc["url http://site/2.17.1.0"]["cause"] == fn.CAUSE_FILTERED_2


def test_the_3b_trace_counts_its_overflow_instead_of_dropping_silently(monkeypatch):
    from pipeline import stage3b_validate as s3b
    monkeypatch.setattr(s3b, "_TRACE_LIMIT", 2)
    s3b.reset_trace()
    for i in range(5):
        s3b._record("name", "not_in_text", value=f"N{i}")
    trace = s3b.dropped_trace()
    assert len(trace) == 3
    assert trace[-1] == {"kind": "trace_truncated", "reason": "trace_limit_reached", "count": 3}
    assert audit_removals([{"stage": "3", "status": "ran", "dropped_by_3b": trace}], None) == []


def test_markdown_cells_escape_markdown_and_html_characters():
    bs = chr(92)
    row = {"doc": "d", "el": "a|b" + chr(10) + "c" + bs + "d<e>[f]g"}
    line = fn._md_table([row], [("doc", "doc"), ("el", "élément")])[2]
    assert ("a" + bs + "|b c" + bs + bs + "d" + bs + "<e" + bs + ">" + bs + "[f" + bs + "]g") in line


def test_markdown_escapes_the_removal_audit_bullets():
    report = _report()
    report["removal_audit"] = ["ledger: <b>x[1]</b>"]
    md = fn.markdown(report)
    assert "- " + fn._md_cell("ledger: <b>x[1]</b>") in md
    assert "<b>" not in md


def test_a_run_name_is_a_folder_name_never_a_path(tmp_path, monkeypatch):
    import evaluation.__main__ as ev
    monkeypatch.setattr(ev, "OUT", tmp_path)
    for bad in ("../../x", "..", ".", "a/b", "", "a..b"):
        with pytest.raises(SystemExit):
            ev._run_dir(tmp_path / "runs", bad)
    assert ev._run_dir(tmp_path / "runs", "baseline-dev") == (tmp_path / "runs" / "baseline-dev").resolve()
    with pytest.raises(SystemExit):
        ev._funnel_path("../evil")


def test_stage_volumes_without_ledger_keeps_stage_report_removals():
    rows = stage_volumes(_pred()["stages"], None)
    by = {r["stage"]: r for r in rows}
    assert by["4"]["removed"] == {} and by["4b"]["removed"] == {}
    assert by["2"]["removed"] == {"version_number": 1}


def test_audit_removals_names_a_drop_without_a_reason():
    ledger = {"entities": [{"value": "X", "entity_type": "malware", "outcome": "dropped"}],
              "relationships": [], "removed": [{"stix_id": "s--1", "kind": "object"}]}
    problems = audit_removals([], ledger)
    assert len(problems) == 2 and all("without a reason" in p for p in problems)
    assert audit_removals(_pred()["stages"], _pred()["ledger"]) == []


def test_stage_of_source_maps_entity_sources_to_stages():
    assert stage_of_source("gazetteer") == "2b"
    assert stage_of_source("llm") == "3"
    assert stage_of_source("ioc") == "2"
    assert stage_of_source(None) == "2"


def test_aggregate_volumes_sums_over_documents():
    rows = [stage_volumes(_pred()["stages"], _pred()["ledger"]) for _ in range(2)]
    agg = {v["stage"]: v for v in aggregate_volumes(rows)}
    assert agg["2"]["documents"] == 2 and agg["2"]["out"] == 8
    assert agg["4"]["removed"] == {"ambiguous_name": 2, "invalid": 4}


# ── funnel-compare and Markdown ──────────────────────────────────────────────

def test_compare_diffs_line_by_line():
    a = _report()
    pred_b = _pred()
    pred_b["ttp_ids"] = ["T1105", "T1566.001"]                 # T1027 bruit disappears
    pred_b["ledger"]["entities"] = [e for e in pred_b["ledger"]["entities"] if e["value"] != "GhostMal"]
    b = _report(pred_b)                                        # GhostMal perte disappears
    diff = fn.compare(a, b)
    tech = diff["layers"]["techniques"]["bruit"]
    assert [r["element"] for r in tech["only_a"]] == ["T1027"] and tech["only_b"] == []
    ent = diff["layers"]["entities"]["pertes"]
    assert [r["element"] for r in ent["only_a"]] == ["GhostMal"]
    # a row whose cause changed is "changed", not only_a/only_b
    pred_c = _pred()
    pred_c["stages"][3]["dropped_by_3b"] = []                  # 3b no longer drops GhostAPT
    c = _report(pred_c)
    diff2 = fn.compare(a, c)
    changed = diff2["layers"]["entities"]["pertes"]["changed"]
    assert changed and changed[0]["element"] == "GhostAPT"
    assert "cause" in changed[0]["fields"]


def test_markdown_renders_the_two_tables_per_layer_and_the_volumes():
    md = fn.markdown(_report())
    assert "## entities" in md and "### Pertes" in md and "### Bruit" in md
    assert "| d1 |" in md and "retiré_adr0091" in md
    assert "## Volumes par étape (sans gold)" in md and "version_number: 1" in md


# ── Stage 3b records its removals (the gap #967 asked to close) ──────────────

def test_stage3b_records_every_removal_with_a_reason():
    from pipeline import stage3b_validate as s3b
    from pipeline.stage3_llm import IoCAssociation, LLMEnrichmentResult, RelationshipExtracted

    s3b.reset_trace()
    text = "APT29 used Emotet against banks."
    result = LLMEnrichmentResult(
        threat_actors=["APT29", "GhostAPT"],
        malware_families=["GhostMal"],
        relationships=[
            RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="GhostMal"),
            RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="Emotet"),
        ],
        ioc_associations=[IoCAssociation(ioc_value="evil.com", malware_name="GhostMal")],
    )
    out = s3b.validate_llm_result(result, text)
    assert out.threat_actors == ["APT29"] and out.malware_families == []
    assert [r.target_value for r in out.relationships] == ["Emotet"]
    trace = s3b.dropped_trace()
    kinds = {(t["kind"], t["reason"]) for t in trace}
    assert ("name", "not_in_text") in kinds
    assert ("relationship", "hallucinated_endpoint") in kinds
    assert ("ioc_association", "malware_name_not_in_text") in kinds
    assert all(t.get("reason") for t in trace)     # the audit's invariant
    assert audit_removals([{"stage": "3", "status": "ran", "dropped_by_3b": trace}], None) == []


# ── The commands ─────────────────────────────────────────────────────────────

def test_cmd_funnel_writes_funnel_json_and_markdown(tmp_path, monkeypatch):
    import evaluation.__main__ as ev
    from evaluation.annoctr import AnnoctrDoc, GoldEntity, Mention

    run_dir = tmp_path / "runs" / "r1"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps(
        {"name": "r1", "split": "dev", "manifest": {"attack": {"release": "20.0"}}}), encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps(_pred()), encoding="utf-8")

    doc = AnnoctrDoc(doc_id="d1", split="dev", vendor="v", date="2021-01-01", text="APT29 used Emotet.",
                     layers=frozenset({"general", "cyber"}),
                     techniques=[Mention(label="T1105", surface="used", kind="explicit"),
                                 Mention(label="T1486", surface="x", kind="explicit")],
                     entities={"malware|emotet": GoldEntity("malware", "Emotet", {"Emotet"})})
    monkeypatch.setattr(ev, "OUT", tmp_path)
    monkeypatch.setattr(ev, "_docs", lambda split, limit=None: [doc])
    monkeypatch.setattr(ev, "_canonical_fn", lambda release=None: (CANON, SimpleNamespace(
        summary=lambda: {"release": "20.0"})))
    md = tmp_path / "funnel.md"
    ev.cmd_funnel(SimpleNamespace(name="r1", inhouse=None, attack_release=None, markdown=str(md)))

    report = json.loads((run_dir / "funnel.json").read_text(encoding="utf-8"))
    assert report["format"] == "funnel/1" and report["set"] == "annoctr" and report["split"] == "dev"
    assert report["documents"] == 1
    tech = _pertes(report, "techniques")
    assert tech["T1486"]["cause"] == fn.CAUSE_NEVER_PROPOSED
    assert "T1105" not in tech
    ent = _pertes(report, "entities")
    assert "Emotet" not in ent          # the gazetteer found it
    assert md.is_file() and "Volumes par étape" in md.read_text(encoding="utf-8")


def test_funnel_path_resolves_a_run_name_and_refuses_an_unknown_one(tmp_path, monkeypatch):
    import evaluation.__main__ as ev

    run_dir = tmp_path / "runs" / "r1"
    run_dir.mkdir(parents=True)
    (run_dir / "funnel.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(ev, "OUT", tmp_path)
    assert ev._funnel_path("r1") == run_dir / "funnel.json"
    assert ev._funnel_path(str(run_dir / "funnel.json")) == run_dir / "funnel.json"
    with pytest.raises(SystemExit):
        ev._funnel_path("nope")


def test_the_cli_exposes_funnel_and_requires_a_run(monkeypatch):
    import evaluation.__main__ as ev

    monkeypatch.setattr(sys, "argv", ["evaluation", "funnel"])
    with pytest.raises(SystemExit):
        ev.main()
    monkeypatch.setattr(sys, "argv", ["evaluation", "--help"])
    with pytest.raises(SystemExit) as exc:
        ev.main()
    assert exc.value.code == 0


def test_the_funnel_counts_the_truncated_trace_entry_for_its_count():
    from pipeline import stage3b_validate as s3b
    s3b.reset_trace()
    for i in range(510):
        s3b._record("name", "not_in_text", value=f"N{i}")
    trace = s3b.dropped_trace()
    s3b.reset_trace()
    rows = stage_volumes([{"stage": "3", "status": "ran", "dropped_by_3b": trace}])
    assert rows[0]["removed"] == {"not_in_text": 500, "trace_limit_reached": 10}


def test_a_pass_after_the_trace_is_full_reports_its_own_removals(monkeypatch):
    from pipeline import stage3b_validate as s3b
    monkeypatch.setattr(s3b, "_TRACE_LIMIT", 2)
    s3b.reset_trace()
    for i in range(5):
        s3b._record("name", "not_in_text", value=f"N{i}")
    mark = s3b.trace_mark()
    for i in range(3):
        s3b._record("relationship", "endpoint_not_in_text", triple=[f"A{i}", "uses", "B"])
    own = s3b.dropped_trace(since=mark)
    s3b.reset_trace()
    assert own == [{"kind": "trace_truncated", "reason": "trace_limit_reached", "count": 3}]


def test_a_pass_with_room_in_the_trace_reports_its_entries_after_the_mark():
    from pipeline import stage3b_validate as s3b
    s3b.reset_trace()
    s3b._record("name", "not_in_text", value="before")
    mark = s3b.trace_mark()
    s3b._record("name", "not_in_text", value="after")
    own = s3b.dropped_trace(since=mark)
    s3b.reset_trace()
    assert [d["value"] for d in own] == ["after"]


def test_a_ledger_that_is_not_a_dict_is_treated_as_absent():
    for bad in ("x", [1], 3):
        assert stage_volumes([{"stage": "4", "status": "ran", "counts": {"objects": 1}}], bad)[0]["removed"] == {}
        assert audit_removals([], bad) == []
