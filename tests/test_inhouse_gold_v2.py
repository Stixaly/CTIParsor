"""The in-house gold format v2 (issue #933): migration v1 -> v2, the size cap,
the verifiable journal + inhouse-check, the doubled relation score (stated /
with_enrichment), inhouse-compare --allow-gold-change, the agreement pairs and
the preannotate partial-draft rule.  Tiny fixtures only — no model, no LLM."""
import hashlib
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from evaluation import __main__ as evmain
from evaluation import funnel, inhouse, metrics, verifier_bench
from scripts import relation_fp_breakdown as rfb

# ── fixtures ─────────────────────────────────────────────────────────────────

def _gold(**kw) -> dict:
    g = {"doc_id": "d1", "source_file": "source.txt", "annotator": "A. Human",
         "annotated_at": "2026-01-01", "guide_version": "1", "status": "gold",
         "layers": ["iocs", "relations"], "iocs": [], "relations": [], "negatives": []}
    g.update(kw)
    return g


def _set(tmp_path, doc_id="d1", gold=None) -> Path:
    folder = tmp_path / doc_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "source.txt").write_text("report text", encoding="utf-8")
    g = gold if gold is not None else _gold(doc_id=doc_id)
    (folder / "gold.json").write_text(json.dumps(g, indent=2, ensure_ascii=False) + "\n",
                                      encoding="utf-8")
    return folder / "gold.json"


def _c(tp, fp, fn) -> dict:
    return metrics.Counts(tp, fp, fn).as_dict()


def _rel_block(tp, fp, fn) -> dict:
    return {"strict": _c(tp, fp, fn), "undirected_untyped": _c(tp, fp, fn),
            "by_type": {"uses": _c(tp, fp, fn)}}


# ── migration v1 -> v2 ────────────────────────────────────────────────────────

def test_migration_v1_to_v2_is_lossless_idempotent_and_archives(tmp_path):
    g = _gold(doc_id="d1", relations=[
        {"source": "APT29", "type": "uses", "target": "WellMess", "quote": "APT29 uses WellMess"},
        {"source": "APT44", "type": "attributed-to", "target": "GRU"},   # no assertion, no quote
    ])
    gold_file = _set(tmp_path, "d1", g)
    raw_before = gold_file.read_bytes()
    sha_before = hashlib.sha256(raw_before).hexdigest()

    res = inhouse.migrate_v2(tmp_path, ts="20260101T000000", auteur="test")

    assert res["migrated"] == ["d1"] and res["already_v2"] == []
    # archived FIRST: byte-identical copy + its sha256
    archived = tmp_path / ".archive" / "20260101T000000" / "d1.json"
    assert archived.read_bytes() == raw_before
    assert (tmp_path / ".archive" / "20260101T000000" / "d1.sha256").read_text(
        encoding="utf-8").strip() == f"{sha_before}  d1.json"
    # rewritten as v2 — deep diff: the original plus the added fields, nothing else
    migrated = json.loads(gold_file.read_text(encoding="utf-8"))
    expected = json.loads(json.dumps(g))
    expected["format"] = 2
    for r in expected["relations"]:
        r["assertion"] = "stated"
    assert migrated == expected
    assert [r["assertion"] for r in migrated["relations"]] == ["stated", "stated"]
    # the change is journalled with both hashes
    lines = [json.loads(x) for x in (tmp_path / "GOLDCHANGELOG.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1
    assert lines[0]["doc_id"] == "d1" and lines[0]["couche"] == "format"
    assert lines[0]["sha256_avant"] == sha_before
    assert lines[0]["sha256_après"] == hashlib.sha256(gold_file.read_bytes()).hexdigest()
    assert set(inhouse.CHANGELOG_FIELDS) <= set(lines[0])
    # the migrated gold loads and validates
    [doc] = inhouse.load(tmp_path)
    assert doc.gold["format"] == 2
    # a second run is a no-op: no new archive, no new journal line
    res2 = inhouse.migrate_v2(tmp_path, ts="20260101T010000", auteur="test")
    assert res2["migrated"] == [] and res2["already_v2"] == ["d1"]
    assert not (tmp_path / ".archive" / "20260101T010000").exists()
    assert len((tmp_path / "GOLDCHANGELOG.jsonl").read_text(encoding="utf-8").splitlines()) == 1


def test_migration_refreshes_the_manifest_gold_sha256(tmp_path):
    gold_file = _set(tmp_path, "d1", _gold(doc_id="d1", relations=[
        {"source": "A", "type": "uses", "target": "B", "quote": "q"}]))
    sha_before = inhouse.gold_sha256(gold_file, "d1")
    (tmp_path / "manifest.json").write_text(json.dumps(
        {"docs": [{"doc_id": "d1", "gold": {"sha256": sha_before}}]}), encoding="utf-8")

    inhouse.migrate_v2(tmp_path, ts="20260101T000000", auteur="test")

    man = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert man["docs"][0]["gold"]["sha256"] == inhouse.gold_sha256(gold_file, "d1")
    assert man["docs"][0]["gold"]["sha256"] != sha_before


def test_cmd_inhouse_migrate_v2_then_check_is_ok(tmp_path, capsys):
    gold_file = _set(tmp_path, "d1", _gold(doc_id="d1", relations=[
        {"source": "A", "type": "uses", "target": "B", "quote": "q"}]))
    (tmp_path / "manifest.json").write_text(json.dumps(
        {"docs": [{"doc_id": "d1", "gold": {"sha256": inhouse.gold_sha256(gold_file, "d1")}}]}),
        encoding="utf-8")

    evmain.cmd_inhouse_migrate_v2(SimpleNamespace(root=str(tmp_path)))
    assert "migrated to format 2" in capsys.readouterr().out
    evmain.cmd_inhouse_migrate_v2(SimpleNamespace(root=str(tmp_path)))
    assert "already format 2" in capsys.readouterr().out
    # after the migration the set verifies: check prints ok, exit 0
    evmain.cmd_inhouse_check(SimpleNamespace(root=str(tmp_path)))
    assert capsys.readouterr().out.strip() == "ok"


# ── the size cap: bounded read BEFORE any deserialisation ───────────────────

def test_gold_read_is_bounded_at_the_cap(tmp_path):
    f = tmp_path / "gold.json"
    # MAX-1 and MAX bytes of valid JSON: read and parsed
    for n in (inhouse.MAX_GOLD_BYTES - 1, inhouse.MAX_GOLD_BYTES):
        f.write_bytes(b'{"a": 1}' + b" " * (n - 8))
        assert len(f.read_bytes()) == n
        assert inhouse.read_gold(f, "big") == {"a": 1}
        assert len(inhouse.gold_sha256(f, "big")) == 64
    # MAX+1 bytes of VALID JSON: refused on size — never handed to json.loads
    f.write_bytes(b'{"a": 1}' + b" " * (inhouse.MAX_GOLD_BYTES + 1 - 8))
    with pytest.raises(inhouse.GoldError, match="too large"):
        inhouse.read_gold(f, "big")
    with pytest.raises(inhouse.GoldError, match="too large"):
        inhouse.gold_sha256(f, "big")
    # empty and invalid files are refused as unparsable, not as an empty gold
    f.write_bytes(b"")
    with pytest.raises(inhouse.GoldError, match="not JSON"):
        inhouse.read_gold(f, "empty")
    f.write_bytes(b"not json at all")
    with pytest.raises(inhouse.GoldError, match="not JSON"):
        inhouse.read_gold(f, "bad")
    # a too-deep JSON is refused as unreadable, not a crash — RecursionError
    # (3.14.4) or JSONDecodeError (3.14.10): refus nommé, pas le type d'exception
    f.write_bytes(b"[" * 100_000)
    with pytest.raises(inhouse.GoldError, match="illisible|not JSON"):
        inhouse.read_gold(f, "deep")


# ── v2 validation: refused with doc_id, index, reason ──────────────────────────

@pytest.mark.parametrize("mutate,match", [
    (lambda g: g.update(format=99), r"format 99 not in \(1, 2\)"),
    (lambda g: g["relations"].append({"source": "A", "type": "uses", "target": "C"}),
     r"relations\[1\] has no assertion"),
    (lambda g: g["relations"].append({"source": "A", "type": "uses", "target": "C", "assertion": "maybe"}),
     r"assertion 'maybe' not in"),
    (lambda g: g["relations"].append({"source": "A", "type": "uses", "target": "C",
                                      "assertion": "enrichment"}),
     r"relations\[1\] enrichment without provenance"),
    (lambda g: g["relations"].append({"source": "A", "type": "uses", "target": "C",
                                      "assertion": "enrichment", "quote": "made up",
                                      "provenance": {"source": "mitre-attack", "version": "19.2"}}),
     r"enrichment carries a report quote"),
    (lambda g: g.update(layers=["iocs", "nope"]), r"layers not in LAYERS: \['nope'\]"),
])
def test_a_broken_v2_gold_is_refused_with_doc_id_index_reason(tmp_path, mutate, match):
    g = _gold(doc_id="d1", format=2, relations=[
        {"source": "A", "type": "uses", "target": "B", "assertion": "stated", "quote": "q"}])
    gold_file = _set(tmp_path, "d1", g)
    mutate(g)
    inhouse.write_gold(gold_file, g)
    with pytest.raises(inhouse.GoldError, match=match) as exc:
        inhouse.load(tmp_path)
    assert "d1" in str(exc.value)
    problems = inhouse.validate_gold(g, "d1")
    assert any(re.search(match, p) for p in problems)


def test_a_v1_gold_without_format_is_accepted(tmp_path):
    _set(tmp_path, "d1", _gold(doc_id="d1", relations=[
        {"source": "A", "type": "uses", "target": "B", "quote": "q"}]))   # no "format", no assertion
    [doc] = inhouse.load(tmp_path)
    assert inhouse.gold_format(doc.gold) == 1
    assert inhouse.validate_gold(doc.gold, "d1") == []


# ── the doubled relation score ─────────────────────────────────────────────

def _doc(gold, layers=("relations",)):
    return inhouse.InhouseDoc(gold["doc_id"], Path("source.txt"), gold, frozenset(layers))


def test_relations_are_scored_stated_and_with_enrichment():
    gold = _gold(doc_id="d1", format=2, layers=["relations"],
                 entities=[{"type": "threat_actor", "value": "APT29"},
                           {"type": "malware", "value": "WellMess"},
                           {"type": "malware", "value": "Mimikatz"}],
                 relations=[
                     {"source": "APT29", "type": "uses", "target": "WellMess",
                      "assertion": "stated", "quote": "APT29 used WellMess"},
                     {"source": "APT29", "type": "uses", "target": "Mimikatz",
                      "assertion": "enrichment",
                      "provenance": {"source": "mitre-attack", "version": "19.2", "ref_id": "G0047"}},
                 ])
    pred = {"entities": [], "ttp_ids": [],
            "relations": [
                # matches the enrichment edge only
                {"source": "APT29", "type": "uses", "target": "Mimikatz"},
                # a co-mentioned pair with no gold relation: cooccurrence alone
                # never validates a relation
                {"source": "APT29", "type": "related-to", "target": "WellMess"},
            ]}
    s = inhouse.score(_doc(gold), pred, lambda t: t)

    st, we = s["relations"]["stated"], s["relations"]["with_enrichment"]
    # the enrichment edge is a TP in with_enrichment, a FP in stated
    assert (st["strict"].tp, st["strict"].fp, st["strict"].fn) == (0, 2, 1)
    assert (we["strict"].tp, we["strict"].fp, we["strict"].fn) == (1, 1, 1)
    # aggregation on the STIX type of the triple
    assert set(st["by_type"]) == {"uses", "related-to"}
    assert (st["by_type"]["uses"].tp, st["by_type"]["uses"].fn) == (0, 1)
    assert (we["by_type"]["uses"].tp, we["by_type"]["uses"].fn) == (1, 1)
    assert (we["by_type"]["related-to"].tp, we["by_type"]["related-to"].fp) == (0, 1)


def test_a_v1_relation_without_assertion_counts_as_stated():
    gold = _gold(doc_id="d1", layers=["relations"],
                 relations=[{"source": "A", "type": "uses", "target": "B", "quote": "q"}])
    pred = {"entities": [], "ttp_ids": [],
            "relations": [{"source": "A", "type": "uses", "target": "B"}]}
    s = inhouse.score(_doc(gold), pred, lambda t: t)
    assert s["relations"]["stated"]["strict"].tp == 1
    assert s["relations"]["with_enrichment"]["strict"].tp == 1


def test_an_annotated_empty_layer_is_scored_a_missing_one_is_not():
    gold = _gold(doc_id="d1", layers=["relations"], relations=[])   # annotated, deliberately empty
    pred = {"entities": [], "ttp_ids": [],
            "relations": [{"source": "A", "type": "uses", "target": "B"}]}
    s = inhouse.score(_doc(gold), pred, lambda t: t)
    assert "iocs" not in s                                    # not annotated: not scored
    assert (s["relations"]["stated"]["strict"].tp, s["relations"]["stated"]["strict"].fp) == (0, 1)


# ── inhouse-check ────────────────────────────────────────────────────────────

def _healthy_set(tmp_path) -> Path:
    gold_file = _set(tmp_path, "d1", _gold(doc_id="d1", format=2, layers=["iocs", "relations"],
                                            iocs=[{"type": "ipv4", "value": "1.2.3.4"}],
                                            relations=[{"source": "A", "type": "uses", "target": "B",
                                                        "assertion": "stated", "quote": "q"}]))
    sha = inhouse.gold_sha256(gold_file, "d1")
    (tmp_path / "manifest.json").write_text(json.dumps(
        {"docs": [{"doc_id": "d1", "gold": {"sha256": sha}}]}), encoding="utf-8")
    (tmp_path / "GOLDCHANGELOG.jsonl").write_text(json.dumps(
        {"date": "2026-01-01", "doc_id": "d1", "couche": "format", "sha256_avant": None,
         "sha256_après": sha, "résumé": "r", "auteur": "t"}) + "\n", encoding="utf-8")
    return gold_file


def test_check_ok_on_a_healthy_set(tmp_path, capsys):
    _healthy_set(tmp_path)
    assert inhouse.check(tmp_path) == []
    evmain.cmd_inhouse_check(SimpleNamespace(root=str(tmp_path)))
    assert capsys.readouterr().out.strip() == "ok"


@pytest.mark.parametrize("mutate,match", [
    (lambda g: g.update(format=99), "format 99"),
    (lambda g: g["relations"][0].pop("assertion"), "has no assertion"),
    (lambda g: g["relations"].append({"source": "A", "type": "uses", "target": "C",
                                        "assertion": "enrichment"}), "without provenance"),
    (lambda g: g.update(layers=["iocs", "nope"]), "layers not in LAYERS"),
])
def test_check_refuses_a_broken_gold(tmp_path, mutate, match):
    gold_file = _healthy_set(tmp_path)
    g = json.loads(gold_file.read_text(encoding="utf-8"))
    mutate(g)
    inhouse.write_gold(gold_file, g)
    problems = inhouse.check(tmp_path)
    assert any(match in p for p in problems), problems
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_check(SimpleNamespace(root=str(tmp_path)))
    assert exc.value.code != 0


def test_check_refuses_oversize_invalid_and_unjournaled_golds(tmp_path):
    gold_file = _healthy_set(tmp_path)
    # oversize: refused on size, named with the doc_id and the size
    gold_file.write_bytes(b'{"a": 1}' + b" " * (inhouse.MAX_GOLD_BYTES + 1 - 8))
    problems = inhouse.check(tmp_path)
    assert any("too large" in p and "d1" in p for p in problems), problems
    # invalid JSON
    gold_file.write_bytes(b"not json")
    assert any("not JSON" in p for p in inhouse.check(tmp_path))
    # journal no longer holds the current hash
    _healthy_set(tmp_path)
    (tmp_path / "GOLDCHANGELOG.jsonl").write_text(json.dumps(
        {"date": "2026-01-01", "doc_id": "d1", "couche": "format", "sha256_avant": None,
         "sha256_après": "0" * 64, "résumé": "r", "auteur": "t"}) + "\n", encoding="utf-8")
    assert any("no entry with sha256_après" in p for p in inhouse.check(tmp_path))
    # a journal line missing fields
    (tmp_path / "GOLDCHANGELOG.jsonl").write_text('{"doc_id": "d1"}\n', encoding="utf-8")
    assert any("missing fields" in p for p in inhouse.check(tmp_path))
    # manifest hash != the file
    _healthy_set(tmp_path)
    man = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    man["docs"][0]["gold"]["sha256"] = "0" * 64
    (tmp_path / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    assert any("manifest: d1 gold sha256" in p for p in inhouse.check(tmp_path))
    # a gold of the second-annotation root is checked too
    _healthy_set(tmp_path)
    second = tmp_path / "inhouse-second" / "d1"
    second.mkdir(parents=True)
    (second / "gold.json").write_text(json.dumps(_gold(doc_id="d1", format=2, layers=["nope"])),
                                      encoding="utf-8")
    problems = inhouse.check(tmp_path, tmp_path / "inhouse-second")
    assert any("inhouse-second/d1" in p and "layers not in LAYERS" in p for p in problems), problems


# ── inhouse-compare ──────────────────────────────────────────────────────────

def _report(gold_hash, guide="2", n_rel=2, tp=1, fp=0, fn=0, fmt="inhouse-score/3", extra_docs=None):
    gold = {"d1": gold_hash}
    docs = {"d1": {"sha256": gold_hash, "format": 2, "guide_version": guide,
                   "layers": ["relations"], "layer_counts": {"relations": n_rel}}}
    for d in extra_docs or []:
        gold[d] = "sha-" + d
        docs[d] = {"sha256": "sha-" + d, "format": 2, "guide_version": guide,
                   "layers": ["relations"], "layer_counts": {"relations": 1}}
    return {"format": fmt, "source": "run", "run": "r", "gold": gold, "gold_docs": docs,
            "documents": 1, "documents_failed": [], "documents_missing": [],
            "micro": {"relations.stated": _c(tp, fp, fn), "relations.with_enrichment": _c(tp, fp, fn)},
            "per_document": {"d1": {"layers": ["relations"], "relations": {
                "stated": _rel_block(tp, fp, fn), "with_enrichment": _rel_block(tp, fp, fn)}}}}


def _report_v2(gold_hash):
    return {"format": "inhouse-score/2", "source": "run", "run": "r", "gold": {"d1": gold_hash},
            "documents": 1, "documents_failed": [], "documents_missing": [],
            "micro": {"relations": _c(1, 0, 0)},
            "per_document": {"d1": {"layers": ["relations"], "relations": _c(1, 0, 0)}}}


def test_compare_refuses_a_gold_change_by_default_publishes_it_with_the_flag(tmp_path, capsys):
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(_report("sha-a", n_rel=2)), encoding="utf-8")
    pb.write_text(json.dumps(_report("sha-b", n_rel=3, extra_docs=["d2"])), encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(pb), allow_gold_change=False))
    assert exc.value.code == 2
    assert "gold differs" in capsys.readouterr().err

    evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(pb), allow_gold_change=True))
    out = json.loads(capsys.readouterr().out)
    assert out["gold_changed"] == ["d1"]
    assert out["documents_added"] == ["d2"] and out["documents_removed"] == []
    assert out["documents_unchanged"] == []
    assert out["gold_sha256_a"] == {"d1": "sha-a"} and out["gold_sha256_b"]["d1"] == "sha-b"
    assert out["guide_version_a"] == {"d1": "2", "d2": None}
    assert out["guide_version_b"] == {"d1": "2", "d2": "2"}
    assert out["layer_counts_a"] == {"d1": {"relations": 2}, "d2": {}}
    assert out["layer_counts_b"] == {"d1": {"relations": 3}, "d2": {"relations": 1}}
    assert out["layer_counts_delta"] == {"d1": {"relations": 1}}
    assert "relations.stated" in out["micro"] and "relations.with_enrichment" in out["micro"]
    assert "relations.stated" in out["per_document"]["d1"]


def test_compare_refuses_mixed_formats_but_reads_two_v2_reports(tmp_path, capsys):
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(_report_v2("sha-a")), encoding="utf-8")
    pb.write_text(json.dumps(_report("sha-a")), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(pb), allow_gold_change=True))
    assert exc.value.code == 2
    assert "format" in capsys.readouterr().err
    # two /2 reports (historical) still compare
    pc = tmp_path / "c.json"
    pc.write_text(json.dumps(_report_v2("sha-a")), encoding="utf-8")
    evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(pc), allow_gold_change=False))
    out = json.loads(capsys.readouterr().out)
    assert "relations" in out["micro"]


# ── the /3 score report ──────────────────────────────────────────────────────

def test_inhouse_score_writes_a_3_report_with_both_relation_scores(tmp_path, monkeypatch, capsys):
    root = tmp_path / "inhouse"
    _set(root, "d1", _gold(doc_id="d1", format=2, layers=["relations"],
                          relations=[
                              {"source": "A", "type": "uses", "target": "B",
                               "assertion": "stated", "quote": "q"},
                              {"source": "A", "type": "uses", "target": "C",
                               "assertion": "enrichment",
                               "provenance": {"source": "mitre-attack", "version": "19.2"}}]))
    out = tmp_path / "eval"
    monkeypatch.setattr(inhouse, "ROOT", root)
    monkeypatch.setattr(evmain, "OUT", out)
    monkeypatch.setattr(evmain, "_canonical_fn", lambda release=None: (lambda t: t, None))
    run_dir = out / "inhouse-runs" / "r"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"name": "r", "format": 2, "manifest": {}}),
                                      encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps({
        "doc_id": "d1", "entities": [], "ttp_ids": [],
        "relations": [{"source": "A", "type": "uses", "target": "C"}]}), encoding="utf-8")

    evmain.cmd_inhouse_score(SimpleNamespace(name="r", source="run"))
    capsys.readouterr()
    report = json.loads((run_dir / "score.json").read_text(encoding="utf-8"))

    assert report["format"] == "inhouse-score/3"
    assert set(report["micro"]) == {"relations.stated", "relations.with_enrichment"}
    assert report["micro"]["relations.with_enrichment"] == _c(1, 0, 1)
    assert report["micro"]["relations.stated"] == _c(0, 1, 1)
    assert set(report["relations"]) == {"stated", "with_enrichment"}
    assert set(report["relations"]["stated"]) == {"macro", "by_type"}
    assert "uses" in report["relations"]["with_enrichment"]["by_type"]
    rel = report["per_document"]["d1"]["relations"]
    assert rel["with_enrichment"]["strict"]["tp"] == 1 and rel["stated"]["strict"]["fp"] == 1
    assert "by_type" in rel["stated"]
    assert report["gold_docs"]["d1"]["layer_counts"] == {"relations": 2, "negatives": 0}
    assert report["gold_docs"]["d1"]["guide_version"] == "1"
    assert set(report["gold"]) == {"d1"}


# ── agreement: the three pairs ──────────────────────────────────────────────

@pytest.mark.parametrize("aa,bb,pair", [
    ("Ann", "Bob", "human/human"),
    ("Ann", "ai:gpt-6", "human/ai"),
    ("ai:gpt-6", "ai:claude", "ai/ai"),
    ("", "ai:x", "human/ai"),
])
def test_agreement_pair_levels(aa, bb, pair):
    assert inhouse.agreement_pair({"annotator": aa}, {"annotator": bb}) == pair


def test_a_gold_that_an_ai_prepared_is_not_called_human():
    gold = {"annotator": "A. Person (rulings); drafted by a model", "prepared_by": "ai"}
    assert inhouse.agreement_pair(gold, {"annotator": "ai:x"}) == "ai-assisted/ai"
    assert inhouse.annotator_kind({"annotator": "ai:x", "prepared_by": "ai"}) == "ai"          # nobody ruled on it


def test_agreement_command_publishes_the_pair(tmp_path, capsys):
    a = {"layers": ["iocs"], "annotator": "A. Human",
         "iocs": [{"type": "ipv4", "value": "1.2.3.4"}]}
    b = {"layers": ["iocs"], "annotator": "ai:gpt-6",
         "iocs": [{"type": "ipv4", "value": "1.2.3.4"}]}
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(a), encoding="utf-8")
    pb.write_text(json.dumps(b), encoding="utf-8")
    evmain.cmd_agreement(SimpleNamespace(a=str(pa), b=str(pb)))
    out = capsys.readouterr().out
    assert "pair: human/ai" in out and "F1" in out


# ── preannotate: never an automatic gold, partial draft on LLM failure ──────

def test_preannotate_draft_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(inhouse, "ROOT", tmp_path)
    src = tmp_path / "report.pdf"
    src.write_bytes(b"%PDF-1.4 fake")
    folder = tmp_path / "d1"
    folder.mkdir()
    (folder / "gold.json").write_text("{}", encoding="utf-8")

    # an existing gold.json is never overwritten
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_preannotate(SimpleNamespace(file=str(src), doc_id="d1"))
    assert exc.value.code != 0 and "not overwriting" in str(exc.value)
    (folder / "gold.json").unlink()

    # the LLM is down: partial draft, status stays pre-annotation, exit non-zero, journalled
    def boom(path, disabled):
        raise RuntimeError("LLM server unreachable")
    monkeypatch.setattr(evmain, "_run_file", boom)
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_preannotate(SimpleNamespace(file=str(src), doc_id="d1"))
    assert exc.value.code != 0
    draft = json.loads((folder / "gold.json").read_text(encoding="utf-8"))
    assert draft["status"] == "pre-annotation"
    assert draft["partial"] is True and "LLM server unreachable" in draft["partial_reason"]
    assert draft["format"] == 2
    line = json.loads((tmp_path / "GOLDCHANGELOG.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert line["doc_id"] == "d1" and line["couche"] == "pre-annotation"
    assert line["sha256_après"] == inhouse.gold_sha256(folder / "gold.json", "d1")

    # the LLM answers empty: partial draft too
    (folder / "gold.json").unlink()
    monkeypatch.setattr(evmain, "_run_file", lambda path, disabled: object())
    monkeypatch.setattr(evmain, "_predictions",
                        lambda result: {"entities": [], "ttps": [], "relations": [], "ttp_ids": []})
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_preannotate(SimpleNamespace(file=str(src), doc_id="d1"))
    assert exc.value.code != 0
    draft = json.loads((folder / "gold.json").read_text(encoding="utf-8"))
    assert draft["partial"] is True and "empty" in draft["partial_reason"]
    assert "legitimately" in draft["partial_reason"]   # empty answer vs report with none
    assert draft["status"] == "pre-annotation"

    # a real answer: an ordinary draft, exit 0, relations are stated, never promoted to gold
    (folder / "gold.json").unlink()
    monkeypatch.setattr(evmain, "_predictions", lambda result: {
        "entities": [{"type": "malware", "value": "Emotet", "source": "llm"}],
        "ttp_ids": [], "ttps": [],
        "relations": [{"source": "APT29", "type": "uses", "target": "Emotet", "evidence_text": "q"}]})
    evmain.cmd_preannotate(SimpleNamespace(file=str(src), doc_id="d1"))   # no SystemExit
    draft = json.loads((folder / "gold.json").read_text(encoding="utf-8"))
    assert draft["status"] == "pre-annotation" and "partial" not in draft
    assert draft["relations"][0]["assertion"] == "stated"


# ── reviewer pass (issue #933) ───────────────────────────────────────────────

# point 1: the relation-FP breakdown must count the STATED relations only, like
# the scorer's counts it cross-checks (an enrichment must not abort the command)

def _bundle_run(tmp_path, monkeypatch, gold):
    """One gold report + one bundle run scored by inhouse-score --from bundle."""
    root = tmp_path / "inhouse"
    _set(root, "h1", gold)
    out = tmp_path / "eval"
    monkeypatch.setattr(inhouse, "ROOT", root)
    monkeypatch.setattr(evmain, "OUT", out)
    monkeypatch.setattr(evmain, "_canonical_fn", lambda release=None: (lambda t: t, None))
    run_dir = out / "inhouse-runs" / "r"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"name": "r", "format": 2, "manifest": {}}),
                                      encoding="utf-8")
    actor = {"type": "threat-actor", "id": "threat-actor--1", "name": "APT29"}
    malware = {"type": "malware", "id": "malware--2", "name": "WellMess"}
    rel = {"type": "relationship", "id": "relationship--3", "relationship_type": "uses",
           "source_ref": "threat-actor--1", "target_ref": "malware--2"}
    bundle = {"type": "bundle", "id": "bundle--9", "objects": [actor, malware, rel]}
    raw = json.dumps(bundle).encode()
    (run_dir / "bundles").mkdir()
    (run_dir / "bundles" / "h1.json").write_bytes(raw)
    (run_dir / "docs" / "h1.json").write_text(json.dumps({
        "doc_id": "h1", "ttp_ids": [], "entities": [], "relations": [],
        "bundle_relations": [{"source": "APT29", "type": "uses", "target": "WellMess"}],
        "validation": "validated",
        "bundle_file": "bundles/h1.json", "bundle_sha256": hashlib.sha256(raw).hexdigest()}),
        encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["evaluation", "inhouse-score", "--name", "r", "--from", "bundle"])
    return root, run_dir


def test_breakdown_counts_only_stated_relations(tmp_path, monkeypatch, capsys):
    gold = _gold(doc_id="h1", format=2, layers=["relations"],
                 relations=[
                     {"source": "APT29", "type": "uses", "target": "WellMess",
                      "assertion": "stated", "quote": "APT29 used WellMess"},
                     {"source": "APT29", "type": "uses", "target": "Mimikatz",
                      "assertion": "enrichment",
                      "provenance": {"source": "mitre-attack", "version": "19.2"}}])
    root, run_dir = _bundle_run(tmp_path, monkeypatch, gold)
    evmain.main()                                   # writes score-bundle.json (/3)
    capsys.readouterr()
    score = json.loads((run_dir / "score-bundle.json").read_text(encoding="utf-8"))
    assert score["micro"]["relations.stated"] == _c(1, 0, 0)          # the bundle ships the stated edge
    assert score["micro"]["relations.with_enrichment"] == _c(1, 0, 1)

    report = rfb.analyse(run_dir, root)              # aborts (SystemExit) if the gold side counts enrichments
    row = report["by_document"]["h1"]
    assert (row["found"], row["tp"], row["fp"], row["gold"], row["fn"]) == (1, 1, 0, 1, 0)
    assert report["scorer_check"]["ok"] is True


# point 2: agreement reads both annotations bounded and names a failure

def test_agreement_reads_annotations_bounded_and_names_failures(tmp_path, capsys):
    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps({"layers": ["iocs"], "annotator": "A",
                             "iocs": [{"type": "ipv4", "value": "1.2.3.4"}]}), encoding="utf-8")
    deep = tmp_path / "deep.json"
    deep.write_bytes(b"[" * 100_000)                 # too deep: RecursionError (3.14.4) or JSONDecodeError (3.14.10)
    broken = tmp_path / "broken.json"
    broken.write_text("not json", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        evmain.cmd_agreement(SimpleNamespace(a=str(deep), b=str(ok)))
    assert exc.value.code != 0 and "cannot read annotation" in str(exc.value)
    # RecursionError (3.14.4) or JSONDecodeError (3.14.10): refus nommé, pas le type d'exception
    assert "deep.json" in str(exc.value) and ("not JSON" in str(exc.value) or "not a readable" in str(exc.value)
                                          or "illisible" in str(exc.value))

    with pytest.raises(SystemExit) as exc:
        evmain.cmd_agreement(SimpleNamespace(a=str(ok), b=str(broken)))
    assert exc.value.code != 0 and "broken.json" in str(exc.value)

    # a valid pair still works
    evmain.cmd_agreement(SimpleNamespace(a=str(ok), b=str(ok)))
    assert "pair: human/human" in capsys.readouterr().out


# point 3: compare reads score reports bounded and refuses malformed ones (exit 2)

def test_compare_reads_reports_bounded_and_refuses_malformed(tmp_path, capsys):
    good = _report("sha-a")
    pa = tmp_path / "a.json"
    pa.write_text(json.dumps(good), encoding="utf-8")

    deep = tmp_path / "deep.json"
    deep.write_bytes(b"[" * 100_000)
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_compare(SimpleNamespace(a=str(deep), b=str(pa), allow_gold_change=False))
    assert exc.value.code != 0 and "not a readable score report" in str(exc.value)
    # RecursionError (3.14.4) or JSONDecodeError (3.14.10): refus nommé, pas le type d'exception
    assert "deep.json" in str(exc.value) and ("not JSON" in str(exc.value) or "not a readable" in str(exc.value))

    big = tmp_path / "big.json"
    big.write_bytes(b'{"a": 1}' + b" " * (evmain.MAX_SCORE_BYTES + 1 - 8))   # valid JSON, over the cap
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(big), allow_gold_change=False))
    assert exc.value.code != 0 and "too large" in str(exc.value) and "big.json" in str(exc.value)

    # a malformed counts block (no "precision") is a named refusal with exit 2
    bad = _report("sha-a")
    bad["micro"]["relations.stated"] = {"tp": 1, "fp": 0, "fn": 0}       # precision/recall/f1 missing
    pb = tmp_path / "b.json"
    pb.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        evmain.cmd_inhouse_compare(SimpleNamespace(a=str(pa), b=str(pb), allow_gold_change=False))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "malformed score report" in err and "precision" in err and "missing" in err


# point 4: a too-deep GOLDCHANGELOG line is listed as a problem, not a traceback

def test_check_lists_a_too_deep_journal_line(tmp_path):
    _healthy_set(tmp_path)
    with (tmp_path / "GOLDCHANGELOG.jsonl").open("a", encoding="utf-8") as f:
        f.write("[" * 100_000 + "\n")
    problems = inhouse.check(tmp_path)               # must not raise
    # RecursionError (3.14.4) or JSONDecodeError (3.14.10): refus nommé, pas le type d'exception
    assert any(re.search(r"GOLDCHANGELOG\.jsonl:2: not JSON \(", p) for p in problems), problems


# point 6: main() turns a GoldError into a clean message + non-zero exit

def test_main_exits_cleanly_on_a_broken_gold(tmp_path, monkeypatch, capsys):
    root = tmp_path / "inhouse"
    _set(root, "d1", _gold(doc_id="d1", format=2, layers=["relations"],
                           relations=[{"source": "A", "type": "uses", "target": "B"}]))  # no assertion
    out = tmp_path / "eval"
    monkeypatch.setattr(inhouse, "ROOT", root)
    monkeypatch.setattr(evmain, "OUT", out)
    monkeypatch.setattr(evmain, "_canonical_fn", lambda release=None: (lambda t: t, None))
    run_dir = out / "inhouse-runs" / "r"
    (run_dir / "docs").mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({"name": "r", "format": 2, "manifest": {}}),
                                      encoding="utf-8")
    (run_dir / "docs" / "d1.json").write_text(json.dumps({"doc_id": "d1", "entities": [], "ttp_ids": [],
                                                         "relations": []}), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["evaluation", "inhouse-score", "--name", "r"])
    with pytest.raises(SystemExit) as exc:
        evmain.main()                                  # without the guard: a GoldError traceback
    assert exc.value.code != 0
    msg = str(exc.value)
    assert "d1" in msg and "relations[0]" in msg and "no assertion" in msg
    capsys.readouterr()


# point 7: funnel and verifier-bench's re-baseline count the stated relations only

def test_funnel_and_rebaseline_count_only_stated_relations(tmp_path):
    gold = _gold(doc_id="h1", format=2, layers=["relations"],
                 relations=[
                     {"source": "A", "type": "uses", "target": "B", "assertion": "stated", "quote": "q"},
                     {"source": "A", "type": "uses", "target": "C", "assertion": "enrichment",
                      "provenance": {"source": "mitre-attack", "version": "19.2"}}])
    doc = inhouse.InhouseDoc("h1", Path("source.txt"), gold, frozenset({"relations"}))

    view = funnel.inhouse_gold(doc)
    assert [r["element"] for r in view["relations"]] == ["A uses B"]      # the enrichment is out

    runs = tmp_path / "runs" / "r"
    (runs / "docs").mkdir(parents=True)
    (runs / "run.json").write_text(json.dumps({"name": "r", "format": 2}), encoding="utf-8")
    # the run ships the ENRICHMENT edge only: a TP for with_enrichment, a FP for stated
    (runs / "docs" / "h1.json").write_text(json.dumps(
        {"doc_id": "h1", "relations": [{"source": "A", "type": "uses", "target": "C"}]}),
        encoding="utf-8")
    rb = verifier_bench.re_baseline(tmp_path / "runs", [doc])
    assert rb["state"] == verifier_bench.MESUREE
    assert (rb["relations"]["tp"], rb["relations"]["fp"], rb["relations"]["fn"]) == (0, 1, 1)

    # v1 gold (no format): every relation counts, as before
    gold_v1 = _gold(doc_id="h1", layers=["relations"],
                    relations=[{"source": "A", "type": "uses", "target": "B"},
                               {"source": "A", "type": "uses", "target": "C"}])
    doc_v1 = inhouse.InhouseDoc("h1", Path("source.txt"), gold_v1, frozenset({"relations"}))
    assert len(funnel.inhouse_gold(doc_v1)["relations"]) == 2


# reviewer tour 2: the breakdown reads every run file bounded (MAX_SCORE_BYTES,
# like evaluation.__main__._read_score_report) — a deep or over-cap score-bundle.json
# or run record is a named exit, never a traceback

def test_breakdown_reads_run_files_bounded(tmp_path, monkeypatch, capsys):
    gold = _gold(doc_id="h1", format=2, layers=["relations"],
                 relations=[{"source": "APT29", "type": "uses", "target": "WellMess",
                             "assertion": "stated", "quote": "q"}])
    root, run_dir = _bundle_run(tmp_path, monkeypatch, gold)
    evmain.main()
    capsys.readouterr()
    assert rfb.analyse(run_dir, root)["scorer_check"]["ok"] is True   # healthy run still works

    # score-bundle.json too deep -> named exit (RecursionError 3.14.4 / JSONDecodeError 3.14.10)
    (run_dir / "score-bundle.json").write_bytes(b"[" * 100_000)
    with pytest.raises(SystemExit) as exc:
        rfb.analyse(run_dir, root)
    assert exc.value.code != 0 and "score-bundle.json" in str(exc.value)
    assert "not a readable score report" in str(exc.value)   # refus nommé, pas le type d'exception

    # score-bundle.json over the cap (valid JSON, so only the cap can refuse it)
    (run_dir / "score-bundle.json").write_bytes(
        b'{"a": 1}' + b" " * (evmain.MAX_SCORE_BYTES + 1 - 8))
    with pytest.raises(SystemExit) as exc:
        rfb.analyse(run_dir, root)
    assert exc.value.code != 0 and "too large" in str(exc.value) and "score-bundle.json" in str(exc.value)

    # a run record (docs/h1.json) too deep -> named exit naming the record
    evmain.main()   # regenerate a valid score-bundle.json
    capsys.readouterr()
    (run_dir / "docs" / "h1.json").write_bytes(b"[" * 100_000)
    with pytest.raises(SystemExit) as exc:
        rfb.analyse(run_dir, root)
    assert exc.value.code != 0 and "run record" in str(exc.value) and "h1.json" in str(exc.value)
    # RecursionError (3.14.4) or JSONDecodeError (3.14.10): refus nommé, pas le type d'exception
    assert "not readable" in str(exc.value)
