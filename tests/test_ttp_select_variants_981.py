"""#981: each variant changes only what it says, and the draws are pooled report by report."""
from collections import Counter

import pytest

from evaluation import ttp_select_variants as variants
from pipeline import stage3f_ttp_select as select
from pipeline.ttp_retrieval import TtpCandidate

WORDS = {"T1059": Counter({"command": 3, "interpreter": 2}),
         "T1059.001": Counter({"command": 2, "cmdlet": 3, "powershell": 5}),
         "T1059.003": Counter({"command": 2, "batch": 1})}


def _cand(tid):
    return TtpCandidate(attack_id=tid, name=tid)


def test_the_line_has_only_words_that_the_neighbours_lack():
    line = variants.distinct_line("T1059.001", ["T1059.001", "T1059.003", "T1059", "T1486"], WORDS)
    assert line == "    unlike T1059.003, T1059: powershell, cmdlet"


@pytest.mark.parametrize("tid,offered", [
    ("T1059.001", ["T1059.001", "T1486"]),            # no neighbour in the list
    ("T1486", ["T1486", "T1486.001"]),                # no definition
])
def test_no_line_without_a_neighbour_or_a_definition(tid, offered):
    assert variants.distinct_line(tid, offered, WORDS) is None


def test_the_other_lines_of_the_prompt_are_the_same(monkeypatch):
    monkeypatch.setattr(variants, "_definitions", lambda: WORDS)
    cands = [_cand(t) for t in ("T1059.001", "T1486", "T1059")]
    lines = variants.with_distinct_lines(cands).split("\n")
    assert [line for line in lines if not line.startswith("    unlike ")] == select.format_candidates(cands).split("\n")
    assert len(lines) == len(select.format_candidates(cands).split("\n")) + 2


def test_the_oracle_puts_the_gold_first_and_keeps_the_rank_of_the_others():
    ranked = [_cand(f"T1{n:03d}") for n in range(30)] + [_cand("T1900.001")]
    kept = [c.attack_id for c in variants.oracle_order(ranked, {"T1900", "T1020"})]
    assert kept[:3] == ["T1020", "T1900.001", "T1000"] and len(kept) == variants.FEW


def test_few_is_only_settings(monkeypatch):
    for key in ("TTP_CANDIDATES_PER_CHUNK", *variants.FEW_ENV):
        monkeypatch.setenv(key, "x")
    before = select.format_candidates
    variants.install("few", "dev")
    assert select.format_candidates is before
    assert select.definition_chars() == 0 and select.hint_chars() == 400


def _run(counts):
    return {"per_document": {f"d{n}": {"parent": dict(zip(("tp", "fp", "fn"), c, strict=True)),
                                       "exact": dict(zip(("tp", "fp", "fn"), c, strict=True))}
                             for n, c in enumerate(counts)}}


def test_draws_are_added_per_report():
    runs = {"a1": _run([(1, 1, 1), (2, 0, 0)]), "b1": _run([(2, 0, 0), (2, 0, 0)]),
            "a2": _run([(0, 2, 2), (2, 0, 0)]), "b2": _run([(2, 0, 0), (2, 0, 0), (9, 9, 9)])}
    out = variants.pooled([("a1", "b1"), ("a2", "b2")], "dev", lambda name, split: runs[name])
    parent = out["levels"]["parent"]
    assert out["documents"] == 2
    assert (parent["a"]["tp"], parent["b"]["tp"]) == (5, 8)
    assert parent["paired"]["f1"]["observed_diff"] == pytest.approx(1 - 10 / 16)


def test_the_test_split_is_refused():
    with pytest.raises(SystemExit):
        variants.main(["run", "--variant", "few", "--split", "test", "--name", "x"])


def test_a_run_keeps_its_variant(tmp_path):
    folder = tmp_path / "r1"
    variants.remember(folder, "few")
    variants.remember(folder, "few")          # resumed
    with pytest.raises(SystemExit, match="another variant"):
        variants.remember(folder, "distinct")


def test_a_plain_run_cannot_be_resumed_as_a_variant(tmp_path):
    with pytest.raises(SystemExit, match="another variant"):
        variants.remember(tmp_path, "few")


def test_a_sub_technique_replaced_by_its_parent_is_lost_at_the_exact_level_only():
    gold = {"T1059.001", "T1486"}
    assert variants.counts_by_level({"T1059.001"}, gold) == {
        "parent": {"tp": 1, "fp": 0, "fn": 1}, "exact": {"tp": 1, "fp": 0, "fn": 1}}
    assert variants.counts_by_level({"T1059"}, gold) == {
        "parent": {"tp": 1, "fp": 0, "fn": 1}, "exact": {"tp": 0, "fp": 1, "fn": 2}}


def test_only_the_attack_ids_of_a_bundle_are_read():
    bundle = {"objects": [
        {"type": "attack-pattern", "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1059.001"},
            {"source_name": "capec", "external_id": "CAPEC-1"}]},
        {"type": "malware", "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}]},
        {"type": "attack-pattern"}]}
    assert variants.bundle_techniques(bundle) == {"T1059.001"}
