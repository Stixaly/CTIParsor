"""The study of a score other than the producer's (#934): the target, the held-out families, the measures."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from evaluation import selective_export_934 as se


def _c(name: str, *, family: str = "a", right: bool = False, score: float | None = 0.9, **fields) -> se.Candidate:
    values: dict = {"verb": "uses", "ends": "malware → tool", "mode": "stated", "label": "reported", "evidence": True}
    return se.Candidate(document=family, family=family, triple=(name, "uses", "x"), score=score, right=right,
                        **{**values, **fields})


# ── the target ───────────────────────────────────────────────────────────────

def _run(tmp_path: Path) -> tuple[Path, Path]:
    """A report whose bundle holds an alias, the same relationship twice, and an indicator that the gold lacks."""
    gold = tmp_path / "gold" / "r1"
    gold.mkdir(parents=True)
    (gold / "source.txt").write_text("APT99, also called Gray Fox, uses FooRat.", encoding="utf-8")
    (gold / "gold.json").write_text(json.dumps({
        "doc_id": "r1", "format": 2, "status": "gold", "layers": ["entities", "relations"],
        "entities": [{"type": "threat_actor", "value": "APT99", "aliases": ["Gray Fox"]},
                     {"type": "malware", "value": "FooRat"}, {"type": "malware", "value": "BarRat"}],
        "relations": [{"source": "APT99", "type": "uses", "target": "FooRat", "assertion": "stated"},
                      {"source": "APT99", "type": "uses", "target": "BarRat", "assertion": "stated"}]}),
        encoding="utf-8")

    def obj(kind: str, n: int, **fields) -> dict:
        return {"type": kind, "id": f"{kind}--00000000-0000-4000-8000-{n:012d}", **fields}

    def rel(n: int, source: dict, verb: str, target: dict, **fields) -> dict:
        return obj("relationship", n, relationship_type=verb, source_ref=source["id"], target_ref=target["id"],
                   confidence=90, **fields)

    fox, apt = obj("threat-actor", 1, name="Gray Fox"), obj("threat-actor", 2, name="APT99")
    rat = obj("malware", 3, name="FooRat")
    ioc = obj("indicator", 4, name="bad.example", pattern="[domain-name:value = 'bad.example']", pattern_type="stix")
    bundle = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000009", "objects": [
        fox, apt, rat, ioc, rel(5, fox, "uses", rat, x_evidence_label="reported"),
        rel(6, apt, "uses", rat, x_evidence_label="inferred"), rel(7, ioc, "indicates", rat)]}
    run = tmp_path / "run"
    (run / "docs").mkdir(parents=True)
    (run / "bundles").mkdir()
    raw = json.dumps(bundle).encode()
    (run / "bundles" / "r1.json").write_bytes(raw)
    (run / "run.json").write_text(json.dumps({"format": 2}), encoding="utf-8")
    (run / "docs" / "r1.json").write_text(json.dumps({
        "bundle_file": "bundles/r1.json", "bundle_sha256": hashlib.sha256(raw).hexdigest(), "validation": "validated",
        "ledger": {"relationships": [], "objects": {}}}), encoding="utf-8")
    return run, tmp_path / "gold"


def test_the_target_is_the_official_one_for_an_alias_a_repeat_and_an_absent_indicator(tmp_path):
    found, gold, documents = se.read(*_run(tmp_path))
    assert sorted((c.verb, c.right) for c in found) == [("indicates", False), ("uses", True)]
    assert (gold, documents) == (2, ["r1"])
    assert next(c.label for c in found if c.right) == "reported"            # the first of the two


def test_a_count_that_differs_from_the_official_scorer_stops_the_program(tmp_path, monkeypatch):
    monkeypatch.setattr(se, "official_counts", lambda projection, doc: (0, 0, 0))
    with pytest.raises(SystemExit, match="differ from the official"):
        se.read(*_run(tmp_path))


def _readings(**verdicts: str) -> dict:
    return {"run": "run", "relations": [
        {"id": n, "document": "a", "triple": [n, "uses", "x"], "in_gold": False, "automatic": None, "kind": "k",
         "readers": [{"verdict": v, "cause": None}] * 2,
         "arbitration": {"verdict": v, "cause": None} if v == "undecidable" else None} for n, v in verdicts.items()]}


def test_the_readers_replace_the_gold_and_an_undecidable_leaves():
    found = [_c("g", right=True), _c("w"), _c("r"), _c("u")]
    kept, undecidable = se.apply_readings(found, _readings(g="wrong", w="wrong", r="right", u="undecidable"))
    assert [(c.triple[0], c.right) for c in kept] == [("g", False), ("w", False), ("r", True)]
    assert undecidable == 1
    with pytest.raises(SystemExit, match="no reading"):
        se.apply_readings(found, _readings(g="right"))


# ── the held-out families ────────────────────────────────────────────────────

def test_a_family_is_never_in_the_fit_applied_to_it():
    found = [_c(f"{f}{i}", family=f) for f in "abc" for i in range(2)]
    seen: list[set[str]] = []

    def fit(train):
        seen.append({c.family for c in train})
        return lambda c: 0.5

    se.out_of_family(fit, found, found)
    assert sorted(map(sorted, seen)) == [["a", "b"], ["a", "c"], ["b", "c"]]
    seen.clear()
    se.route(found, fit, 0.9, gold=6, documents=3)
    # for each family held out: the two inner fits, on one other family each, then the fit on both
    assert sorted(map(sorted, seen)) == sorted([["b"], ["c"], ["b", "c"], ["a"], ["c"], ["a", "c"], ["a"], ["b"],
                                                ["a", "b"]])


def test_the_drift_holds_out_the_family_in_the_other_run_too():
    old = [_c(f"{f}{i}", family=f, right=f == "a") for f in "abc" for i in range(4)]
    new = [_c("n", family="a", right=True), _c("m", family="b")]
    out = se.drift(old, new)["constant"]
    # a: fitted on b and c, all wrong → 0 for a right one; b: fitted on a and c, half right → 0.5 for a wrong one
    assert (out["n"], out["brier"]) == (2, 0.625)


def test_what_two_runs_both_found_is_compared_with_the_rest():
    first = [_c("x", right=True), _c("y"), _c("t", family="b", mode="transitive")]
    second = [_c("x", right=True, score=0.5), _c("z", right=True, family="b"), _c("t", family="b", mode="transitive")]
    found = se.concordance(first, second)
    assert (found["all"]["both"], found["all"]["one"]) == ({"n": 2, "right": 1}, {"n": 2, "right": 1})
    assert (found["stated"]["both"], found["stated"]["one"]) == ({"n": 1, "right": 1}, {"n": 2, "right": 1})
    assert found["all"]["difference"] == 0 and found["stated"]["difference"] == 0.5
    assert found["stated"]["by_family"]["b"] == {"both": [0, 0], "one": [1, 1]}
    assert se.concordance(first, first)["all"]["difference"] == 0                 # nothing to compare with


def test_the_readers_can_judge_what_two_runs_share_and_the_unread_leaves():
    first, second = [_c("g"), _c("w"), _c("u"), _c("new")], [_c("g"), _c("w", ends="tool → tool"), _c("r")]
    found = se.concordance(first, second, _readings(g="right", w="wrong", r="right", u="undecidable"))["stated"]
    assert (found["both"], found["one"]) == ({"n": 2, "right": 1}, {"n": 1, "right": 1})


def test_a_logistic_fit_finds_the_feature_that_matters():
    found = [_c(f"{f}{i}", family=f, right=i % 2 == 0, mode="stated" if i % 2 == 0 else "transitive")
             for f in "abc" for i in range(20)]
    predict = se.ESTIMATORS["score + producer"](found)
    assert predict(_c("x", mode="stated")) > 0.8 > 0.2 > predict(_c("x", mode="transitive"))
    assert 0.2 < predict(_c("x", mode="never seen")) < 0.8


# ── the measures ─────────────────────────────────────────────────────────────

def test_quality_on_a_case_worked_by_hand():
    out = se.quality([_c("1", right=True), _c("2")], [0.8, 0.8])
    assert (out["ece"], out["brier"]) == (0.3, 0.34)                        # |0.5-0.8| ; (0.04+0.64)/2
    assert out["diagram"] == [{"from": 0.8, "n": 2, "right": 1, "mean": 0.8, "precision": 0.5}]


def test_a_certain_and_wrong_probability_keeps_the_log_loss_finite():
    assert se.quality([_c("1")], [1.0])["log_loss"] == pytest.approx(4.6052)


def test_the_risk_curve_rewards_the_order_and_not_the_ties():
    found = [_c("1", right=True), _c("2")]
    assert se.curve_area(found, [0.5, 0.5]) == pytest.approx(0.5)
    assert se.curve_area(found, [0.9, 0.1]) < 0.5 < se.curve_area(found, [0.1, 0.9])
    assert se.precision_at(found, [0.9, 0.1], 0.5) == 1.0


def test_an_order_that_only_opposes_the_families_changes_nothing_within_them():
    found = [_c("1", right=True), _c("2", right=True), _c("3", family="b"), _c("4", family="b")]
    assert se.curve_area(found, [0.1, 0.1, 0.9, 0.9]) > se.curve_area(found, [0.5] * 4)
    assert se.area_within(found, [0.1, 0.1, 0.9, 0.9]) == se.area_within(found, [0.5] * 4) == 0.5


def test_the_thresholds_keep_the_target_and_the_right_ones():
    found = [_c(str(i), right=i < 8) for i in range(10)]
    ps = [0.9 - i / 20 for i in range(10)]
    assert se.export_threshold(found, ps, 1.0) == pytest.approx(ps[7])
    assert se.export_threshold([_c("w")], [0.9], 0.5) is None
    assert se.reject_threshold(found, ps) == pytest.approx(ps[7])           # below it, only the two wrong ones


def test_the_sample_sizes():
    rows = se.sample_sizes(0.0, 40)
    assert [r["independent"] for r in rows] == [29, 59, 149, 299]
    assert se.sample_sizes(0.2, 40)[0]["clustered"] == 256                  # 29 x (1 + 39 x 0.2)


def test_alike_families_have_no_correlation_and_opposite_ones_a_full_one():
    mixed = [_c(f"{f}{i}", family=f, right=i % 2 == 0) for f in "ab" for i in range(10)]
    apart = [_c(f"{f}{i}", family=f, right=f == "a") for f in "ab" for i in range(10)]
    assert se.intra_family_correlation(mixed) == 0.0
    assert se.intra_family_correlation(apart) == 1.0


def test_the_interval_is_a_point_when_every_family_says_the_same():
    found = [_c(f"{f}{i}", family=f, right=i == 0) for f in "abc" for i in range(2)]
    assert se.interval(found, lambda ids: sum(found[i].right for i in ids) / len(ids)) == [0.5, 0.5]


def test_a_run_of_two_families_is_refused():
    with pytest.raises(SystemExit, match="three families"):
        se.analyse([_c("1"), _c("2", family="b")], 2, 2)


def test_the_report_counts_what_has_no_score_apart(monkeypatch):
    monkeypatch.setattr(se, "RESAMPLES", 40)
    found = [_c(f"{f}{i}", family=f, right=i < 3, score=0.9 - i / 10) for f in "abcd" for i in range(5)]
    out = se.analyse([*found, _c("none", score=None)], 12, 4)
    assert (out["found"], out["without_score"], out["right"]) == (21, 1, 12)
    for estimator in out["estimators"].values():
        for r in estimator["routes"]:
            assert r["exported"] + r["review"] + r["rejected"] == 20


def test_the_command_reads_the_run_that_the_readings_name(tmp_path, monkeypatch, capsys):
    found = [_c(f"{f}{i}", family=f, right=i > 1, score=0.7 + i / 20) for f in "abc" for i in range(4)]
    monkeypatch.setattr(se, "read", lambda path, gold: (found, 6, ["a", "b", "c"]))
    data = _readings()
    data["relations"] = [{"id": c.triple[0], "document": c.document, "triple": list(c.triple), "in_gold": c.right,
                          "automatic": None, "kind": "k", "readers": [{"verdict": "right", "cause": None}] * 2,
                          "arbitration": None} for c in found]
    path = tmp_path / "readings.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert se.main(["--run", "x/run", "--run", "x/other", "--readings", str(path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert (list(out["read"]), out["read"]["run"]["right"], out["runs"]["run"]["right"]) == (["run"], 12, 6)
    with pytest.raises(SystemExit, match="not one of the --run"):
        se.main(["--run", "x/other", "--readings", str(path)])
