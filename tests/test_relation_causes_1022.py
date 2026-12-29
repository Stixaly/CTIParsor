"""The frozen pairs of #1022: one wrong relationship and its right neighbour for each cause."""
import json
import re
from collections import Counter

from evaluation import relation_causes_1022 as rc
from evaluation import verifier_arms_960 as arms


def test_every_cause_has_a_right_and_a_wrong_one_in_both_languages():
    cases = rc.load()
    assert len({c["id"] for c in cases}) == len(cases)
    assert set(Counter((c["cause"], c["language"]) for c in cases).values()) == {1}
    assert {c["language"] for c in cases if c["cause"] == "wrong_direction"} == {"en", "fr"}
    assert len({c["cause"] for c in cases}) * 2 == len(cases)
    for c in cases:
        assert c["right"] != c["wrong"]
        for name in {*c["right"][::2], *c["wrong"][::2]}:
            # both ends are in the passage: the check of the names alone cannot tell the two apart
            assert re.search(rf"\b{re.escape(name)}\b", c["text"]), (c["id"], name)


def test_the_check_of_the_names_keeps_both(tmp_path, capsys):
    assert rc.main(["--out", str(tmp_path / "out")]) == 0
    shown = capsys.readouterr().out
    n = len(rc.load())
    assert f"| all | {n} | {n} / 0 |" in shown
    assert (tmp_path / "out" / "causes.json").exists()


def test_a_check_that_refuses_everything_does_not_look_good():
    cases = rc.load()[:2]
    report = {"barrieres": {"3b": {"state": rc.vb.MESUREE}, "3d": {"state": rc.vb.MESUREE},
                            "3e": {"state": rc.vb.NON_MESUREE}},
              "items": [{"doc_id": c["id"], "vrai": right, "verdicts": {
                  "3b": rc.vb.RETENU, "3d": rc.vb.REJETE if c is cases[0] or not right else rc.vb.ERREUR}}
                  for c in cases for right in (True, False)]}
    causes = rc.by_cause(report, cases)
    assert causes[cases[0]["cause"]]["3d"] == [[arms.REFUSED, arms.REFUSED], [arms.ERROR, arms.REFUSED]]
    shown = rc.markdown(causes)
    assert "| all | 1 | 1 / 0 | 0 / 1 | 0 / 1 |" in shown                      # the passage in error leaves every arm
    assert "1 of 2 passages left out" in shown


def test_the_right_one_does_not_always_come_first(tmp_path):
    names = [r["id"].rsplit("-", 1)[1] for r in rc.write_set(rc.load(), tmp_path)["relations"]][::2]
    assert set(names) == {"right", "wrong"}


def test_a_denial_that_the_check_recognised_is_a_wrong_one_stopped(tmp_path):
    def model(system, user):
        if "List every relationship" in user:
            return "[]"
        claims = [line for line in user.splitlines() if line[:1].isdigit() and '"' in line]
        rows = []
        for n, claim in enumerate(claims, start=1):
            denied = "FrostBarge" in claim
            quote = "White Sedge did not use the wiper FrostBarge" if denied else \
                "White Sedge used the stealer LoamKey to collect passwords"
            rows.append({"n": n, "verified": True, "quote": quote,
                         "assertion": {"polarity": "denied" if denied else "affirmed"}})
        return json.dumps(rows)
    cases = [c for c in rc.load() if c["id"] == "negation-en"]
    report = rc.vb.run_bench(gold_root=tmp_path, llm_mode="auto", llm_fn=model, lectures=rc.write_set(cases, tmp_path))
    assert rc.by_cause(report, cases)["negation_error"]["3d"] == [[arms.KEPT, arms.MARKED]]
