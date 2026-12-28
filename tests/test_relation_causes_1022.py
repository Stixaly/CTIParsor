"""The frozen pairs of #1022: one wrong relationship and its right neighbour for each cause."""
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
    assert f"| all, of {n} | {n} / 0 |" in shown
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
    assert "| 2 / 0 | 0 / 2 | 0 / 2 |" in rc.markdown(causes)
