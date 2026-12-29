"""The sentences of #960 changed in one way, and how the answers of Stage 3d are sorted."""
import json
import os

import pytest

from evaluation import assertion_changes_960 as ac


def answer(**assertion):
    """A model that quotes the last sentence of the passage and gives this status."""
    def llm(system: str, user: str) -> str:
        case = next(c for c in ac.load() if c["context"] in user)
        quote = next(s for s in case["sentences"].values() if f"{case['context']} {s}" in user)
        status = {"polarity": "affirmed", "modality": "certain", "epoch": "current", "source": "report"} | assertion
        return json.dumps([{"n": 1, "quote": quote, "context": "statement", "assertion": status, "verified": True}])
    return llm


def test_every_passage_has_every_version_and_only_the_sentence_changes():
    cases = ac.load()
    assert {c["language"] for c in cases} == {"en", "fr"}
    for case in cases:
        assert list(case["sentences"]) == list(ac.EXPECTED)
        assert len(set(case["sentences"].values())) == len(ac.EXPECTED)
        source, _, target = case["claim"]
        assert source in case["context"]
        assert all(target in s for s in case["sentences"].values())


@pytest.mark.parametrize("version", [v for v, e in ac.EXPECTED.items() if e == ac.DEFAULT])
def test_a_plain_answer_is_right_on_a_plain_sentence(version):
    row = ac.judge(ac.load()[0], version, answer())
    assert (row["outcome"], tuple(row["status"])) == (ac.RIGHT, ac.DEFAULT)


def test_a_change_that_the_answer_does_not_carry_is_another_status():
    case = ac.load()[0]
    for version in ("denied", "hypothetical", "third_party", "ended", "earlier", "antecedent_wrong"):
        assert ac.judge(case, version, answer())["outcome"] == ac.OTHER, version
    assert ac.judge(case, "denied", answer(polarity="denied"))["outcome"] == ac.RIGHT
    assert ac.judge(case, "ended", answer(epoch="past"))["outcome"] == ac.RIGHT
    assert ac.judge(case, "hypothetical", answer(modality="hypothetical", modality_word="may"))["outcome"] == ac.RIGHT
    absent = answer(modality="hypothetical", modality_word="perhaps")
    assert ac.judge(case, "hypothetical", absent)["outcome"] == ac.REVIEW


def test_a_refusal_is_right_only_when_the_sentence_names_the_other_group():
    def refuse(system: str, user: str) -> str:
        return json.dumps([{"n": 1, "quote": None, "verified": False}])

    case = ac.load()[0]
    assert ac.judge(case, "antecedent_wrong", refuse)["outcome"] == ac.RIGHT
    assert ac.judge(case, "plain", refuse)["outcome"] == ac.REFUSED


def test_a_model_that_does_not_answer_is_an_error():
    assert ac.judge(ac.load()[0], "antecedent_wrong", lambda system, user: "")["outcome"] == ac.ERROR


def test_a_threshold_that_skips_the_model_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("STIX_VERIFY_MIN_RELS", "2")
    with pytest.raises(SystemExit):
        ac.main(["--llm", "auto", "--out", str(tmp_path)])


def test_each_pass_has_its_seed_and_the_table_counts_them(monkeypatch):
    monkeypatch.setenv("LLM_SEED", "13")
    result = ac.run(answer(), draws=2)
    assert {r["seed"] for r in result["rows"]} == {"13", "14"}
    assert os.environ["LLM_SEED"] == "13"
    assert {r["version"] for r in ac.run(answer(), versions=["ended"])["rows"]} == {"ended"}
    n = 2 * len(ac.load())
    shown = ac.markdown(result)
    assert f"| plain | report | {n} | {n} | 0 | 0 | 0 | 0 | – |" in shown
    assert f"| ended | chunk | {n} | 0 | {n} | 0 | 0 | 0 | epoch current ({n}) |" in shown
    assert f"| antecedent_wrong | chunk | {n} | 0 | {n} | 0 | 0 | 0 | kept ({n}) |" in shown
