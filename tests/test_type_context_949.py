"""#949 — one name in four uses: the bench asks the real check, with a scripted model."""
from __future__ import annotations

import json

from evaluation import type_context_949 as bench


def _model(answer):
    """A model that answers (type, quote) for both claims of a text, from the text it is given."""
    def call(system: str, user: str) -> str:
        case = next(c for c in bench.cases() if c.text in user)
        kind, quote = answer(case)
        return json.dumps([{"n": n, "type": kind, "quote": quote} for n in (1, 2)])
    return call


def _first_sentence_with(case):
    return next(s for s in case.text.replace("? ", ". ").split(". ") if case.name in s)


def _perfect(case):
    return ("aucun", None) if case.expected == bench.HELD else (case.expected, _first_sentence_with(case))


def test_the_four_uses_change_the_text_and_not_the_name():
    found = bench.cases()
    assert len(found) == 24 and len({c.text for c in found}) == 24
    assert all(c.name.lower() in c.text.lower() for c in found)
    assert {c.expected for c in found} == {"malware", "tool", bench.HELD}


def test_a_perfect_model_is_right_everywhere_and_an_accepted_type_has_its_sentence():
    out = bench.run(_model(_perfect))
    assert (out["texts"], out["claims"], out["right"]) == (24, 48, 48)
    assert all(row["quote"] and row["name"] in row["quote"] for row in out["rows"] if row["outcome"] != bench.HELD)
    assert out["reasons"] == {"no type established for this name": 24}


def test_a_model_that_types_the_word_and_not_the_use_is_caught():
    out = bench.run(_model(lambda case: ("malware", case.text)))
    assert out["right"] == 12                                             # the malware texts alone
    assert out["outcomes"]["vendor cited / en"] == {"malware": 6}


def test_a_sentence_absent_from_the_text_holds_the_claim_and_says_so():
    out = bench.run(_model(lambda case: ("malware", f"{case.name} is a malware of the worst kind.")))
    assert out["reasons"] == {"quote not found in the text": 48}


def test_the_command_writes_the_rows(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("pipeline.stage3_llm._entity_type_call", _model(_perfect))
    assert bench.main(["--out", str(tmp_path / "out.json")]) == 0
    assert len(json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["rows"]) == 48
    assert "rows" not in json.loads(capsys.readouterr().out)
