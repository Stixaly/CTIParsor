"""scripts/check_opencti_preview.py: what it accepts, refuses and reports (#1142).

No OpenCTI runs here: the comparison itself is recorded in docs/eval/opencti-preview-1142.md.
"""
from __future__ import annotations

import json

import pytest

from pipeline.stage5_validation import VALIDATED, validate_bundle
from scripts import check_opencti_preview as check

SEEDED = {seed.key: f"id-{seed.key}" for seed in check.seeds("0")}


def _case(key: str) -> check.Case:
    return next(case for case in check.cases("0") if case.key == key)


def _entry(state: str, **fields) -> dict:
    return {"state": state, **fields}


def test_the_cases_cover_the_four_states_in_a_valid_bundle():
    items = check.cases("0")
    assert {case.state for case in items} == {"new", "joins", "ambiguous", "unverified"}
    assert {case.joins for case in items if case.state == "joins"} <= set(SEEDED)
    assert validate_bundle(json.dumps(check.build_bundle(items, "report"))).status == VALIDATED


@pytest.mark.parametrize("key, entry, node, wrong", [
    ("new-malware", _entry("new"), {"id": "fresh"}, None),
    ("new-malware", _entry("new"), {"id": "id-by-name"}, "announced as new, but the import says joined"),
    ("new-malware", _entry("new"), None, "announced as new, but the import says absent"),
    ("new-malware", _entry("unverified", reason="x"), {"id": "fresh"}, "the preview says unverified"),
    ("new-accent", _entry("new", reason="held with other accents"), {"id": "fresh"}, None),
    ("new-accent", _entry("new"), {"id": "fresh"}, "without its reason"),
    ("joins-name", _entry("joins", opencti_id="id-by-name"), {"id": "id-by-name"}, None),
    ("joins-name", _entry("joins", opencti_id="id-by-name"), {"id": "fresh"}, "did not reach the object"),
    ("joins-name", _entry("joins", opencti_id="id-case"), {"id": "id-by-name"}, "names another object"),
    ("ambiguous-type", _entry("ambiguous"), {"id": "fresh"}, None),
    ("ambiguous-type", _entry("ambiguous", opencti_name="Twin"), {"id": "fresh"}, "must not be given"),
    ("unverified-place", _entry("unverified", reason="not read"), None, None),
    ("unverified-place", _entry("unverified"), None, "without a reason"),
])
def test_judge(key, entry, node, wrong):
    effect = check.effect_of(set(SEEDED.values()), node)
    found = check.judge(_case(key), entry, effect, node, SEEDED)
    assert found == [] if wrong is None else any(wrong in line for line in found)


def test_the_report_says_what_failed_and_leaves_the_stamp_out():
    counts = {"new": 1, "joins": 0, "ambiguous": 0, "unverified": 0}
    part = {"requests": 1, "seconds": 0.1, "counts": counts}
    row = {"case": "new-malware", "type": "malware", "name": "Ctp0 No|va", "aliases": [], "why": "", "preview": "new",
           "reason": None, "announced": None, "import": "joined", "opencti_name": "Ctp0 Old", "opencti_type": "Malware",
           "opencti_aliases": ["Ctp0 Nova"], "wrong": []}
    text = check.markdown({
        "stamp": "0", "opencti_version": "7", "cases": [row], "failures": ["new-malware: wrong"], "created": 0,
        "renamed": [], "gone": [], "preview": {**part, "names": 1},
        "export": {"requests": 2, "seconds": 0.2, "refused": []},
        "bounds": {**part, "names": 1100, "max_requests": 20, "max_seconds": 20.0},
        "unreadable": [{**part, "cause": "closed", "reason": "why"}]})
    assert "Result: FAILED" in text and "- new-malware: wrong" in text
    assert "| new-malware | malware No\\|va | new | joined | Malware Old (aliases Nova) |" in text


@pytest.mark.parametrize("url", ["https://opencti.example.org", "http://10.0.0.1:4000", "http://127.0.0.1.example.org"])
def test_only_a_loopback_instance_is_written_to(url, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(check, "run", lambda *a: pytest.fail("the run started"))
    assert check.main(["--url", url, "--token-file", str(tmp_path / "token")]) == 2
    assert "loopback only" in capsys.readouterr().err


def test_a_database_is_required(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("CTIPARSOR_TEST_DATABASE_URL", raising=False)
    assert check.main(["--token-file", str(tmp_path / "token")]) == 2
    assert "CTIPARSOR_TEST_DATABASE_URL" in capsys.readouterr().err
