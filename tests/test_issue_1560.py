"""OCR_LANG refuses one language named twice in another case (#1560).

The duplicate check compared the codes as written, so `eng+ENG` was saved. Tesseract's codes are
lowercase, so both name the same language, and a job that applies the saved value fails its OCR step.
"""
from __future__ import annotations

from api import ocr_choice


def test_a_language_named_twice_in_another_case_is_refused_issue_1560():
    clean, errors = ocr_choice.check({"OCR_LANG": "eng+ENG"})
    assert clean == {}
    assert ocr_choice.KEY in errors


def test_two_different_languages_are_still_accepted_issue_1560():
    assert ocr_choice.check({"OCR_LANG": "eng+fra"}) == ({"OCR_LANG": "eng+fra"}, {})
