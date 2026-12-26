"""The language the scanned pages are OCR'd in (#1452, ADR-0155): OCR_LANG, an administrable setting that is not in
the registry of api/admin_settings.py, as the provider and its model are not (api/llm_choice.py, #1450).

OCR_LANG is `auto` (each page in the languages of its script, the default) or Tesseract's language codes joined by
`+`, as `eng+fra`.  The format is checked wherever a set is checked (`check`).  Whether the workers' Tesseract has
data for those languages is checked only when a set is previewed or saved (`check_workers`), against the OCR state
the workers published.  A job applies the revision it was submitted with and never re-checks it: its worker may
not be one that answered.
"""
from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

from pipeline.llm_diagnostic import MAX_OCR_LANGUAGES

KEY = "OCR_LANG"
#: Each page is read in the languages of its script (stage1_ingestion.OCR_LANG_AUTO).
AUTO = "auto"
#: The states that list Tesseract's languages; the others say nothing about them.
_LISTED = ("ok", "language_missing")
#: One Tesseract language code, and at most ten joined by `+`.
_LANGUAGE = r"[A-Za-z_]{3,20}"
_LANGUAGES = re.compile(rf"{_LANGUAGE}(?:\+{_LANGUAGE}){{0,9}}")


def check(values: Mapping[Any, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """(clean, errors) for OCR_LANG in `values`: the value as written when it is `auto` or a list of language codes
    with no repeat, else why it is refused.  Nothing when the set does not hold it.  `auto` stands alone."""
    if KEY not in values:
        return {}, {}
    value = values[KEY]
    if not isinstance(value, str):
        return {}, {KEY: "must be text"}
    if value == AUTO:
        return {KEY: AUTO}, {}
    languages = value.split("+")
    if not _LANGUAGES.fullmatch(value) or AUTO in (lang.lower() for lang in languages):
        return {}, {KEY: "must be auto, or Tesseract language codes joined by + (eng, or eng+fra), ten at most"}
    # Tesseract's codes are lowercase: `eng+ENG` names one language twice (#1560).
    if len({lang.lower() for lang in languages}) != len(languages):
        return {}, {KEY: "names a language twice"}
    return {KEY: value}, {}


def effective(values: Mapping[str, Any], environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The OCR_LANG a new analysis reads with the overrides `values`, where it comes from (`revision`, `deployment`
    when the environment sets it, else `default`), and what the environment gives on its own."""
    env = os.environ if environ is None else environ
    deployment = (env.get(KEY) or "").strip() or AUTO
    if KEY in values:
        return {"value": str(values[KEY]), "source": "revision", "deployment_value": deployment}
    source = "deployment" if (env.get(KEY) or "").strip() else "default"
    return {"value": deployment, "source": source, "deployment_value": deployment}


def change(active: Mapping[str, Any], clean: Mapping[str, Any],
           environ: Mapping[str, str] | None = None) -> dict[str, str] | None:
    """The OCR_LANG a new analysis reads before and after a set, or None when it does not change."""
    old, new = effective(active, environ)["value"], effective(clean, environ)["value"]
    return None if old == new else {"old": old, "new": new}


def check_workers(value: str, states: Sequence[Mapping[str, Any] | None]) -> tuple[dict[str, str], list[str]]:
    """(errors, notes) of OCR_LANG `value` against the OCR state each running worker published (None: one that
    published none).  A language with no data on one worker refuses the set, and the error names it.  A state whose
    engine is missing or whose languages cannot be listed says nothing about them, and neither does no state at
    all: each is a note, not a refusal.  `auto` is always accepted."""
    if value == AUTO:
        return {}, []
    if not states:
        return {}, ["no worker has published its OCR state: the languages are not checked against Tesseract"]
    absent: set[str] = set()
    notes: list[str] = []
    for state in states:
        status = state.get("status") if state is not None else None
        if state is None or status not in _LISTED:
            notes.append(f"a worker's OCR state is {status or 'missing'}: the languages are not checked on it")
            continue
        installed = set(state.get("installed_languages") or [])
        unlisted = [lang for lang in value.split("+") if lang not in installed]
        if len(installed) >= MAX_OCR_LANGUAGES and unlisted:
            # A cut list: a language it does not name may still be installed.
            notes.append(f"a worker lists {MAX_OCR_LANGUAGES} languages: {', '.join(unlisted)} is not checked on it")
        else:
            absent.update(unlisted)
    if absent:
        return {KEY: f"Tesseract on a worker has no data for {', '.join(sorted(absent))}: "
                     "install its tesseract-ocr-<lang> package"}, notes
    return {}, notes
