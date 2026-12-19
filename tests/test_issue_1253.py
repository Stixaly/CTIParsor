"""Issue #1253: the credential redaction of probe errors is linear-time.

`_redact` (pipeline/vlm.py, and its twin pipeline/llm_diagnostic.py) masks
anything that looks like a credential in a probe error before it leaves the
process as a reason (ADR-0112).  Two defects, measured in the issue:

- the patterns were compiled with `re.compile` directly, outside
  `compile_pattern` (ADR-0049), so no RE2 linear-time guarantee;
- the third one, `[a-z0-9._%+-]+:[^/@\\s]+@`, is quadratic under stdlib `re`
  on input without `@`: 3.5 s for 32 000 characters, and `_redact` was called
  on untruncated error text (vlm.py's probe/read paths).

The fix compiles the patterns through `compile_pattern` (RE2 accepts them)
and truncates the text to `_REDACT_MAX_CHARS` before the patterns run, so
even the stdlib fallback (`re`, when google-re2 is absent) is bounded.  This
module pins the timing on the issue's input, the masking cases already
covered by tests/test_edge_939.py, and the truncation's edge cases.
"""
from __future__ import annotations

import time

import pytest

from pipeline import llm_diagnostic, vlm

#: The input the issue measured (3.5 s for the 32 000-character prefix of it).
QUADRATIC_INPUT = "a" * 100_000 + ":" + "b" * 100_000
BUDGET_S = 0.100        # the issue's bar: under 100 ms

_REDACTORS = [vlm._redact, llm_diagnostic._redact]


def test_redact_finishes_in_under_100_ms_on_the_issue_input():
    """`_redact("a"*100_000 + ":" + "b"*100_000)` in less than 100 ms, in both
    modules.  On e487f02d the third pattern re-scans the tail from every start
    position: minutes on this input."""
    for redact in _REDACTORS:
        start = time.perf_counter()
        out = redact(QUADRATIC_INPUT)
        elapsed = time.perf_counter() - start
        assert isinstance(out, str)
        assert elapsed < BUDGET_S, (
            f"{redact.__module__}._redact took {elapsed:.3f} s on 200 000 "
            f"characters (budget {BUDGET_S:.3f} s) — the user:pass@ pattern is "
            "quadratic without '@' and the text is not truncated"
        )


@pytest.mark.parametrize("nasty", [
    "Bearer sk-ant-ISSUE1253",
    "authorization: Bearer sk-ant-ISSUE1253",
    "api_key=sk-ant-ISSUE1253",
    "API-KEY: sk-ant-ISSUE1253",
    "token: 'sk-ant-ISSUE1253'",
    'secret="sk-ant-ISSUE1253"',
    "password: sk-ant-ISSUE1253",
    "passwd=sk-ant-ISSUE1253",
    "http://user:sk-ant-ISSUE1253@127.0.0.1:8000/v1",
    "see http://user:sk-ant-ISSUE1253@host.example/path now",
])
def test_redact_still_masks_every_credential_shape(nasty):
    """The masking cases of tests/test_edge_939.py section 8, on both modules:
    the key never survives, whatever shape carries it."""
    for redact in _REDACTORS:
        out = redact(nasty)
        assert "sk-ant-ISSUE1253" not in out, (redact.__module__, nasty, out)
        assert "<redacted>" in out, (redact.__module__, nasty, out)


def test_redact_leaves_plain_text_alone():
    text = "HTTP 500: the model server is unreachable on 127.0.0.1:8000/v1"
    for redact in _REDACTORS:
        assert redact(text) == text
        assert redact("") == ""


# ── The truncation (the bound that makes the stdlib fallback safe) ─────────

def test_redact_truncates_long_error_text():
    """A probe error longer than `_REDACT_MAX_CHARS` is cut before the
    patterns run: the served reason stays short and the regex work is
    bounded even when google-re2 is absent and `re` is used."""
    for module in (vlm, llm_diagnostic):
        cap = module._REDACT_MAX_CHARS
        out = module._redact("x" * (cap + 10_000))
        assert out == "x" * cap


def test_redact_masks_a_credential_inside_the_kept_prefix():
    for module in (vlm, llm_diagnostic):
        cap = module._REDACT_MAX_CHARS
        text = "y" * (cap - 100) + " api_key=sk-ant-ISSUE1253 " + "z" * 5_000
        out = module._redact(text)
        assert "sk-ant-ISSUE1253" not in out
        assert "<redacted>" in out
        assert len(out) <= cap + len("<redacted>")


def test_redact_drops_a_credential_past_the_cut_instead_of_leaking_it():
    """Truncation cuts the tail entirely, so a credential beyond
    `_REDACT_MAX_CHARS` is removed with it rather than served."""
    for module in (vlm, llm_diagnostic):
        cap = module._REDACT_MAX_CHARS
        text = "y" * (cap + 500) + " api_key=sk-ant-ISSUE1253"
        out = module._redact(text)
        assert "sk-ant-ISSUE1253" not in out
        assert len(out) <= cap


# ── The patterns went through compile_pattern (ADR-0049) ─────────────────────

def test_re2_accepted_the_patterns_when_it_is_installed():
    """No `_CREDENTIAL_PATTERNS` entry in regex_safety.FALLBACKS: RE2 compiled
    them (linear time in production).  Without google-re2 the list stays empty
    and this passes trivially; in CI it pins that RE2 accepts all three."""
    from pipeline import regex_safety

    offenders = sorted(
        (module, pattern[:60]) for module, pattern in regex_safety.FALLBACKS
        if module in ("pipeline.vlm", "pipeline.llm_diagnostic")
    )
    assert offenders == [], f"RE2 refused these patterns: {offenders}"


def test_the_patterns_are_re2_objects_when_re2_is_installed():
    re2 = pytest.importorskip("re2")
    for module in (vlm, llm_diagnostic):
        for pat in module._CREDENTIAL_PATTERNS:
            assert type(pat).__module__ == "re2", (module.__name__, pat.pattern[:60])
            assert isinstance(pat, re2.Pattern)
