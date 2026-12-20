"""Issue #1266 — Stage 3t's `_entity_type_call` must send its prompt with the
document-level ceiling (`_DOC_MAX_PROMPT_LENGTH`, default 300 000), not the
32 000-char `_MAX_PROMPT_LENGTH` default.

The orchestrator builds Stage 3t prompts up to `_DOC_MAX_PROMPT_LENGTH`
(`pipeline/orchestrator.py`: `max_prompt_chars=_DOC_MAX_PROMPT_LENGTH`) with
the report first and the numbered entity list + JSON answer format at the
very end (`_TYPE_VERIFY_USER_TEMPLATE`).  On e487f02d, `_entity_type_call`
calls `_call_llm(system, user)` without `max_prompt_length`, so `_call_llm`
cuts the user message at `_MAX_PROMPT_LENGTH` (32 000) and the tail of any
longer prompt — the entity list and the answer format — never reaches the
model.  Every other document-level pass passes the ceiling explicitly
(enrich_document_relations, coref, 3d verify: `max_prompt_length=_DOC_MAX_PROMPT_LENGTH`).

Red-first: these tests fail on e487f02d with the prompt cut at 32 000 and
pass once `_entity_type_call` passes `max_prompt_length=_DOC_MAX_PROMPT_LENGTH`.

No request leaves the process: `_dispatch_llm` is stubbed.
"""
from __future__ import annotations

from pipeline import stage3_llm as s3
from pipeline.stage3b_validate import TypeCandidate, verify_entity_types

# The tail of a real Stage 3t prompt (`_TYPE_VERIFY_USER_TEMPLATE`): the
# numbered entity list and the JSON answer format sit AFTER the report text,
# so they are exactly what a 32 000-char head-cut slices off.
# NB: no trailing newline — _sanitize_text_for_prompt ends with text.strip().
_TAIL = '\n1. "Nightbell" (claimed: malware)\n2. "APT29" (claimed: threat_actor)'


def _prompt_of_total_length(total: int) -> str:
    """A Stage 3t-shaped user prompt of exactly `total` chars: report first,
    entity list + answer format at the end."""
    assert total > len(_TAIL)
    return "R" * (total - len(_TAIL)) + _TAIL


def _capture_dispatch(monkeypatch) -> list[str]:
    """Stub the provider dispatch; returns the sanitized user prompts seen."""
    sent: list[str] = []
    monkeypatch.setattr(s3, "_dispatch_llm",
                        lambda prov, system, user, sampling, max_tokens:
                        sent.append(user) or "[]")
    return sent


def _spy_sanitizer(monkeypatch) -> list[int]:
    """Wrap _sanitize_text_for_prompt; returns the max_length values it got."""
    seen: list[int] = []
    real = s3._sanitize_text_for_prompt

    def spy(text, max_length=10000):
        seen.append(max_length)
        return real(text, max_length=max_length)

    monkeypatch.setattr(s3, "_sanitize_text_for_prompt", spy)
    return seen


# ── the bug: a 35 000+ char Stage 3t prompt is cut at 32 000 ─────────────────

def test_3t_prompt_over_32k_reaches_the_provider_whole(monkeypatch):
    sent = _capture_dispatch(monkeypatch)
    user = _prompt_of_total_length(35_000)
    assert len(user) > s3._MAX_PROMPT_LENGTH  # 35 000 > 32 000: the issue's premise

    out = s3._entity_type_call("sys", user)

    assert out == "[]"
    assert len(sent) == 1
    assert sent[0] == user  # nothing cut: the entity list at the end survived
    assert sent[0].endswith('2. "APT29" (claimed: threat_actor)')


def test_3t_sanitizer_is_called_with_the_doc_ceiling(monkeypatch):
    _capture_dispatch(monkeypatch)
    seen = _spy_sanitizer(monkeypatch)

    s3._entity_type_call("sys", _prompt_of_total_length(35_000))

    # _call_llm cut at _MAX_PROMPT_LENGTH (32 000) on e487f02d; it must use
    # the document-level ceiling like every other document pass.
    assert seen == [s3._DOC_MAX_PROMPT_LENGTH]
    assert s3._DOC_MAX_PROMPT_LENGTH > s3._MAX_PROMPT_LENGTH


# ── end to end: the orchestrator's 3t call path ──────────────────────────────

def test_orchestrator_3t_path_keeps_the_entity_list_on_a_35k_report(monkeypatch):
    """verify_entity_types(text, candidates, _entity_type_call,
    max_prompt_chars=_DOC_MAX_PROMPT_LENGTH) — the orchestrator's call
    (orchestrator.py:1417-1421).  With a 35 000-char report the built prompt
    is over 32 000 chars; on e487f02d _entity_type_call cuts it at 32 000 and
    the entity list is gone from what the provider receives."""
    sent = _capture_dispatch(monkeypatch)
    text = ("Nightbell is a remote access trojan. " * 900)[:35_000] + " APT29 is a threat actor."
    candidates = [TypeCandidate(name="Nightbell", entity_type="malware"),
                  TypeCandidate(name="APT29", entity_type="threat_actor")]

    verify_entity_types(text, candidates, s3._entity_type_call,
                        enabled=True, max_prompt_chars=s3._DOC_MAX_PROMPT_LENGTH)

    assert len(sent) == 1
    prompt_seen = sent[0]
    assert len(prompt_seen) > s3._MAX_PROMPT_LENGTH
    # the entity list and the JSON format at the end of the template reached
    # the model — they are what the 32 000 cut removed on e487f02d
    assert '1. "Nightbell" (claimed: malware)' in prompt_seen
    assert prompt_seen.rstrip().endswith("]")


# ── edge cases ───────────────────────────────────────────────────────────────

def test_3t_prompt_just_over_32k_keeps_its_tail(monkeypatch):
    sent = _capture_dispatch(monkeypatch)
    user = _prompt_of_total_length(s3._MAX_PROMPT_LENGTH + 1)  # 32 001 chars
    assert len(user) == s3._MAX_PROMPT_LENGTH + 1

    s3._entity_type_call("sys", user)

    assert sent[0] == user


def test_3t_prompt_over_the_doc_ceiling_is_still_cut_at_the_doc_ceiling(monkeypatch):
    """The fix passes a ceiling, it does not remove it: a prompt beyond
    _DOC_MAX_PROMPT_LENGTH is still truncated there (head kept)."""
    sent = _capture_dispatch(monkeypatch)
    user = _prompt_of_total_length(s3._DOC_MAX_PROMPT_LENGTH + 500)

    s3._entity_type_call("sys", user)

    assert len(sent[0]) == s3._DOC_MAX_PROMPT_LENGTH
    assert not sent[0].endswith(_TAIL)


def test_3t_short_prompt_is_untouched(monkeypatch):
    sent = _capture_dispatch(monkeypatch)
    user = "short report\n" + _TAIL

    s3._entity_type_call("sys", user)

    assert sent[0] == user


def test_3t_uses_the_configured_doc_ceiling_not_a_literal(monkeypatch):
    """LLM_DOC_MAX_PROMPT_LENGTH is read into the module constant at import
    time; the call site must read that constant, so an env-configured value
    flows through instead of a hardcoded 300 000."""
    _capture_dispatch(monkeypatch)
    monkeypatch.setattr(s3, "_DOC_MAX_PROMPT_LENGTH", 123_456)
    seen = _spy_sanitizer(monkeypatch)

    s3._entity_type_call("sys", _prompt_of_total_length(35_000))

    assert seen == [123_456]


def test_default_ceilings_are_the_issue_premise():
    assert s3._MAX_PROMPT_LENGTH == 32_000
    assert s3._DOC_MAX_PROMPT_LENGTH == 300_000
