"""
Stage 3f, select mode — choose the techniques a passage shows, or none (ADR-0072).

Stage 3f's verify mode (`stage3f_ttp_verify`) checks the Stage 3 LLM's
techniques after the fact, trusts a high-confidence Stage 2c match without
asking, and keeps every claim when its call fails or cannot be parsed.  Stage
2c's matches reach the bundle with no check at all (Stage 3c seeds them), and
on AnnoCTR dev they are 55% of the predicted techniques at 0.16 precision.

Select mode inverts the contract.  Nothing becomes a technique without this
step:

  candidates  = the chunk's retrieved techniques (pipeline.ttp_retrieval)
              + the Stage 3 LLM's own proposals for the chunk
  selection   = one LLM call per chunk: pick the candidates the text shows
                being USED — several, or none — each with an exact quote
  validation  = code, not the model: JSON of the expected shape, an id that is
                one of the candidates, a quote found verbatim in the chunk, one
                entry per id.  A failed or unparseable call validates nothing:
                every candidate is returned for review, never kept by default.
                An answer cut off inside its list (the output-token ceiling)
                keeps its complete choices, validated the same way; the
                candidates it never reached are returned for review.

A retrieved procedure example explains what a candidate looks like; the prompt
says it is never evidence of what happened in the report.  An exact quote only
proves the words exist — whether they support the technique is still judged by
a person on a sample (`python -m evaluation support-sample`).

Configuration:
  TTP_MODE=select                 — this path, the default (verify: the September baseline)
  TTP_SELECT_MIN_QUOTE_WORDS=3    — shorter quotes are returned for review
  TTP_SELECT_MAX_OUTPUT_TOKENS    — the selection call's output ceiling, never
                                    above LLM_MAX_OUTPUT_TOKENS; unset: 4096 on
                                    vLLM with thinking off, else the global one
  TTP_DEFINITION_CHARS=180        — how much of a candidate's ATT&CK definition
                                    the prompt shows (0: the full definition,
                                    index-bounded; positive values ceiled at 4000)
  TTP_HINT_CHARS=160              — same, for the retrieved/llm passage and example,
                                    ceiled at 2000: a passage is report text outside
                                    the spotlight markers, never quoted in full
  TTP_PARENT_FALLBACK=0            — a selected sub-technique whose parent was
                                    offered but not selected falls back to the
                                    parent (#935: the excerpt did not distinguish
                                    the sub — the prompt's own rule).  OFF by
                                    default: the correction is measured and
                                    published (exact F1 +0.144, paired 95% CI
                                    [+0.078, +0.214] on AnnoCTR dev,
                                    docs/eval/ttp-exact-id-935-981.md); flipping
                                    the default is a separate decision
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Sequence

from pydantic import BaseModel, ConfigDict, Field

from api.logging_config import get_logger
from models.schemas import EvidenceLabel
from pipeline import attack_data
from pipeline.env_flags import env_bool, env_bounded_int
from pipeline.llm_parse import (
    JsonScan,
    ScanExhausted,
    fit_report,
    model_response_schema,
    response_schema_ctx,
)
from pipeline.regex_safety import compile_pattern
from pipeline.ttp_retrieval import TtpCandidate

logger = get_logger(__name__)

_ID_RE = compile_pattern(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
# JSON's own whitespace, the same under RE2 and `re`.
_SELECTED_RE = compile_pattern(r'"selected"[ \t\r\n]*:[ \t\r\n]*\[')
_DEFINITION_CHARS = 180
_HINT_CHARS = 160
_PARENT_FALLBACK = False
_MIN_RETRIEVED = 5      # retrieved candidates always offered, prompt limit or not
# Hard ceilings on the clip lengths (secrev-935): the flags are rerun-overridable
# and accept values up to 256 characters, so an unceiled TTP_HINT_CHARS=9…9 would
# copy each quoted passage whole into the prompt — and a passage is report text
# sitting OUTSIDE the spotlight markers ({candidates} is a separate field of the
# template), where the spotlighting rule does not apply.
_MAX_DEFINITION_CHARS = 4000   # the index stores ~300 chars per definition anyway
_MAX_HINT_CHARS = 2000         # passage/example quote: never the full text


def definition_chars() -> int:
    """How much of a candidate's ATT&CK definition the prompt shows: TTP_DEFINITION_CHARS,
    180 by default (about the first sentence).  0 or negative: the full definition
    (#981 measures the variants one at a time) — the index bounds it; a positive value
    is ceiled at _MAX_DEFINITION_CHARS."""
    v = env_bounded_int("TTP_DEFINITION_CHARS", default=_DEFINITION_CHARS)
    return v if v <= 0 else min(v, _MAX_DEFINITION_CHARS)


def hint_chars() -> int:
    """Same for the retrieved passage and the ATT&CK example: TTP_HINT_CHARS, 160 by
    default, ceiled at _MAX_HINT_CHARS — 0/negative mean the ceiling, never the full
    text, because the passage is report text outside the spotlight markers."""
    v = env_bounded_int("TTP_HINT_CHARS", default=_HINT_CHARS)
    return _MAX_HINT_CHARS if v <= 0 else min(v, _MAX_HINT_CHARS)


def parent_fallback() -> bool:
    """TTP_PARENT_FALLBACK (#935): a selected sub-technique whose parent was
    offered but not selected falls back to the parent.  OFF by default — no
    default is adopted on the ticket's say-so alone: the correction is measured
    and published (docs/eval/ttp-exact-id-935-981.md), and flipping the
    default is a separate decision."""
    return env_bool("TTP_PARENT_FALLBACK", default=_PARENT_FALLBACK)

OK, TRUNCATED, FAILED, UNPARSED, NOTHING = "ok", "truncated", "failed", "unparsed", "nothing_to_select"


class TtpReview(BaseModel):
    """A candidate nobody could decide: kept out of the bundle, shown to a person."""
    attack_id: str
    name: str = ""
    reason: str
    evidence_quote: str | None = None
    sources: list[str] = Field(default_factory=list)


class Selection(BaseModel):
    status: str                                   # ok | truncated | failed | unparsed | nothing_to_select
    selected: list = Field(default_factory=list)  # TTPExtracted, validated
    review: list[TtpReview] = Field(default_factory=list)
    rejected: int = 0                             # model answers that failed validation
    definitions_missing: bool = False             # the ATT&CK definitions did not load for this call (#981)


class _SelectionItem(BaseModel):
    """One choice of a 3f select answer — the shape the provider is
    constrained to (issue #955)."""
    model_config = ConfigDict(extra="forbid")
    attack_id: str
    evidence_quote: str
    reason: str = ""


class _SelectionAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    selected: list[_SelectionItem]


#: A well-formed ATT&CK id.  Only such ids may enter the enum of the schema
#: sent to the provider: a candidate id is model output upstream
#: (llm_proposals_as_candidates validates it against the ATT&CK index), and
#: any other string would travel to the external provider inside the request
#: body — an injection / egress surface this function must not open itself.
_ATTACK_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


def selection_response_schema(candidate_ids) -> dict:
    """The 3f selection answer (issue #955): {"selected": [...]}, with
    `attack_id` limited to this call's candidates — the closed ATT&CK id
    list.  Built per call, since the candidates are per chunk.  Ids that are
    not well-formed ATT&CK ids are dropped from the enum (never sent); with
    none left, `attack_id` stays an unconstrained string and the answer is
    checked against the offered candidates after the call, as before."""
    schema = model_response_schema(_SelectionAnswer, name="ttp_selection")
    item = schema["properties"]["selected"]["items"]
    ids = sorted({str(i).upper() for i in candidate_ids if _ATTACK_ID_RE.match(str(i))})
    if ids:
        item["properties"]["attack_id"] = {"type": "string", "enum": ids}
    return schema


_SELECT_SYSTEM = """\
You map a CTI report excerpt to MITRE ATT&CK techniques by choosing from a
fixed list of candidates.

Choose a candidate ONLY when a sentence of the excerpt describes the adversary
(or its malware/tool) actually USING that technique in the activity the report
covers.  Choose several when the excerpt shows several distinct behaviours.
Choose none when none is shown: an empty list is a correct and frequent answer.

Do NOT choose a candidate when the excerpt only:
- names a tool or malware without describing what it did;
- lists ATT&CK ids or names in a table or a list without describing behaviour;
- recommends a defence or a mitigation ("organisations should disable macros");
- describes a capability in general, a possibility, or what attackers "may" do;
- denies the action ("no data was exfiltrated");
- relies on what you know about the group or malware from outside this excerpt.

Parent or sub-technique: choose the sub-technique only when the excerpt shows
what distinguishes it (e.g. LSASS memory for T1003.001); otherwise the parent.

The "ATT&CK example" lines describe how a technique looked in OTHER reports.
They help you understand the candidate; they are never evidence for this one.

For each choice, evidence_quote is ONE passage COPIED CHARACTER FOR CHARACTER
from the excerpt (not paraphrased, not merged), and reason says which observed
behaviour matches the technique.  Return ONLY the JSON object, no markdown.
"""

_SELECT_USER_TEMPLATE = """\
Excerpt:
---
{text}
---

Candidates (choose only from these ids):
{candidates}

Return:
{{"selected": [{{"attack_id": "T1234.001", "evidence_quote": "exact passage from the excerpt",
                "reason": "observed behaviour"}}]}}
or {{"selected": []}} when the excerpt shows none of them."""


def ttp_mode() -> str:
    """TTP_MODE: "select" (default since docs/eval/baseline-2026-10.md) or "verify"."""
    import os

    mode = os.getenv("TTP_MODE", "select").strip().lower() or "select"
    if mode not in ("verify", "select"):
        logger.warning("TTP_MODE=%s is not verify or select — using select", mode)
        return "select"
    return mode


# 1.25 x the longest selection answer that ended by itself, 3,167 tokens on
# AnnoCTR train (prose first, then the JSON), rounded up to a power of two.
# Measured again for #1219 (docs/eval/selection-ceiling-2026-12.md): the longest
# answer of qwen4-35b-a3b takes 856 tokens on the same split.  Not lowered: the
# model of October wrote genuine answers of 3,167 and 4,011 tokens.  A raised
# ceiling only makes a looping answer cost more before `salvage_selection`
# reads the complete choices it already wrote.  Re-measure (longest self-ending
# answer x 1.25, power of two) before changing this number.
_SELECT_MAX_OUTPUT_TOKENS = 4096


def selection_max_output_tokens(provider: str | None = None) -> int:
    """The output-token ceiling of a selection call through `provider` (the
    global LLM_PROVIDER by default), never above LLM_MAX_OUTPUT_TOKENS.

    TTP_SELECT_MAX_OUTPUT_TOKENS when set.  Unset (or not a positive integer),
    4,096 on vLLM with thinking off, the setup it was measured on: a looping
    answer stops there, in about half the time, with the complete choices it
    had (ADR-0072, amendment of 2026-10-20).  Any other provider keeps
    LLM_MAX_OUTPUT_TOKENS: a model that reasons before it answers (Gemini 2.5,
    VLLM_ENABLE_THINKING) spends an unmeasured share of it first.  A genuine
    answer cut at the ceiling keeps its complete choices; its other
    candidates go to review."""
    from pipeline import stage3_llm  # lazy: stage3_llm imports this module
    from pipeline.vllm_options import vllm_extra_body

    ceiling = stage3_llm._MAX_OUTPUT_TOKENS
    n = env_bounded_int("TTP_SELECT_MAX_OUTPUT_TOKENS", default=0)
    if n > 0:
        return min(n, ceiling)
    prov = (provider or stage3_llm.text_provider()).lower()
    thinking = vllm_extra_body()["chat_template_kwargs"]["enable_thinking"]
    return min(_SELECT_MAX_OUTPUT_TOKENS, ceiling) if prov == "vllm" and not thinking else ceiling


def _norm(s: str) -> str:
    # The invisible characters the Stage 3 prompt drops (zero-width space, bidi
    # marks, BOM): a quote copied with one is the same words (#402).  Lazy:
    # stage3_llm imports this module.
    from pipeline.stage3_llm import _INVISIBLE_CHARS

    # str.split, not compile_pattern(r"\s+"): RE2's `\s` is ASCII only, and a
    # quote would not be found in a report that writes "spear\xa0phishing".
    return " ".join(_INVISIBLE_CHARS.sub("", s).split()).lower()


_definitions_lock = threading.Lock()
_definitions_cache: dict[str, str] | None = None    # set by a successful load only
_definitions_error: str | None = None               # why the last load failed


def _definitions() -> dict[str, str]:
    """The ATT&CK definition of each technique id, loaded once per success.

    A failed load is not kept: the next call tries again, and `definitions_error()`
    says why the last one failed.  That call returns {}, and its candidates are
    offered without their definitions."""
    global _definitions_cache, _definitions_error
    with _definitions_lock:
        if _definitions_cache is not None:
            return _definitions_cache
        try:
            from pipeline import mitre_db
            defs = {t["id"].upper(): (t.get("description") or "") for t in mitre_db.get_techniques()}
        except attack_data.UnknownAttackRelease:
            raise       # an unknown ATTACK_RELEASE reaches the caller (ADR-0087)
        except Exception as exc:
            _definitions_error = f"ATT&CK definitions unreadable: {type(exc).__name__}: {exc}"
            logger.error(f"[Stage 3f] {_definitions_error}; candidates are offered without them")
            return {}
        if not defs:
            # mitre_db logs and returns an empty index when its file is missing or
            # unreadable: that is a failure too, and it is not cached either.
            _definitions_error = "ATT&CK definitions unreadable: the technique index is empty or missing"
            logger.error(f"[Stage 3f] {_definitions_error}; candidates are offered without them")
            return {}
        _definitions_cache, _definitions_error = defs, None
        return defs


def _forget_definitions() -> None:
    """Drop the loaded definitions and the error: the next call loads again."""
    global _definitions_cache, _definitions_error
    with _definitions_lock:
        _definitions_cache, _definitions_error = None, None


_definitions.cache_clear = _forget_definitions  # type: ignore[attr-defined]  # as lru_cache had it (tests)


def definitions_error() -> str | None:
    """Why the ATT&CK definitions did not load at the last attempt; None after a
    success, or before any attempt."""
    return _definitions_error


def _clip(s: str, n: int) -> str:
    s = " ".join((s or "").split())
    if n <= 0:            # TTP_DEFINITION_CHARS=0: the full text (#981)
        return s
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def format_candidates(cands: Sequence[TtpCandidate]) -> str:
    """The numbered candidate list: id, name, definition, why it is proposed."""
    defs = _definitions()
    d_chars, h_chars = definition_chars(), hint_chars()
    lines = []
    for c in cands:
        lines.append(f"- {c.attack_id} — {c.name or '(unnamed)'}: "
                     f"{_clip(defs.get(c.attack_id.upper(), ''), d_chars)}")
        if "llm" in c.sources:
            lines.append("    proposed by the extraction pass"
                         + (f' for: "{_clip(c.passage, h_chars)}"' if c.passage else ""))
        elif c.passage:
            lines.append(f'    retrieved for: "{_clip(c.passage, h_chars)}"')
        if c.example and c.example_kind == "procedure":
            lines.append(f"    ATT&CK example (other report, not evidence): {_clip(c.example, h_chars)}")
    return "\n".join(lines)


def _fit_candidates(text: str, cands: list[TtpCandidate], max_chars: int | None) -> list[TtpCandidate]:
    """The candidates that fit in the prompt beside the whole text.

    The text is the evidence and is not cut for a candidate: past the limit
    the last retrieved candidates (the lowest ranked) are not offered, down to
    the LLM's own proposals and the best `_MIN_RETRIEVED` retrieved ones.  Only
    a text that alone outgrows the limit (never a Stage 1 chunk: ≤ 5,400
    characters against 32,000) is then cut by `fit_text`.

    The budget is the prompt `fit_report` builds with no candidates: the text
    and the two spotlighting marker lines around it (#402).
    """
    if max_chars is None:
        return cands
    framed, _ = fit_report(_SELECT_USER_TEMPLATE, text, None, candidates="")
    budget = max_chars - len(framed)
    keep = list(cands)
    while len(format_candidates(keep)) > budget:
        retrieved = [i for i, c in enumerate(keep) if "llm" not in c.sources]
        if len(retrieved) <= _MIN_RETRIEVED:
            break
        keep.pop(retrieved[-1])
    return keep


def parse_selection(raw: str) -> list[dict] | None:
    """The `selected` list of the model's answer, or None when there is none.

    Accepts the object anywhere in the answer (a model may wrap it in a fence
    or a sentence) and a bare list; anything else is unparseable.  A bare `[]`
    is an abstention only when no other block follows it: a preamble such as
    "(or [] if none)" before the real answer is not one (#378)."""
    if not raw:
        return None
    scan = JsonScan(raw)
    abstention: list[dict] | None = None
    i = 0
    while i < len(raw):
        if raw[i] not in "{[":
            i += 1
            continue
        try:
            obj, end = scan.decode(i)
        except ValueError:
            i += 1
            continue
        except ScanExhausted:
            # Too deep, or too costly, to read: each later bracket inside it
            # would be another slow decode.  Unparsable (#617).
            return None
        if isinstance(obj, dict) and isinstance(obj.get("selected"), list):
            choices = [x for x in obj["selected"] if isinstance(x, dict)]
            if choices:
                return choices
            if not obj["selected"]:
                abstention = []     # an empty `selected` is read like a bare [] (#905)
            # else: a non-empty list with no choice in it (raw ids as strings)
            # is not an abstention — keep scanning; unparseable if nothing
            # after it answers (#1241).
        elif isinstance(obj, list) and all(isinstance(x, dict) for x in obj):
            if obj:
                return list(obj)
            abstention = []     # kept only if nothing after it answers
        # A complete value of another shape: never read a list nested in it
        # ({"chosen": []} is not an abstention).
        i = end
    return abstention


def salvage_selection(raw: str) -> list[dict] | None:
    """The complete choices of an answer cut off inside its `selected` list,
    or None when the answer was not cut off there.

    A model can reach the output-token ceiling (`selection_max_output_tokens`)
    before it closes the list.  On a DarkSide chunk of AnnoCTR dev, Qwen3.8 wrote five
    complete choices, then deliberated inside the sixth one's `reason` ("So
    T1498 is the correct one. But T1499 is also a candidate...") until the
    8,192nd token.  `parse_selection` finds no answer in that, and the five
    choices went to review with the rest.  The choices written before the cut
    are whole objects; the one the cut runs through is not read.

    Only the object form with `"selected"` and the bare list qualify, and only
    while the list itself is still open at the end of the answer: an answer
    that closes it, parseable or not, is `parse_selection`'s, and so is one
    whose object closes before the cut (the model repeated its answer).  The
    cut is inferred from the open list, so this works on the text alone;
    `select_ttps` counts the provider's own word apart
    (`ttp_selection_at_ceiling`).  A quote the model ends with a
    backslash, or one with an unescaped `\"` inside, can look open and is read
    as cut off (its complete choices are still validated).  The object is the
    one that opens just before `"selected"`, the only key the prompt asks for.
    """
    if not raw:
        return None
    # Lazy, like TTPExtracted below: stage3_llm imports this module.
    from pipeline.stage3_llm import _extract_complete_array_items, _unclosed_stack

    for m in _SELECTED_RE.finditer(raw):
        # The object that holds the key is the innermost `{` still open there.
        # The nearest `{` before the key can be a closed sub-object
        # ({"meta": {"k": 1}, "selected": [...), which decodes whole (#905).
        start = _innermost_open_brace(raw, m.start())
        if start < 0:
            continue
        try:
            # The answer closed: what follows it is not read.  On a Kaseya chunk
            # the model wrote a complete answer, then copies of it until the cut.
            json.JSONDecoder().raw_decode(raw, start)
            return None
        except RecursionError:
            # Too deep to read: not a salvageable answer (#617).
            return None
        except ValueError:
            pass
        stack, _ = _unclosed_stack(raw[start:])
        if stack[:2] != ["{", "["]:
            return None
        out: list[dict] = []
        for item in _extract_complete_array_items(raw, m.end()):
            try:
                obj = json.loads(item)
            except (ValueError, RecursionError):   # too deep: skip this item (#617)
                continue
            if isinstance(obj, dict):
                out.append(obj)
        return out
    # The bare list, cut off inside itself (#1219): the prompt's other allowed
    # form, which `parse_selection` accepts when whole.  A complete answer —
    # object or list — is `parse_selection`'s, so it is asked first; a truncated
    # list is not a block it can decode, so it changes nothing there.
    if parse_selection(raw):
        return None
    # The top-level '[' positions — those with no unclosed bracket before them,
    # and not inside a string: a list nested in an object (`{"chosen": [...`) is
    # not a bare list, and a bracket in a quote neither opens nor closes anything.
    list_starts: list[int] = []
    open_brackets: list[str] = []
    in_string = False
    escaped = False
    for i, ch in enumerate(raw):
        if escaped:
            escaped = False
        elif ch == "\\" and in_string:
            escaped = True
        elif ch == '"':
            in_string = not in_string
        elif in_string:
            continue
        elif ch in "{[":
            if ch == "[" and not open_brackets:
                list_starts.append(i)
            open_brackets.append(ch)
        elif ch in "}]" and open_brackets:
            open_brackets.pop()
    first_out: list[dict] | None = None
    for pos in list_starts:
        # The list opened at `pos` is still open at the end of the answer, as the
        # outermost structure: what follows it is the item the cut runs through.
        stack_after, _ = _unclosed_stack(raw[pos:])
        if not stack_after or stack_after[0] != "[":
            continue
        out = []
        for item in _extract_complete_array_items(raw, pos + 1):
            try:
                obj = json.loads(item)
            except (ValueError, RecursionError):   # too deep: skip this item (#617)
                continue
            if isinstance(obj, dict):
                out.append(obj)
        if out:
            return out
        if first_out is None:
            first_out = out       # cut before its first complete choice
    return first_out


def _innermost_open_brace(text: str, pos: int) -> int:
    """Where the innermost `{` still open at `pos` opens, or -1 when none is.

    Strings are skipped as `_unclosed_stack` skips them: a brace inside a quote
    neither opens nor closes anything."""
    opened: list[int] = []
    in_string = False
    escaped = False
    for i, ch in enumerate(text[:pos]):
        if escaped:
            escaped = False
        elif ch == "\\" and in_string:
            escaped = True
        elif ch == '"':
            in_string = not in_string
        elif in_string:
            continue
        elif ch in "{[":
            opened.append(i)
        elif ch in "}]" and opened:
            opened.pop()
    return next((i for i in reversed(opened) if text[i] == "{"), -1)


def select_ttps(
    text: str,
    candidates: Sequence[TtpCandidate],
    llm_fn: Callable[[str, str], str],
    *,
    llm_labels: dict[str, EvidenceLabel] | None = None,
    max_prompt_chars: int | None = None,
) -> Selection:
    """Ask the model which `candidates` the `text` shows; keep only what validates.

    `llm_labels` carries the Stage 3 LLM's evidence label for its own proposals,
    kept when a proposal is selected (a "gap" becomes "reported": the quote now
    exists).  Returns the selected techniques as TTPExtracted, the undecided
    candidates as TtpReview, and the call status.
    """
    from pipeline import llm_stats
    from pipeline.stage3_llm import TTPExtracted

    if not candidates:
        return Selection(status=NOTHING)
    offered = _fit_candidates(text, list(candidates), max_prompt_chars)
    offered_ids = {c.attack_id.upper() for c in offered}
    not_offered = [c for c in candidates if c.attack_id.upper() not in offered_ids]
    if not_offered:
        # #981: a candidate the prompt budget removed leaves a trace — one review
        # entry each, not only the counter.
        llm_stats.bump("ttp_selection_candidates_not_offered", len(not_offered))
        logger.warning("TTP selection prompt budget: %d candidate(s) not offered to the model: %s",
                       len(not_offered), ", ".join(sorted(c.attack_id for c in not_offered)))
    budget_review = [TtpReview(attack_id=c.attack_id, name=c.name, sources=c.sources,
                               reason="not offered to the selection call (prompt budget)")
                     for c in not_offered]
    by_id = {c.attack_id.upper(): c for c in offered}

    def review_all(reason: str) -> list[TtpReview]:
        return ([TtpReview(attack_id=c.attack_id, name=c.name, reason=reason, sources=c.sources)
                 for c in offered]
                + budget_review)

    prompt, spotlight = fit_report(_SELECT_USER_TEMPLATE, text, max_prompt_chars,
                                   candidates=format_candidates(offered))
    # format_candidates loaded the definitions (or failed to): say so on the
    # Selection itself, so a caller cannot select without definitions in silence (#981).
    definitions_missing = definitions_error() is not None
    if definitions_missing:
        llm_stats.bump("ttp_selection_definitions_missing")
    llm_stats.reset_last_call()
    # Issue #955: this call's schema (attack_id limited to the offered
    # candidates) travels to _call_llm through the context var — llm_fn's
    # (system, user) signature predates the schema.
    token = response_schema_ctx.set(selection_response_schema(c.attack_id for c in offered))
    try:
        raw = llm_fn(f"{_SELECT_SYSTEM}\n\n{spotlight}", prompt)
    finally:
        response_schema_ctx.reset(token)
    # The provider's word, which the salvage below cannot see: a looping
    # answer can also close its object first and restart (Kaseya, dev).
    at_ceiling = llm_stats.last_call_at_ceiling()
    if at_ceiling:
        llm_stats.bump("ttp_selection_at_ceiling")
    at = " at the output-token ceiling (TTP_SELECT_MAX_OUTPUT_TOKENS)" if at_ceiling else ""
    if not raw:
        llm_stats.bump("ttp_selection_failed")
        logger.warning("TTP selection call failed%s — %d candidates sent to review", at, len(offered))
        return Selection(status=FAILED, review=review_all("selection call failed"),
                         definitions_missing=definitions_missing)
    # A cut answer first: `parse_selection` tries every bracket, those inside
    # a string too, and would read a looping reason's "[]" as an abstention.
    items = salvage_selection(raw)
    cut = items is not None
    why = ("at the output-token ceiling, TTP_SELECT_MAX_OUTPUT_TOKENS" if at_ceiling
           else "with no ceiling reported: malformed?")
    if items == []:
        llm_stats.bump("ttp_selection_unparsed")
        logger.warning("TTP selection answer cut off after %d characters (%s), before its first complete "
                       "choice — %d candidates sent to review", len(raw), why, len(offered))
        return Selection(status=UNPARSED, review=review_all("selection answer cut off before a choice for it"),
                         definitions_missing=definitions_missing)
    if items is not None:
        llm_stats.bump("ttp_selection_truncated")
        logger.warning("TTP selection answer cut off after %d characters (%s) — its %d complete choices "
                       "validated, the other candidates sent to review", len(raw), why, len(items))
    else:
        items = parse_selection(raw)
        if items is None:
            llm_stats.bump("ttp_selection_unparsed")
            logger.warning("TTP selection answer unparseable%s — %d candidates sent to review", at, len(offered))
            return Selection(status=UNPARSED, review=review_all("selection answer unparseable"),
                             definitions_missing=definitions_missing)
        llm_stats.bump("ttp_selection_ok")

    min_words = env_bounded_int("TTP_SELECT_MIN_QUOTE_WORDS", default=3)
    text_n = _norm(text)
    labels = {k.upper(): v for k, v in (llm_labels or {}).items()}
    selected: list = []
    selected_ids: set[str] = set()
    review: list[TtpReview] = []
    seen: set[str] = set()         # selected or in review
    rejected = 0
    for it in items:
        tid = str(it.get("attack_id") or it.get("id") or "").strip().upper()
        quote_raw, reason_raw = it.get("evidence_quote"), it.get("reason")
        quote = quote_raw if isinstance(quote_raw, str) else ""
        reason = reason_raw if isinstance(reason_raw, str) else ""
        if not _ID_RE.match(tid) or tid not in by_id:
            rejected += 1          # not one of the candidates: never a technique
            continue
        if tid in selected_ids:
            continue
        cand = by_id[tid]
        q = quote.strip()
        if not q or len(q.split()) < min_words or _norm(q) not in text_n:
            if tid not in seen:   # one review entry per id: a later copy does not add one
                seen.add(tid)
                rejected += 1
                review.append(TtpReview(attack_id=cand.attack_id, name=cand.name, sources=cand.sources,
                                        evidence_quote=q or None,
                                        reason="quote missing, too short or not found verbatim"))
            continue
        if tid in seen:           # a valid copy of an id under review: the id is kept after all
            review = [r for r in review if r.attack_id.upper() != tid]
            rejected -= 1
        seen.add(tid)
        selected_ids.add(tid)
        label = labels.get(tid, EvidenceLabel.REPORTED)
        if label == EvidenceLabel.GAP:
            label = EvidenceLabel.REPORTED
        selected.append(TTPExtracted(technique_name=cand.name or tid, mitre_id=cand.attack_id,
                                     description=reason.strip()[:500], evidence_text=q,
                                     evidence_label=label))
    if cut:
        # A complete answer that leaves a candidate out has judged it; a cut
        # one may not have reached it.  `seen`: selected or already in review.
        review += [TtpReview(attack_id=c.attack_id, name=c.name, sources=c.sources,
                             reason="selection answer cut off before a choice for it")
                   for c in offered if c.attack_id.upper() not in seen]
    if rejected:
        llm_stats.bump("ttp_selection_rejected", rejected)
    selected = _parent_fallback(selected, by_id)
    # A parent the fallback promoted can sit in review from a cut answer ("no
    # choice for it" before the cut): once selected, the id is decided — the
    # document merge drops it from review the same way (stage3_llm).
    if selected:
        chosen = {(t.mitre_id or "").upper() for t in selected}
        review = [r for r in review if r.attack_id.upper() not in chosen]
    # #981: the candidates the prompt budget removed are undecided too — traced
    # in review, one entry each, on every path.
    return Selection(status=TRUNCATED if cut else OK, selected=selected,
                     review=review + budget_review, rejected=rejected,
                     definitions_missing=definitions_missing)


def _parent_fallback(selected: list, by_id: dict[str, TtpCandidate]) -> list:
    """TTP_PARENT_FALLBACK=1 (#935, off by default): a selected sub-technique
    whose parent was offered but NOT selected falls back to the parent.

    The prompt's own rule is "choose the sub-technique only when the excerpt
    shows what distinguishes it; otherwise the parent" — a model that selects
    the sub without its parent says the excerpt did not distinguish them, so
    the exact id would carry a sub the text does not support.  The parent level
    is unchanged by construction: the parent was already counted through its
    sub.  A sub whose parent was not among the offered candidates is kept (the
    parent was never a choice), and so is a sub selected together with its
    parent (the model distinguished them)."""
    if not parent_fallback() or not selected:
        return selected
    chosen = {t.mitre_id.upper() for t in selected if t.mitre_id}
    out: list = []
    demoted = 0
    seen: set[str] = set()
    for t in selected:
        mid = (t.mitre_id or "").upper()
        par = mid.split(".", 1)[0]
        if "." in mid and par in by_id and par not in chosen:
            pc = by_id[par]
            t = t.model_copy(update={"mitre_id": par, "technique_name": pc.name or par})
            demoted += 1
        key = (t.mitre_id or "").upper()
        if key in seen:            # two subs of one parent fall back to the same parent
            continue
        seen.add(key)
        out.append(t)
    if demoted:
        from pipeline import llm_stats
        llm_stats.bump("ttp_selection_parent_fallback", demoted)
        logger.info("TTP parent fallback: %d selected sub-technique(s) fell back to their parent "
                    "(offered, not selected alongside)", demoted)
    return out


def llm_proposals_as_candidates(ttps: Sequence) -> tuple[list[TtpCandidate], dict[str, EvidenceLabel], int]:
    """The Stage 3 LLM's techniques as candidates, ids resolved like Stage 3c.

    Returns (candidates, their evidence labels by id, proposals without an id).
    A proposal whose name and id resolve to no ATT&CK technique cannot be
    selected: the selector chooses ids."""
    from pipeline.stage3c_mitre import _load_index, _resolve

    out: list[TtpCandidate] = []
    labels: dict[str, EvidenceLabel] = {}
    no_id = 0
    index = _load_index()
    if index is None:
        # No ATT&CK data: an id's shape alone proves nothing (T9999 passes the
        # regex) — every proposal is unvalidated, so none becomes a candidate
        # and each is counted in no_id (#1241).
        logger.warning("[Stage 3f] ATT&CK index unavailable — %d LLM proposal(s) dropped, "
                       "no id can be validated without it", len(ttps))
    for t in ttps:
        name, tid, _ = _resolve(t.technique_name, t.mitre_id)
        if (not tid or not re.match(r"^T\d{4}(\.\d{3})?$", tid.upper())
                or index is None or tid.lower() not in index):
            no_id += 1
            continue
        out.append(TtpCandidate(attack_id=tid.upper(), name=name, passage=t.evidence_text or "",
                                sources=["llm"], example=t.description or "", example_kind="llm"))
        labels[tid.upper()] = t.evidence_label
    return out, labels, no_id


def chunk_candidates(retrieved: Sequence[TtpCandidate], llm: Sequence[TtpCandidate]) -> list[TtpCandidate]:
    """The selector's candidate list for a chunk: the LLM's proposals first (never
    cut — a recall the LLM-only path had must not be lost to the cap), then the
    retrieved ones, one entry per id, provenance merged."""
    out: dict[str, TtpCandidate] = {}
    for c in list(llm) + list(retrieved):
        key = c.attack_id.upper()
        if key in out:
            inc = out[key]
            out[key] = inc.model_copy(update={
                # An LLM proposal without a passage keeps the 2c one (#402).
                "passage": inc.passage or c.passage,
                "sources": sorted(set(inc.sources) | set(c.sources)),
                "example": inc.example if inc.example_kind == "procedure" else (c.example or inc.example),
                "example_kind": inc.example_kind if inc.example_kind == "procedure" else c.example_kind,
                "dense_rank": inc.dense_rank or c.dense_rank,
                "bm25_rank": inc.bm25_rank or c.bm25_rank,
                "fused_rank": inc.fused_rank or c.fused_rank,
            })
        else:
            out[key] = c
    return list(out.values())
