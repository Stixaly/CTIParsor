"""
Stage 3d — Self-Verification of LLM Relationship Claims.

Based on the aCTIon paper (NEC Labs, 2023 — ADR-004 P3-A):
  "Automated CTI Report Analysis Using LLMs"
  Two-stage pipeline: extraction → self-verification.

Problem this solves:
  Stage 3 LLM extracts relationships in a single pass and accepts its own output
  without checking whether each claim is actually supported by the source text.
  In the aCTIon paper benchmark, ~27% of extracted relationships had NO textual
  support (hallucinations from the LLM's training data, not the document).

How it works:
  After enrich_chunk() produces a LLMEnrichmentResult, this module sends a SECOND
  LLM call with:
    • The original text chunk (the whole report for the document-level pass)
    • The numbered list of extracted relationships
  The LLM must quote the EXACT sentence from the text that supports each claim.
  If no such sentence exists, the claim is marked unverified and discarded.
  A claim the pass cannot decide — failed call, unreadable answer, no verdict,
  a quote that is not in the text — is held for an analyst (ADR-0082).
  On the whole report, a second sentence may only say who the first one's
  subject is (see _VERIFY_SYSTEM_DOCUMENT).

Results (aCTIon paper, 204 CTI reports):
  Without verification: ~27% hallucinated relationships
  With verification:    ~8%  hallucinated relationships
  Relationship precision: 73% → 88%

Cost:
  Adds 1 extra LLM call per chunk that has ≥1 relationship extracted.
  In practice: ~1.4× total LLM calls (not 2×), because many chunks produce
  no relationships and are skipped.

Configuration (via .env):
  ENABLE_STIX_VERIFICATION=true   — enable verification (default: true; false turns it off)
  STIX_VERIFY_MIN_RELS=1          — only verify chunks with ≥N relationships
                                    (skip low-yield chunks, default: 1)
  STIX_VERIFY_BATCH_SIZE=40       — claims per verification call
  STIX_VERIFY_HOLD_NON_STATEMENT=false — hold (ADR-0082) a claim whose quoted
                                    sentence is not a factual statement
                                    (recommendation, example, unattributed
                                    citation, partial negation); issue #670.
                                    Default false: no default change adopted
                                    by the ticket alone.

Design note — circular import avoidance:
  stage3_llm.py imports stage3d_verify.py (deferred, inside enrich_chunk).
  stage3d_verify.py receives _call_llm as a parameter rather than importing
  it from stage3_llm.py, avoiding any circular dependency.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from pydantic import BaseModel, ConfigDict

# Initialize logging
from api.logging_config import get_logger
from models.schemas import (
    AssertionModality,
    AssertionPolarity,
    AssertionSource,
    AssertionStatus,
    EvidenceLabel,
    coerce_assertion,
)
from pipeline import decisions
from pipeline.env_flags import env_bool, env_int
from pipeline.evidence_span import stated_in, words
from pipeline.llm_parse import (
    fit_report,
    model_response_schema,
    parse_numbered_claims,
    response_schema_ctx,
)

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_VERIFY_ENABLED = env_bool("ENABLE_STIX_VERIFICATION", default=True)
_VERIFY_MIN_RELS = env_int("STIX_VERIFY_MIN_RELS", default=1)
# Claims per verification call.  Each answer carries a quote, so a document-
# level pass with 100+ claims would outgrow the output-token ceiling in one
# call — and a truncated answer keeps every claim unverified.
_VERIFY_BATCH = env_int("STIX_VERIFY_BATCH_SIZE", default=40)
# Issue #670 — cas négatifs.  Quand actif, une claim vérifiée par une sentence
# qui n'est PAS un énoncé factuel du sujet (recommandation / CourseOfAction,
# exemple générique, citation non portée par un tiers nommé, négation
# partielle) est held pour revue (ADR-0082), pas embarquée comme affirmée.
# Défaut false : aucun changement de default n'est adopté par le ticket seul —
# toute évolution du default doit être mesurée et explicitée (fiche #670).
_VERIFY_HOLD_NON_STATEMENT = env_bool("STIX_VERIFY_HOLD_NON_STATEMENT", default=False)

# Ce que la sentence citée EST, rendu par le vérifieur dans `context` (#670).
# La décision ne vient jamais d'une regex sur « not »/« should » dans le code :
# elle vient du champ structuré rendu par le modèle, plus du contrôle
# quote-dans-le-texte existant.
VERIFY_CONTEXTS: tuple[str, ...] = (
    "statement",                # la sentence affirme la claim comme un fait du sujet
    "denied",                   # la sentence nie explicitement la claim
    "partial_negation",         # elle affirme une partie, en nie une autre
    "recommendation",           # conseil / CourseOfAction, n'affirme pas la claim
    "recommendation_with_fact", # conseil qui affirme AUSSI la claim comme un fait
    "citation",                 # elle rapporte ce qu'un tiers a dit / attribué
    "example",                  # exemple générique, listing, illustration hypothétique
)
# Contextes qui soutiennent la claim telle quelle : retenue affirmée.
_KEPT_CONTEXTS = frozenset({"statement", "recommendation_with_fact"})


class _VerifyItem(BaseModel):
    """One item of a 3d answer, as parse_numbered_claims reads it — the shape
    the provider is constrained to (issue #955)."""
    model_config = ConfigDict(extra="forbid")
    n: int
    verified: bool
    quote: str | None = None
    context: str | None = None
    assertion: AssertionStatus | None = None


def verify_response_schema(count: int) -> dict:
    """The JSON schema of one 3d batch answer (issue #955): an array of
    numbered verdicts, `n` bounded to this batch, `context` from the closed
    list, `assertion` the ADR-0119 status object."""
    schema = model_response_schema(_VerifyItem, name="verify_relationships", root_array=True)
    item = schema["items"]
    item["properties"]["n"] = {"type": "integer", "enum": list(range(1, count + 1))}
    item["properties"]["context"] = {"type": "string", "enum": list(VERIFY_CONTEXTS)}
    return schema


def verify_enabled() -> bool:
    """Return True if self-verification is enabled via ENABLE_STIX_VERIFICATION."""
    return _VERIFY_ENABLED


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

_VERIFY_SYSTEM = """\
You are a strict CTI fact-checker.

For each numbered relationship claim, find the EXACT sentence in the provided
text that directly and unambiguously supports it.

Rules:
- Mark verified=true ONLY if a single sentence in the text clearly states
  this relationship (not implied, not paraphrased from training knowledge).
- If the sentence is slightly different from the claim but clearly supports it,
  still mark verified=true and quote the closest sentence.
- If the text explicitly NEGATES the claim ("no evidence that X used Y",
  "X did not use Y", "we found no indication of ..."), mark verified=true,
  set assertion.polarity="denied" and quote the DENYING sentence.  A denied
  claim is kept and marked — never dropped.
- If no sentence supports the claim — not even its negation — mark
  verified=false.
- Set quote to null when verified=false.
- Also return the claim's assertion status in "assertion" (ADR-0119, #954):
    polarity      "affirmed" | "denied"
    modality      "certain" | "probable" | "hypothetical", with modality_word
                  = the exact word of the QUOTED sentence that carries it
                  (e.g. "may", "likely")
    epoch         "current" | "past" ("in 2019, ..." is past)
    source        "report" | "named_third_party", with source_name when named
  Omit "assertion" when the text qualifies nothing; the pipeline then records
  the explicit default (affirmed/certain/current/report).
- Also return what the quoted sentence IS in "context" (issue #670 — negative
  cases): one of
    "statement"                 the sentence states the claim as a fact about the subject
    "denied"                    the sentence explicitly negates the claim
    "partial_negation"          it affirms part of the claim and denies another part
    "recommendation"            it is advice / a CourseOfAction and does NOT state the claim
    "recommendation_with_fact"  advice that ALSO states the claim as a fact — quote it as support
    "citation"                  it reports what a named third party said or attributed
    "example"                   a generic example, a listing or a hypothetical illustration
  Read the sentence, do not decide on the words "not"/"should" alone.  A
  recommendation that also contains a fact still supports the factual claim
  ("recommendation_with_fact"); a citation carried by a named third party is
  kept with source="named_third_party".
- Return ONLY valid JSON, no surrounding text or markdown fences.
"""

# The document-level pass (ADR-0057) exists to connect facts stated far apart,
# so a one-sentence rule would reject it wholesale.  Two sentences count only
# when the second just says who the first one's subject is — a chain through
# a third entity stays unsupported.
_VERIFY_SYSTEM_DOCUMENT = """\
You are a strict CTI fact-checker.

The text is a WHOLE report.  For each numbered relationship claim, find the
text that directly and unambiguously supports it.

Rules:
- Mark verified=true when ONE sentence in the text clearly states the
  relationship (not implied, not paraphrased from training knowledge).
- Also mark verified=true when TWO sentences state it together, but only in
  this way: one sentence states the relationship, and the other only says who
  a pronoun, alias or description in it refers to (for example "The group
  deployed X" and, elsewhere, "the group, tracked as APT29, ...").  Quote both
  sentences, joined by " [...] ".
- A chain through a third entity is NOT support: "A uses B" and "B contacts C"
  do not support "A contacts C", nor "A owns C".
- If nothing in the text supports the claim, mark verified=false — unless the
  text explicitly NEGATES it ("no evidence that X used Y"): then mark
  verified=true, set assertion.polarity="denied" and quote the denying
  sentence.  A denied claim is kept and marked, never dropped.
- Set quote to null when verified=false.
- Also return the claim's assertion status in "assertion" (ADR-0119, #954):
    polarity      "affirmed" | "denied"
    modality      "certain" | "probable" | "hypothetical", with modality_word
                  = the exact word of the QUOTED sentence that carries it
    epoch         "current" | "past"
    source        "report" | "named_third_party", with source_name when named
  Omit "assertion" when the text qualifies nothing.
- Also return what the quoted text IS in "context" (issue #670 — negative
  cases): "statement" | "denied" | "partial_negation" | "recommendation" |
  "recommendation_with_fact" | "citation" | "example".  For a two-sentence
  quote, the context of the sentence that states the relationship.  Read the
  sentence, do not decide on the words "not"/"should" alone; a chain through a
  third entity stays unsupported whatever the context.
- Return ONLY valid JSON, no surrounding text or markdown fences.
"""

_VERIFY_USER_TEMPLATE = """\
Text excerpt:
---
{text}
---

Verify each relationship claim against the text above.
For each claim, find the supporting sentence (exact quote) or mark it unverified.

Claims:
{claims}

Return a JSON array — one object per claim:
[
  {{"n": 1, "verified": true, "quote": "exact sentence from text", "context": "statement",
   "assertion": {{"polarity": "affirmed", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 2, "verified": true, "quote": "the denying sentence", "context": "denied",
   "assertion": {{"polarity": "denied", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 3, "verified": false, "quote": null}},
  ...
]"""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def verify_relationships(
    text: str,
    result,                          # LLMEnrichmentResult — avoid import cycle
    llm_fn: Callable[[str, str], str],
    *,
    enabled: bool | None = None,
    max_prompt_chars: int | None = None,
    document: bool = False,
    hold_non_statement: bool | None = None,
) -> object:
    """
    Run a self-verification pass on the relationships in *result*.

    `enabled` is the caller's decision (the orchestrator's 3d switch); None
    falls back to ENABLE_STIX_VERIFICATION.  It used to be the environment
    only, so a run that asked for 3d with the variable unset silently got none.

    Args:
        text:    The text the claims were extracted from — a chunk, or the
                 whole report for the document-level pass.  All of it is sent:
                 a claim is only checkable against text the verifier sees.
                 (It used to be cut at 3 500 characters, which removed every
                 document-level claim supported further down, and the tail of
                 the 4 000/5 000-character chunks of long reports.)
        result:  LLMEnrichmentResult from enrich_chunk().
        llm_fn:  The _call_llm() callable from stage3_llm — passed in to avoid
                 circular imports.
        max_prompt_chars: the prompt limit `llm_fn` applies.  Past it the TEXT
                 is cut here, so the claims after it always reach the model.
        document: `text` is a whole report — accept the two-sentence support
                 that `_VERIFY_SYSTEM_DOCUMENT` describes.
        hold_non_statement: issue #670 (negative cases).  When true, a claim
                 verified by a sentence that is NOT a factual statement about
                 the subject — the verifier's `context` says "recommendation",
                 "example", "partial_negation", or "citation" without a named
                 third party — is held for review (ADR-0082) instead of
                 shipping as affirmed.  "denied" keeps the claim, marked
                 polarity=denied (preserved, never dropped);
                 "recommendation_with_fact" still supports the claim.  A verifier
                 that returns no `context` (or an unknown one) has not decided what
                 the quote IS: the claim is held ("verification gave no context"
                 / "verification gave an unknown context"), per ADR-0082.  None
                 falls back to STIX_VERIFY_HOLD_NON_STATEMENT (default false:
                 no default change adopted by the ticket alone).

    Returns:
        A new LLMEnrichmentResult.  `relationships` keeps the claims the model
        verified with a quote found in `text` (stated_in), their evidence_text
        replaced by that quote.  A refuted claim is removed.  Every other claim
        — its batch's call failed or its answer was unparseable, the answer
        said nothing about it or gave no true/false verdict, or its quote is
        missing or not in the text — moves to `rel_review` with the reason
        (ADR-0082): kept out of the bundle, stored pending for an analyst.
        Until 2026-10 those claims stayed in `relationships`, indistinguishable
        from verified ones.
        A kept claim labelled `gap` becomes `reported`: its quote shows the
        source states it.  The other labels are left as extraction gave them.
        `times` are not touched: they were checked before this pass (ADR-0063).
        Each kept claim also carries its assertion status (ADR-0119, #954):
        the verifier's when it returned one, else the extraction's (the
        explicit default, counted as `rel_assertion_defaulted` in llm_stats).
        A claim the text DENIES is kept with polarity `denied` and the denying
        sentence as quote — marked, never silently removed; a non-certain
        modality whose founding word is not in the quote is held for review.

    Claims are verified in batches of STIX_VERIFY_BATCH_SIZE.  The result is
    returned unchanged when verification is disabled or there are fewer than
    STIX_VERIFY_MIN_RELS relationships.
    """
    if not (_VERIFY_ENABLED if enabled is None else enabled):
        return result

    rels = result.relationships
    if not rels or len(rels) < _VERIFY_MIN_RELS:
        return result

    system = _VERIFY_SYSTEM_DOCUMENT if document else _VERIFY_SYSTEM
    # The quote cap bounds the quote the model may return: longer for a whole-report pass.
    quote_cap = 1_000 if document else 500
    batch_size = max(1, _VERIFY_BATCH)
    hold_ns = _VERIFY_HOLD_NON_STATEMENT if hold_non_statement is None else hold_non_statement
    # The words of the text are computed once and used to find each quote in the text.
    text_words = words(text)
    verified_rels: list = []
    held: list = []
    removed = 0
    # Each batch is one model call. A batch returns three lists: the claims kept
    # (verified with a quote found in the text), the claims held for review, and a count
    # of the claims refuted. The lists are joined in input order.
    for start in range(0, len(rels), batch_size):
        batch = _verify_batch(text, text_words, rels[start:start + batch_size], llm_fn,
                              system, max_prompt_chars, quote_cap, hold_ns)
        verified_rels.extend(batch.kept)
        held.extend(batch.held)
        removed += batch.removed

    # Held claims are counted in the LLM statistics so the run report shows them.
    if held:
        from pipeline import llm_stats
        llm_stats.bump("rel_verification_held", len(held))
    logger.info(
        f"Verification: {len(verified_rels)}/{len(rels)} relationships verified, "
        f"{removed} refuted, {len(held)} held for review"
    )
    return result.model_copy(update={"relationships": verified_rels,
                                     "rel_review": [*result.rel_review, *held]})


@dataclass
class _Batch:
    kept: list = field(default_factory=list)
    held: list = field(default_factory=list)
    removed: int = 0


def _verdict(v: dict) -> bool | None:
    """The claim's true/false verdict, or None when the answer gives none."""
    value = v.get("verified")
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def _verify_batch(text: str, text_words: str, rels: list, llm_fn: Callable[[str, str], str],
                  system: str, max_prompt_chars: int | None, quote_cap: int,
                  hold_non_statement: bool = False) -> _Batch:
    """Verify one batch of claims."""
    from pipeline import llm_stats
    from pipeline.stage3_llm import RelationshipReview

    def hold(rel, reason: str):
        # Same guard as Stage 3t (stage3b_validate): a reason outside the
        # shared vocabulary (decisions.REL_HELD_REASONS) is a producer bug —
        # refuse it here instead of writing it to `held_reason`.
        if reason not in decisions.REL_HELD_REASONS:
            raise ValueError(f"unknown held reason {reason!r}")
        return RelationshipReview(**rel.model_dump(), reason=reason)

    # Build numbered claims list  (compact — saves tokens)
    claims_str = "\n".join(
        f'{i + 1}. "{r.source_value}" {r.relationship_type} "{r.target_value}"'
        for i, r in enumerate(rels)
    )
    prompt, spotlight = fit_report(_VERIFY_USER_TEMPLATE, text, max_prompt_chars, claims=claims_str)

    # Issue #955: this batch's answer schema travels to _call_llm through the
    # context var — llm_fn's (system, user) signature predates the schema.
    token = response_schema_ctx.set(verify_response_schema(len(rels)))
    try:
        raw = llm_fn(f"{system}\n\n{spotlight}", prompt)
    finally:
        response_schema_ctx.reset(token)
    if not raw:
        logger.warning(f"Verification LLM call failed — {len(rels)} relationships held for review")
        llm_stats.bump("rel_verification_failed")
        return _Batch(held=[hold(r, "verification call failed") for r in rels])

    verifications = parse_numbered_claims(raw, len(rels))
    if verifications is None:
        logger.warning(f"Could not parse verification response — {len(rels)} relationships held for review")
        llm_stats.bump("rel_verification_unparsed")
        return _Batch(held=[hold(r, "verification answer unparseable") for r in rels])
    llm_stats.bump("rel_verification_ok")

    out = _Batch()
    for i, rel in enumerate(rels):
        v = verifications.get(i + 1)
        if v is None:
            out.held.append(hold(rel, "verification answer silent on this claim"))
            continue
        verdict = _verdict(v)
        if verdict is None:
            out.held.append(hold(rel, "verification gave no true/false verdict"))
            continue
        if not verdict:
            out.removed += 1
            continue
        quote = v.get("quote")
        quote = quote.strip() if isinstance(quote, str) else ""
        if not quote:
            out.held.append(hold(rel, "verified without a quote"))
        elif not stated_in(quote, text_words):
            out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                 "quote not found in the text"))
        else:
            # A gap the quote backs is stated by the source: `reported`, as Stage 3f's
            # select mode grades a quoted technique.  Any other label stays as it was.
            label = EvidenceLabel.REPORTED if rel.evidence_label == EvidenceLabel.GAP else rel.evidence_label
            # ADR-0119 (#954): the status this verdict renders.  A claim the text
            # DENIES is verified=true with polarity=denied — kept and marked, not
            # removed.  The founding word of a non-certain modality must be in the
            # quote (hence in evidence_text); without it the claim is held, not guessed.
            assertion = _claim_assertion(v, rel)
            # Issue #670 — negative cases.  When hold_non_statement is on, the
            # verifier's `context` says what the quoted sentence IS; a sentence
            # that does not state the claim as a fact holds it for review
            # instead of shipping it as affirmed.  No keyword filter: the
            # decision is the model's structured field plus the quote-in-text
            # check above.  A denied claim is kept, polarity forced denied —
            # the negation is preserved, never dropped.
            if hold_non_statement:
                raw_ctx = v.get("context")
                ctx = raw_ctx.strip().lower() if isinstance(raw_ctx, str) and raw_ctx.strip() else None
                if ctx is None:
                    # With the rule ON, a verifier that does not return `context`
                    # has not said what the quoted sentence IS: it has not
                    # decided, and ADR-0082 holds the claim for review instead
                    # of shipping it as affirmed (a model that ignores the
                    # field must not bypass the rule silently).  The omission is
                    # counted, like rel_assertion_defaulted.
                    llm_stats.bump("rel_context_defaulted")
                    out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                         "verification gave no context"))
                    llm_stats.bump("rel_context_held")
                    continue
                if ctx == "denied":
                    assertion = assertion.model_copy(update={"polarity": AssertionPolarity.DENIED})
                elif ctx not in VERIFY_CONTEXTS:
                    out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                         "verification gave an unknown context"))
                    llm_stats.bump("rel_context_held")
                    continue
                elif ctx not in _KEPT_CONTEXTS:
                    if not (ctx == "citation" and assertion.source == AssertionSource.NAMED_THIRD_PARTY):
                        reason = {
                            "partial_negation": "quote partially negates the claim",
                            "recommendation": "quote is a recommendation, not a statement",
                            "example": "quote is a generic example, not a statement",
                            "citation": "quote only cites a third party",
                        }[ctx]
                        out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                             reason))
                        llm_stats.bump("rel_context_held")
                        continue
            if assertion.modality != AssertionModality.CERTAIN:
                word = (assertion.modality_word or "").strip().lower()
                if not word or word not in quote.lower():
                    out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                         "modality word missing from the quote"))
                    continue
            if assertion.polarity == AssertionPolarity.DENIED:
                llm_stats.bump("rel_assertion_denied")
            out.kept.append(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap),
                                                   "evidence_label": label,
                                                   "assertion": assertion}))
    return out


def _claim_assertion(v: dict, rel) -> AssertionStatus:
    """The status the verifier rendered for this claim (ADR-0119).  When the
    answer carries no "assertion", the extraction's own status is kept — the
    explicit default when Stage 3 gave none — and the omission is counted in
    llm_stats (`rel_assertion_defaulted`) so a silent model is visible."""
    from pipeline import llm_stats
    raw = v.get("assertion")
    if raw is None:
        llm_stats.bump("rel_assertion_defaulted")
        return coerce_assertion(getattr(rel, "assertion", None))
    return coerce_assertion(raw)


def _cut_quote(quote: str, cap: int) -> str:
    """`quote` kept to `cap` characters.  A longer one is cut at the last space
    before the cap, with an ellipsis, as `object_mentions._clip` does, so no
    word is left half-written."""
    if len(quote) <= cap:
        return quote
    head = quote[:cap - 1]
    cut = head.rfind(" ")
    if cut > 0:
        head = head[:cut]
    return head.rstrip() + "…"


# ---------------------------------------------------------------------------
# Response parser
# ---------------------------------------------------------------------------

