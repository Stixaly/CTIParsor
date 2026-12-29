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

Issue #962 — form variants, all opt-in (default false), measured one at a time
on the verifier bench with a neutral witness (evaluation/verify3d_forms.py):
  STIX_VERIFY_CITE_FIRST=false       — the quote and a short justification are
                                       asked for BEFORE the verdict, and the
                                       answer schema orders them first, so the
                                       verdict is conditioned by what the
                                       model just cited
  STIX_VERIFY_BLIND=false            — the verifier is NOT shown the claim: per
                                       actor it is asked which tools/malware
                                       the passage says it uses, with the
                                       sentence; the code compares the answer
                                       to the claim, and a claim the blind
                                       answer does not retrieve goes to review.
                                       ADR-0119 (#1200): the blind answer
                                       carries no polarity and no assertion,
                                       so a retrieved claim keeps the
                                       extraction's status — a relation the
                                       text denies can ship AFFIRMED.  The
                                       form is INCOMPATIBLE with ADR-0119's
                                       "denied is kept and marked" guarantee;
                                       see BLIND_FORM_RENDERS_ASSERTION below.
  STIX_VERIFY_MULTICLASS=false       — the verdict is one of "supported" |
                                       "denied" | "hypothetical" | "unsupported"
                                       instead of a boolean
  STIX_VERIFY_PARAGRAPH_FIRST=false  — verify against the paragraph of the
                                       extraction's citation first, widen to
                                       the whole text only when nothing was
                                       found there

The env-selected form rebinds the module-level _VERIFY_SYSTEM /
_VERIFY_USER_TEMPLATE below, so stage3_llm.all_prompts_fingerprint() — which
reads those attributes — covers it and a Stage 3 checkpoint never resumes
across a change of form.

Design note — circular import avoidance:
  stage3_llm.py imports stage3d_verify.py (deferred, inside enrich_chunk).
  stage3d_verify.py receives _call_llm as a parameter rather than importing
  it from stage3_llm.py, avoiding any circular dependency.
"""
from __future__ import annotations

import re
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
    epoch_backed_by,
)
from pipeline import decisions
from pipeline.coref import CorefResolution, references_to
from pipeline.env_flags import env_bool, env_bounded_int
from pipeline.evidence_span import stated_in, words
from pipeline.llm_parse import (
    fit_report,
    model_response_schema,
    parse_blind_answers,
    parse_numbered_claims,
    quoted_name,
    response_schema_ctx,
)

logger = get_logger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_VERIFY_ENABLED = env_bool("ENABLE_STIX_VERIFICATION", default=True)
_VERIFY_MIN_RELS = env_bounded_int("STIX_VERIFY_MIN_RELS", default=1)
# Claims per verification call.  Each answer carries a quote, so a document-
# level pass with 100+ claims would outgrow the output-token ceiling in one
# call — and a truncated answer keeps every claim unverified.
_VERIFY_BATCH = env_bounded_int("STIX_VERIFY_BATCH_SIZE", default=40)
# Issue #670 — cas négatifs.  Quand actif, une claim vérifiée par une sentence
# qui n'est PAS un énoncé factuel du sujet (recommandation / CourseOfAction,
# exemple générique, citation non portée par un tiers nommé, négation
# partielle) est held pour revue (ADR-0082), pas embarquée comme affirmée.
# Défaut false : aucun changement de default n'est adopté par le ticket seul —
# toute évolution du default doit être mesurée et explicitée (fiche #670).
_VERIFY_HOLD_NON_STATEMENT = env_bool("STIX_VERIFY_HOLD_NON_STATEMENT", default=False)

# Issue #962 — form variants, all opt-in (default false).  Each is measured
# alone on the verifier bench (evaluation/verify3d_forms.py) against a neutral
# witness — same items, same seed, variant off — before any default changes.
_VERIFY_CITE_FIRST = env_bool("STIX_VERIFY_CITE_FIRST", default=False)
_VERIFY_BLIND = env_bool("STIX_VERIFY_BLIND", default=False)
_VERIFY_MULTICLASS = env_bool("STIX_VERIFY_MULTICLASS", default=False)
_VERIFY_PARAGRAPH_FIRST = env_bool("STIX_VERIFY_PARAGRAPH_FIRST", default=False)


def min_rels() -> int:
    """STIX_VERIFY_MIN_RELS read at CALL time (issue #1269).  The module-level
    constant above is only the import-time default: stage3_settings()'s Stage 3
    fingerprint reads the environment dynamically, so the execution must read
    the same value the same way — otherwise a flag set after import is ignored
    by the pass while the fingerprint records it (or the reverse)."""
    return env_bounded_int("STIX_VERIFY_MIN_RELS", default=_VERIFY_MIN_RELS)


def hold_non_statement_enabled() -> bool:
    """STIX_VERIFY_HOLD_NON_STATEMENT read at CALL time (issue #1269) — the
    same source stage3_settings()'s fingerprint reads."""
    return env_bool("STIX_VERIFY_HOLD_NON_STATEMENT", default=_VERIFY_HOLD_NON_STATEMENT)


# #1200 — ADR-0119: the blind answer schema is {q, target, quote} (locked by
# tests/test_issue_962.py and measured per ADR-0138, so no field may be added
# without a new bench run), and this module never decides negation from a regex
# on the quote.  The blind form therefore renders NO assertion status: a
# retrieved claim keeps the extraction's (`_claim_assertion`), so a relation the
# text denies ("X did not use Y") but the extraction defaulted to affirmed
# ships AFFIRMED.  The mode — off by default — is documented as INCOMPATIBLE with
# ADR-0119's "denied is kept and marked" guarantee (a denied claim is still never
# dropped: it is kept, only possibly under the wrong polarity).
BLIND_FORM_RENDERS_ASSERTION = False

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

# Issue #962, variante 4 — the multi-class verdict replaces the boolean:
# "supported" keeps the claim, "denied" keeps it marked polarity=denied,
# "hypothetical" keeps it marked modality=hypothetical (its founding word must
# be in the quote, as for any non-certain modality), "unsupported" refutes it.
VERIFY_VERDICTS: tuple[str, ...] = ("supported", "denied", "hypothetical", "unsupported")


class _VerifyItem(BaseModel):
    """One item of a 3d answer, as parse_numbered_claims reads it — the shape
    the provider is constrained to (issue #955)."""
    model_config = ConfigDict(extra="forbid")
    n: int
    verified: bool
    quote: str | None = None
    context: str | None = None
    assertion: AssertionStatus | None = None


class _BlindItem(BaseModel):
    """One row of a blind-question answer (issue #962, STIX_VERIFY_BLIND):
    the claim is NOT shown, so the row is (question, tool/malware, sentence).
    `context` (issue #1269) is optional: a blind row may say what the quoted
    sentence IS, and the code passes it through to the hold_non_statement
    decision when it is there."""
    model_config = ConfigDict(extra="forbid")
    q: int
    target: str
    quote: str | None = None
    context: str | None = None


def verify_response_schema(count: int, *, blind: bool = False, cite_first: bool = False,
                           multiclass: bool = False, context: bool = False) -> dict:
    """The JSON schema of one 3d batch answer (issue #955): an array of
    numbered verdicts, `n` bounded to this batch, `assertion` the ADR-0119 status
    object, and `context` from the closed list when the caller reads it (#1551).

    Issue #962 form variants, all opt-in: `blind` swaps the item for
    {q, target, quote} rows (one per actor/tool pair the passage states);
    `cite_first` adds `justification` and orders quote + justification BEFORE
    the verdict; `multiclass` replaces the boolean `verified` with the
    `verdict` enum (VERIFY_VERDICTS).  With no variant the schema is exactly
    the pre-#962 one."""
    if blind:
        schema = model_response_schema(_BlindItem, name="verify_relationships_blind", root_array=True)
        schema["items"]["properties"]["q"] = {"type": "integer", "enum": list(range(1, count + 1))}
        # Issue #1269: a blind row may carry the closed-list `context` (#670) so
        # the hold_non_statement decision can be taken on it when present.
        if context:
            schema["items"]["properties"]["context"] = {"type": "string", "enum": list(VERIFY_CONTEXTS)}
        else:
            del schema["items"]["properties"]["context"]
        return schema
    schema = model_response_schema(_VerifyItem, name="verify_relationships", root_array=True)
    item = schema["items"]
    item["properties"]["n"] = {"type": "integer", "enum": list(range(1, count + 1))}
    if context:
        item["properties"]["context"] = {"type": "string", "enum": list(VERIFY_CONTEXTS)}
    else:
        del item["properties"]["context"]
    props = item["properties"]
    if multiclass:
        del props["verified"]
        props["verdict"] = {"type": "string", "enum": list(VERIFY_VERDICTS)}
        required = [k for k in item.get("required", []) if k != "verified"]
        item["required"] = [*required, "verdict"]
    if cite_first:
        props["justification"] = {"type": "string", "maxLength": 500}
        # Quote and justification come first, so the verdict the model renders
        # last is conditioned by what it just cited.
        order = ["n", "quote", "justification"]
        tail = [*(["context"] if context else []), "assertion"] + (["verdict"] if multiclass else ["verified"])
        item["properties"] = {k: props[k] for k in [*order, *tail]}
    return schema


def verify_enabled() -> bool:
    """Return True if self-verification is enabled via ENABLE_STIX_VERIFICATION."""
    return _VERIFY_ENABLED


# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------

# The prompts are written in full.  What they ask in `context` (#670) is read only with
# hold_non_statement on; with the rule off, prompt_form() takes it out (#1551).

# After the claims, only when the text's anaphors were resolved (#951).
_REFERENCES_NOTE = """\
In the report, each expression listed after "References:" refers to the entity
after its "=" sign (only at that position, where one is given). A sentence that
uses one states the claim about that entity as if it named it."""


def prompt_form(prompt: str, *, context: bool) -> str:
    """`prompt` as it is sent: with what it says of `context`, or without."""
    if context:
        return prompt
    prompt = re.sub(r"- Also return what the quoted .*?(?=- Return ONLY)", "", prompt, flags=re.DOTALL)
    return re.sub(r' "context": "\w+",', "", prompt)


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
                  (e.g. "may", "likely").
                  "hypothetical": the text leaves it open ("may", "might",
                  "could", "possibly").  "probable": it leans towards yes
                  ("likely", "probably")
    epoch         "current" | "past".  "past" ONLY when the text says the
                  relationship was over before the activity it reports: an
                  earlier campaign, a former member, a tool since replaced
                  ("previously used X", "in 2019, ...").  A verb in the past
                  tense ("the group used X"), or the date of the activity
                  itself, is "current".
                  A relationship that was true and then ENDED ("stopped
                  using X", "has since replaced X") is "affirmed" and "past".
                  "denied" is only for a text that says it was NEVER true, or
                  that nothing shows it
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
                  = the exact word of the QUOTED sentence that carries it.
                  "hypothetical": the text leaves it open ("may", "might",
                  "could", "possibly").  "probable": it leans towards yes
                  ("likely", "probably")
    epoch         "current" | "past".  "past" ONLY when the text says the
                  relationship was over before the activity it reports (an
                  earlier campaign, a former member, a tool since replaced).
                  A verb in the past tense, or the date of the activity
                  itself, is "current".
                  A relationship that was true and then ENDED ("stopped
                  using X", "has since replaced X") is "affirmed" and "past".
                  "denied" is only for a text that says it was NEVER true, or
                  that nothing shows it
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
# Issue #962 — form variants (prompts).  All opt-in via the env flags above;
# the env-selected form rebinds _VERIFY_SYSTEM / _VERIFY_USER_TEMPLATE at the
# bottom of this section, so all_prompts_fingerprint() (stage3_llm) sees it.
# ---------------------------------------------------------------------------

# Variante 2 — citation + justification AVANT le verdict (l'ordre des champs
# compte, "Let Me Speak Freely?"): le verdict est conditionné par ce que le
# modèle vient de citer.
_CITE_FIRST_RULE = """\
Order of the answer matters: for each claim, FIRST the exact "quote", THEN a
one-sentence "justification" of why that sentence supports (or denies) the
claim, and ONLY THEN the "verified" verdict.  Do not render a verdict you have
not just quoted and justified."""

_VERIFY_USER_TEMPLATE_CITE_FIRST = """\
Text excerpt:
---
{text}
---

Verify each relationship claim against the text above.
For each claim, in this order: the exact supporting sentence ("quote"), why it
supports the claim ("justification"), then the verdict.

Claims:
{claims}

Return a JSON array — one object per claim, fields in this order:
[
  {{"n": 1, "quote": "exact sentence from text", "justification": "why it supports the claim",
   "context": "statement", "verified": true,
   "assertion": {{"polarity": "affirmed", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 2, "quote": "the denying sentence", "justification": "why it denies the claim",
   "context": "denied", "verified": true,
   "assertion": {{"polarity": "denied", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 3, "quote": null, "justification": "no sentence in the text supports it", "verified": false}},
  ...
]"""

# Variante 4 — verdict multi-classes à la place du booléen.
_MULTICLASS_RULE = """\
The verdict is NOT a boolean.  For each claim return exactly one of:
- "supported"     a sentence in the text states the relationship;
- "denied"        a sentence explicitly NEGATES it ("no evidence that X used
                  Y") — quote the denying sentence, the claim is kept marked
                  polarity=denied, never dropped;
- "hypothetical"  the text only hedges it ("may", "might", "possibly") — quote
                  the hedging sentence and give the hedging word in
                  assertion.modality_word;
- "unsupported"   nothing in the text states or denies it."""

_VERIFY_USER_TEMPLATE_MULTICLASS = """\
Text excerpt:
---
{text}
---

Verify each relationship claim against the text above.
For each claim, find the supporting (or denying) sentence, or mark it unsupported.

Claims:
{claims}

Return a JSON array — one object per claim:
[
  {{"n": 1, "verdict": "supported", "quote": "exact sentence from text", "context": "statement",
   "assertion": {{"polarity": "affirmed", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 2, "verdict": "denied", "quote": "the denying sentence", "context": "denied",
   "assertion": {{"polarity": "denied", "modality": "certain", "epoch": "current", "source": "report"}}}},
  {{"n": 3, "verdict": "hypothetical", "quote": "the hedging sentence", "context": "statement",
   "assertion": {{"polarity": "affirmed", "modality": "hypothetical", "modality_word": "may",
                  "epoch": "current", "source": "report"}}}},
  {{"n": 4, "verdict": "unsupported", "quote": null}},
  ...
]"""

_VERIFY_USER_TEMPLATE_CITE_FIRST_MULTICLASS = """\
Text excerpt:
---
{text}
---

Verify each relationship claim against the text above.
For each claim, in this order: the exact sentence ("quote"), why it supports,
denies or only hedges the claim ("justification"), then the verdict.

Claims:
{claims}

Return a JSON array — one object per claim, fields in this order:
[
  {{"n": 1, "quote": "exact sentence from text", "justification": "why it supports the claim",
   "context": "statement", "assertion": {{"polarity": "affirmed", "modality": "certain",
   "epoch": "current", "source": "report"}}, "verdict": "supported"}},
  {{"n": 2, "quote": null, "justification": "nothing in the text states or denies it",
   "verdict": "unsupported"}},
  ...
]"""

# Variante 3 — question à l'aveugle (Chain-of-Verification): le vérifieur ne
# reçoit PAS l'affirmation; on lui demande, par acteur, quels outils/malwares
# le passage dit qu'il utilise, avec la phrase; la comparaison au claim est
# faite par le code (non retrouvé → revue).
_VERIFY_SYSTEM_BLIND = """\
You are a strict CTI fact-checker answering WITHOUT any claim in front of you.

For each numbered actor, list the tools and malware the provided text says
that actor uses, each with the EXACT sentence that states it.

Rules:
- Answer only from the text: never from training knowledge, never because an
  actor is known to use something.
- Quote the exact sentence for each tool or malware; set quote to null for an
  actor the text does not say anything about.
- If the text explicitly says an actor did NOT use something, still list it
  with the denying sentence as quote.
- Return ONLY valid JSON, no surrounding text or markdown fences.
"""

_VERIFY_BLIND_USER_TEMPLATE = """\
Text excerpt:
---
{text}
---

For each numbered actor below, answer from this passage only: which tools or
malware does the actor use? Quote the exact sentence for each one.

Actors:
{questions}

Return a JSON array — one object per (actor, tool/malware) the passage states:
[
  {{"q": 1, "target": "exact tool or malware name from the text", "quote": "exact sentence from text"}},
  ...
]"""

# Variante 5 — passage restreint : le code vérifie d'abord dans le paragraphe
# de la citation, puis élargit au texte entier.  Cette forme ne change aucune
# constante de prompt à elle seule, donc elle est aussi dite dans l'invite
# système : l'empreinte des invites (et donc le checkpoint Stage 3) bouge avec.
_PARAGRAPH_FIRST_RULE = """\
Passage-first verification: the excerpt below may be only the paragraph(s)
around a citation, not the whole report. Judge each claim only on what the
excerpt states, and quote a sentence of the excerpt."""


# The env-selected form rebinds the module-level prompt names, so
# stage3_llm.all_prompts_fingerprint() — which reads _VERIFY_SYSTEM and
# _VERIFY_USER_TEMPLATE — changes with it and a Stage 3 checkpoint never
# resumes across a change of form.  The paragraph-first form changes no
# constant on its own, so it is stated in the system prompt too (below).
# With every flag off the names are the prompts from before #670 and #962, with
# the assertion status of ADR-0119.  The _*_BASE copies are the full texts, for
# callers that select a form per call (the bench, tests) via kwargs.
_VERIFY_SYSTEM_BASE = _VERIFY_SYSTEM
_VERIFY_SYSTEM_DOCUMENT_BASE = _VERIFY_SYSTEM_DOCUMENT
_VERIFY_USER_TEMPLATE_BASE = _VERIFY_USER_TEMPLATE
if _VERIFY_BLIND:
    _VERIFY_SYSTEM = _VERIFY_SYSTEM_BLIND
    _VERIFY_SYSTEM_DOCUMENT = _VERIFY_SYSTEM_BLIND
    _VERIFY_USER_TEMPLATE = _VERIFY_BLIND_USER_TEMPLATE
else:
    if _VERIFY_CITE_FIRST:
        _VERIFY_SYSTEM = _VERIFY_SYSTEM + "\n\n" + _CITE_FIRST_RULE
        _VERIFY_SYSTEM_DOCUMENT = _VERIFY_SYSTEM_DOCUMENT + "\n\n" + _CITE_FIRST_RULE
    if _VERIFY_MULTICLASS:
        _VERIFY_SYSTEM = _VERIFY_SYSTEM + "\n\n" + _MULTICLASS_RULE
        _VERIFY_SYSTEM_DOCUMENT = _VERIFY_SYSTEM_DOCUMENT + "\n\n" + _MULTICLASS_RULE
    if _VERIFY_CITE_FIRST and _VERIFY_MULTICLASS:
        _VERIFY_USER_TEMPLATE = _VERIFY_USER_TEMPLATE_CITE_FIRST_MULTICLASS
    elif _VERIFY_CITE_FIRST:
        _VERIFY_USER_TEMPLATE = _VERIFY_USER_TEMPLATE_CITE_FIRST
    elif _VERIFY_MULTICLASS:
        _VERIFY_USER_TEMPLATE = _VERIFY_USER_TEMPLATE_MULTICLASS
if _VERIFY_PARAGRAPH_FIRST:
    # No prompt constant moves on its own for this form: state it in the system
    # prompt, so all_prompts_fingerprint() moves with the flag and a Stage 3
    # checkpoint never resumes across a change of form.
    _VERIFY_SYSTEM = _VERIFY_SYSTEM + "\n\n" + _PARAGRAPH_FIRST_RULE
    _VERIFY_SYSTEM_DOCUMENT = _VERIFY_SYSTEM_DOCUMENT + "\n\n" + _PARAGRAPH_FIRST_RULE
_VERIFY_SYSTEM = prompt_form(_VERIFY_SYSTEM, context=_VERIFY_HOLD_NON_STATEMENT)
_VERIFY_SYSTEM_DOCUMENT = prompt_form(_VERIFY_SYSTEM_DOCUMENT, context=_VERIFY_HOLD_NON_STATEMENT)
_VERIFY_USER_TEMPLATE = prompt_form(_VERIFY_USER_TEMPLATE, context=_VERIFY_HOLD_NON_STATEMENT)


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
    batch_size: int | None = None,
    cite_first: bool | None = None,
    blind: bool | None = None,
    multiclass: bool | None = None,
    paragraph_first: bool | None = None,
    coref: CorefResolution | None = None,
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

        coref: what the text's anaphors ("the group") refer to (#951), when they
                 were resolved.  The prompt lists the ones that mean an end of
                 the batch's claims; without any it does not change.  The blind
                 form does not use it.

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

    Claims are verified in batches of `batch_size` (STIX_VERIFY_BATCH_SIZE by
    default).  The result is returned unchanged when verification is disabled
    or there are fewer than STIX_VERIFY_MIN_RELS relationships.

    Issue #962 form variants (each None falls back to its env flag, default
    off, read at CALL time — issue #1269: the module constants are only the
    import-time defaults, so a flag set after import is honored here exactly
    as stage3_settings()'s fingerprint records it): `cite_first` asks for the
    quote + justification before the verdict, `blind` hides the claims and
    asks per actor which tools/malware the passage says it uses (the code
    then compares — only a claim whose OWN verb is "uses" can be retrieved,
    and a claim the blind answer does not retrieve goes to review),
    `multiclass` takes a four-class verdict instead of a boolean, and
    `paragraph_first` verifies against the paragraph of each claim's
    extraction citation first, widening to the whole text for every claim that
    is not kept there — a claim refuted on its paragraph included, since the rest
    of the text may state it (#1243, #1597).

    Issue #1269: `blind` combined with `hold_non_statement` is rejected
    explicitly (a warning is logged and the blind pass runs WITHOUT
    hold_non_statement) — the blind question carries no per-claim `context`,
    so holding on a missing context would hold 100% of the retrieved claims.

    Issue #1200 / ADR-0119: the `blind` form's answer renders no assertion status
    (BLIND_FORM_RENDERS_ASSERTION is False), so a claim it retrieves keeps the
    extraction's — a relation the text denies can ship affirmed.  The mode is
    off by default and documented as incompatible with ADR-0119's denied-
    marking guarantee.
    """
    if not (env_bool("ENABLE_STIX_VERIFICATION", default=_VERIFY_ENABLED)
            if enabled is None else enabled):
        return result

    rels = result.relationships
    if not rels or len(rels) < min_rels():
        return result

    # The quote cap bounds the quote the model may return: longer for a whole-report pass.
    quote_cap = 1_000 if document else 500
    bs = max(1, (env_bounded_int("STIX_VERIFY_BATCH_SIZE", default=_VERIFY_BATCH)
                 if batch_size is None else batch_size))
    hold_ns = hold_non_statement_enabled() if hold_non_statement is None else hold_non_statement
    pf = (env_bool("STIX_VERIFY_PARAGRAPH_FIRST", default=_VERIFY_PARAGRAPH_FIRST)
          if paragraph_first is None else paragraph_first)
    bl = env_bool("STIX_VERIFY_BLIND", default=_VERIFY_BLIND) if blind is None else blind
    cf = (env_bool("STIX_VERIFY_CITE_FIRST", default=_VERIFY_CITE_FIRST)
          if cite_first is None else cite_first)
    mc = (env_bool("STIX_VERIFY_MULTICLASS", default=_VERIFY_MULTICLASS)
          if multiclass is None else multiclass)
    if bl:
        # The blind form has no per-claim verdict to classify: it takes
        # precedence over cite_first / multiclass (same as the env rebinding).
        system = _VERIFY_SYSTEM_BLIND
        cf = mc = False
    else:
        system = _VERIFY_SYSTEM_DOCUMENT_BASE if document else _VERIFY_SYSTEM_BASE
        if cf:
            system = system + "\n\n" + _CITE_FIRST_RULE
        if mc:
            system = system + "\n\n" + _MULTICLASS_RULE
    if pf:
        system = system + "\n\n" + _PARAGRAPH_FIRST_RULE
    if bl and hold_ns:
        # Issue #1269: the blind question has no per-claim `context` to judge
        # (#670), so with hold_non_statement on, every retrieved claim would be
        # held with "verification gave no context" — 100% of them.  The
        # combination is rejected explicitly: the blind pass runs without
        # hold_non_statement.  (A blind row that DOES carry `context` is still
        # evaluated when _verify_batch is called directly with both flags.)
        logger.warning("STIX_VERIFY_BLIND + STIX_VERIFY_HOLD_NON_STATEMENT is an "
                       "incompatible combination (the blind question carries no "
                       "per-claim context): running the blind pass WITHOUT "
                       "hold_non_statement (#1269)")
        hold_ns = False
    system = prompt_form(system, context=hold_ns)
    # The words of the text are computed once and used to find each quote in the text.
    text_words = words(text)
    verified_rels: list = []
    held: list = []
    removed = 0
    # Each batch is one model call. A batch returns three lists: the claims kept
    # (verified with a quote found in the text), the claims held for review, and a count
    # of the claims refuted. The lists are joined in input order.
    for start in range(0, len(rels), bs):
        chunk = rels[start:start + bs]
        lot_kept = lot_held = lot_removed = 0
        if pf:
            # Issue #962, variante 5: the paragraph of the extraction's citation
            # first; widen to the whole text for the claims not kept there.
            passage = _citation_passage(text, [r.evidence_text for r in chunk])
            if passage is not None:
                first = _verify_batch(passage, words(passage), chunk, llm_fn, system,
                                      max_prompt_chars, quote_cap, hold_ns,
                                      cite_first=cf, blind=bl, multiclass=mc, coref=coref, whole_text=text)
                verified_rels.extend(first.kept)
                lot_kept += len(first.kept)
                # Issue #1243 — a kept claim is identified by its INDEX in the
                # lot, never by its triple's value: two claims with the same
                # (source, type, target) are two claims, and the one not kept
                # on the paragraph must still be widened to the whole text
                # (filtering by value made it vanish without a trace).
                kept_idx = set(first.kept_idx)
                rest = [r for i, r in enumerate(chunk) if i not in kept_idx]
                if rest:
                    widened = _verify_batch(text, text_words, rest, llm_fn, system,
                                            max_prompt_chars, quote_cap, hold_ns,
                                            cite_first=cf, blind=bl, multiclass=mc, coref=coref, whole_text=text)
                    verified_rels.extend(widened.kept)
                    held.extend(widened.held)
                    lot_kept += len(widened.kept)
                    lot_held += len(widened.held)
                    lot_removed += widened.removed
                removed += lot_removed
                _audit_lot(len(chunk), lot_kept, lot_held, lot_removed)
                continue
        batch = _verify_batch(text, text_words, chunk, llm_fn,
                              system, max_prompt_chars, quote_cap, hold_ns,
                              cite_first=cf, blind=bl, multiclass=mc, coref=coref, whole_text=text)
        verified_rels.extend(batch.kept)
        held.extend(batch.held)
        removed += batch.removed
        _audit_lot(len(chunk), len(batch.kept), len(batch.held), batch.removed)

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
    # Issue #1243 — the index of each kept claim in the batch's input list.
    # The paragraph_first pass needs the IDENTITY of the kept claims, not their
    # triple's value: two claims may share a triple and only one of them be kept.
    kept_idx: list = field(default_factory=list)


def _audit_lot(lot_size: int, kept: int, held: int, removed: int) -> None:
    """Issue #1243 — per-lot control counter: every claim of a lot must end up
    kept, held or refuted (kept + held + removed == lot size).  A claim in none
    of the three disappeared silently — the paragraph_first pass used to drop
    a claim whose triple matched a kept claim's.  Count the loss in llm_stats
    and log it, so the run report shows it instead of the total silently
    falling short of the lot size."""
    total = kept + held + removed
    if total != lot_size:
        from pipeline import llm_stats
        llm_stats.bump("rel_verification_lost", lot_size - total)
        logger.warning(
            f"Verification lot control: {total}/{lot_size} claims accounted for "
            f"({kept} kept, {held} held, {removed} refuted) — "
            f"{lot_size - total} claim(s) lost"
        )


def _verdict(v: dict) -> bool | None:
    """The claim's true/false verdict, or None when the answer gives none."""
    value = v.get("verified")
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def _verdict_class(v: dict) -> str | None:
    """Issue #962, multi-class form: the verdict class, or None when the answer
    gives none.  Any value outside VERIFY_VERDICTS counts as none."""
    value = v.get("verdict")
    if isinstance(value, str) and value.strip().lower() in VERIFY_VERDICTS:
        return value.strip().lower()
    return None


def _norm_name(name: str) -> str:
    """A name as the blind comparison reads it: case- and spacing-insensitive."""
    return " ".join(name.lower().split())


# The verb the blind question asks about (issue #962): "which tools or malware
# does the actor USE".  A retrieved blind row therefore only ever speaks for
# this verb — issue #1269 keyed the comparison by name alone, so a blind "uses"
# row verified an "authored-by" claim.
_BLIND_VERB = "uses"


def _norm_verb(verb: str) -> str:
    """A relationship verb as the blind comparison reads it: case- and
    separator-insensitive ("Authored By" == "authored-by")."""
    import re as _re
    return _re.sub(r"[\s_]+", "-", verb.strip().lower())


def _citation_passage(text: str, evidence_texts: list) -> str | None:
    """Issue #962, variante 5 — the passage made of the paragraphs that contain
    the claims' extraction citations, or None when there is none (then the
    whole text is the passage).  Paragraphs are blank-line separated blocks;
    a citation is located with the same word-level check as a verifier quote.
    The result is returned only when it is a real restriction: non-empty and
    strictly shorter than the whole text."""
    import re as _re

    wanted = [e for e in evidence_texts if isinstance(e, str) and e.strip()]
    if not wanted:
        return None
    paragraphs = [p for p in _re.split(r"\n\s*\n", text) if p.strip()]
    picked: list[str] = []
    for ev in wanted:
        for p in paragraphs:
            if p not in picked and stated_in(ev, words(p)):
                picked.append(p)
                break
    if not picked:
        return None
    passage = "\n\n".join(picked)
    return passage if 0 < len(passage) < len(text) else None


def _verify_batch(text: str, text_words: str, rels: list, llm_fn: Callable[[str, str], str],
                  system: str, max_prompt_chars: int | None, quote_cap: int,
                  hold_non_statement: bool = False, *,
                  cite_first: bool = False, blind: bool = False,
                  multiclass: bool = False, coref: CorefResolution | None = None,
                  whole_text: str = "") -> _Batch:
    """Verify one batch of claims.  Issue #962: `blind` hides the claims and
    asks per actor which tools/malware the passage says it uses (the code then
    compares, not retrieved → review); `cite_first` / `multiclass` change the
    answer format (schema + prompt example), not the decision rules."""
    from pipeline import llm_stats
    from pipeline.stage3_llm import RelationshipReview

    def hold(rel, reason: str):
        # Same guard as Stage 3t (stage3b_validate): a reason outside the
        # shared vocabulary (decisions.REL_HELD_REASONS) is a producer bug —
        # refuse it here instead of writing it to `held_reason`.
        if reason not in decisions.REL_HELD_REASONS:
            raise ValueError(f"unknown held reason {reason!r}")
        return RelationshipReview(**rel.model_dump(), reason=reason)

    if blind:
        # Build the numbered actor list (one question per distinct source).
        questions: list[str] = []
        seen: set[str] = set()
        for r in rels:
            key = _norm_name(r.source_value)
            if key not in seen:
                seen.add(key)
                questions.append(r.source_value)
        questions_str = "\n".join(f'{i + 1}. "{quoted_name(q)}"' for i, q in enumerate(questions))
        prompt, spotlight = fit_report(_VERIFY_BLIND_USER_TEMPLATE, text, max_prompt_chars,
                                       questions=questions_str)
        token = response_schema_ctx.set(verify_response_schema(
            len(questions), blind=True, context=hold_non_statement))
    else:
        # Build numbered claims list  (compact — saves tokens)
        claims_str = "\n".join(
            f'{i + 1}. "{quoted_name(r.source_value)}" {r.relationship_type} "{quoted_name(r.target_value)}"'
            for i, r in enumerate(rels)
        )
        references = references_to(coref, [v for r in rels for v in (r.source_value, r.target_value)],
                                   whole_text or text, passage=text)
        if references:
            # The list is data; what to do with it is said in the system prompt.
            claims_str += "\n\nReferences:\n" + "\n".join(references)
            system = f"{system}\n\n{_REFERENCES_NOTE}"
            llm_stats.bump("rel_verification_references", len(references))
        template = _VERIFY_USER_TEMPLATE_BASE
        if cite_first and multiclass:
            template = _VERIFY_USER_TEMPLATE_CITE_FIRST_MULTICLASS
        elif cite_first:
            template = _VERIFY_USER_TEMPLATE_CITE_FIRST
        elif multiclass:
            template = _VERIFY_USER_TEMPLATE_MULTICLASS
        prompt, spotlight = fit_report(prompt_form(template, context=hold_non_statement), text,
                                       max_prompt_chars, claims=claims_str)
        token = response_schema_ctx.set(verify_response_schema(
            len(rels), cite_first=cite_first, multiclass=multiclass, context=hold_non_statement))
    try:
        raw = llm_fn(f"{system}\n\n{spotlight}", prompt)
    finally:
        response_schema_ctx.reset(token)
    if not raw:
        logger.warning(f"Verification LLM call failed — {len(rels)} relationships held for review")
        llm_stats.bump("rel_verification_failed")
        return _Batch(held=[hold(r, "verification call failed") for r in rels])

    # Issue #1244: claim numbers the answer gave more than one verdict for
    # (empty in the blind form, which never numbers claims).
    conflicts: set[int] = set()
    if blind:
        answers = parse_blind_answers(raw, len(questions))
        if answers is None:
            logger.warning("Could not parse blind verification response — "
                           f"{len(rels)} relationships held for review")
            llm_stats.bump("rel_verification_unparsed")
            return _Batch(held=[hold(r, "verification answer unparseable") for r in rels])
        llm_stats.bump("rel_verification_ok")
        # The code-side comparison: (actor, verb, tool/malware) triples the blind
        # answer states, with their sentence.  Issue #1269: the key used to be
        # the bare (actor, target) pair — a blind "uses" row therefore verified
        # an "authored-by" claim.  The verb is now part of the key, and since
        # the blind question only asks what an actor USES, retrieved rows are
        # filed under that verb.  A claim whose own verb is not "uses" is not
        # retrieved — it goes to review ("silent on this claim"), never ships.
        # #1200 / ADR-0119: the blind row carries no polarity, so a retrieved
        # claim's assertion stays the extraction's (BLIND_FORM_RENDERS_ASSERTION
        # is False) — a denying citation retrieved here keeps the claim, but
        # possibly under an affirmed polarity.  Documented incompatibility, not
        # fixed here: the schema is locked and measured (ADR-0138).
        retrieved: dict[tuple[str, str], dict[str, dict]] = {}
        for q, src in enumerate(questions, start=1):
            for row in answers.get(q, []):
                tkey = _norm_name(row.get("target", ""))
                if not tkey:
                    continue
                pair = retrieved.setdefault((_norm_name(src), _BLIND_VERB), {})
                quote = row.get("quote")
                quote = quote if isinstance(quote, str) else ""
                prev = pair.get(tkey)
                if prev is None:
                    prev = pair[tkey] = {"quote": quote, "context": row.get("context")}
                else:
                    # Issue #1269: a later duplicate row with quote=None must
                    # not clobber an earlier non-empty quote with "".
                    if not prev["quote"] and quote:
                        prev["quote"] = quote
                    if prev.get("context") is None and isinstance(row.get("context"), str):
                        prev["context"] = row["context"]
        verifications: dict[int, dict] = {}
        for i, rel in enumerate(rels):
            pair = retrieved.get((_norm_name(rel.source_value),
                                  _norm_verb(rel.relationship_type)), {})
            found = pair.get(_norm_name(rel.target_value))
            if found is not None:
                item = {"n": i + 1, "verified": True, "quote": found["quote"]}
                # Issue #1269: pass the row's `context` through (#670) so the
                # hold_non_statement decision can be taken on it when present.
                ctx = found.get("context")
                if isinstance(ctx, str) and ctx.strip():
                    item["context"] = ctx
                verifications[i + 1] = item
            else:
                llm_stats.bump("rel_blind_not_retrieved")
    else:
        # Issue #1244: a duplicated `n` is collected in `conflicts` — the
        # first verdict is kept by the parser, and the claim is held below,
        # never decided by the second (contradictory) verdict.
        parsed = parse_numbered_claims(raw, len(rels), conflicts=conflicts)
        if parsed is None:
            logger.warning(f"Could not parse verification response — {len(rels)} relationships held for review")
            llm_stats.bump("rel_verification_unparsed")
            return _Batch(held=[hold(r, "verification answer unparseable") for r in rels])
        verifications = parsed
        if conflicts:
            llm_stats.bump("rel_verification_duplicate_n", len(conflicts))
        llm_stats.bump("rel_verification_ok")

    out = _Batch()
    for i, rel in enumerate(rels):
        if (i + 1) in conflicts:
            # Issue #1244: the answer gave two verdicts for this claim.  With
            # contradictory verdicts there is no single trustworthy true/false
            # one: the claim goes to review (ADR-0082), it is not verified by
            # the last verdict.
            out.held.append(hold(rel, "verification gave no true/false verdict"))
            continue
        v = verifications.get(i + 1)
        if v is None:
            out.held.append(hold(rel, "verification answer silent on this claim"))
            continue
        if multiclass:
            # Issue #962, variante 4: supported / denied / hypothetical /
            # unsupported.  "denied" and "hypothetical" keep the claim marked
            # accordingly; "unsupported" refutes it, like verified=false.
            cls = _verdict_class(v)
            if cls is None:
                out.held.append(hold(rel, "verification gave no true/false verdict"))
                continue
            if cls == "unsupported":
                out.removed += 1
                continue
            verdict: bool | None = True
            forced: dict = {}
            if cls == "denied":
                forced["polarity"] = AssertionPolarity.DENIED
            elif cls == "hypothetical":
                forced["modality"] = AssertionModality.HYPOTHETICAL
            if forced:
                raw_assertion = v.get("assertion")
                base = coerce_assertion(raw_assertion) if raw_assertion is not None else coerce_assertion(None)
                v = {**v, "assertion": base.model_copy(update=forced).model_dump(mode="json")}
        else:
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
            stated = _claim_assertion(v, rel)
            # A claim is past when the quote says when, not because its verb is in the past tense (#954).
            assertion = epoch_backed_by(stated, quote)
            if assertion is not stated:
                llm_stats.bump("rel_assertion_past_unbacked")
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
                # Issue #1244: the founding word must appear as a WHOLE word in
                # the quote — a substring test let "may" match "mayhem" and
                # "might" match "mighty".  A word shorter than two letters
                # proves nothing ("a" is a word of almost any sentence), so it
                # is refused outright.
                if len(word) < 2 or re.search(rf"\b{re.escape(word)}\b", quote.lower()) is None:
                    out.held.append(hold(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap)}),
                                         "modality word missing from the quote"))
                    continue
            if assertion.polarity == AssertionPolarity.DENIED:
                llm_stats.bump("rel_assertion_denied")
            out.kept.append(rel.model_copy(update={"evidence_text": _cut_quote(quote, quote_cap),
                                                   "evidence_label": label,
                                                   "assertion": assertion}))
            out.kept_idx.append(i)   # issue #1243: identity of the kept claim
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

