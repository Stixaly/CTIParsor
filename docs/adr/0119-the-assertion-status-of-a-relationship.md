# ADR-0119: The assertion status of a relationship — denied relations stay in the bundle, marked

**Status:** Accepted (2026-12-19; proposed 2026-12-12 — delivered on main: `AssertionStatus`, migration v0028, `x_assertion_*` on SROs, `tests/test_assertion_status.py`. Persistence end-to-end (`assertion_json` on the worker's INSERT) is #1194, open PR branch `fix/1194-worker-assertion-json`; see the amendment of 2026-12-19 below re #1047)
**Date:** 2026-12-12
**Deciders:** maintainer
**Relates to:** ADR-0034 (a negated selection is not an atom), ADR-0028 (evidence kept apart from context), ADR-0063 (dates), ADR-0082 (held claims), ADR-0094 (the contract surfaces)

## Context

`EvidenceLabel` (`models/schemas.py`) grades **how well the source supports** a
claim — observed / reported / assessed / inferred / gap. It says nothing about
**what kind of claim** it is. A report that says "we found no evidence that X
used Y" is, today, indistinguishable in the bundle from a report that says "X
used Y": Stage 3d either refutes the claim (no supporting sentence → removed)
or verifies it, and the SRO carries only `confidence`, `x_evidence_label` and
`x_evidence_text` (`pipeline/stage4_stix_mapping.py`). An analyst reading the
bundle cannot tell an affirmed edge from a denied one, a certain one from a
hypothetical one, or a claim of the report from an attribution to a named
vendor. ADR-0034 already decided the equivalent question for Sigma selections
and IoC atoms: **a negation is data, not an absence** — it must be kept and
marked, never silently dropped. Issue #954 asks for the same on
relationships.

Four dimensions of the claim are useful to a reader, and all four are stated
in the text itself:

| Dimension | Values | Textual cue |
|---|---|---|
| polarity | `affirmed` \| `denied` | "no evidence that X used Y", "X did not use Y" |
| modality | `certain` \| `probable` \| `hypothetical` + the founding word | "likely", "may", "appears to" |
| epoch | `current` \| `past` | "previously used", "in an earlier campaign" (see the amendment of 2026-12-28; a date stays in `times`, ADR-0063) |
| source | `report` \| `named_third_party` + the named party | "Vendor Z attributes Y to X" |

## Decision

1. **The status is a separate structure, not an extension of `EvidenceLabel`.**
   `EvidenceLabel` keeps grading source solidity only; mixing polarity into it
   would break every existing reader of `evidence_label` (DB column, API,
   `x_evidence_label`, frontend). `models/schemas.py` gains
   `AssertionStatus(polarity, modality, modality_word, epoch, source,
   source_name)` with closed whitelists (`AssertionPolarity`,
   `AssertionModality`, `AssertionEpoch`, `AssertionSource`) and a 200-character
   cap on the two free-text qualifiers (`modality_word`, `source_name`).
   `RelationshipExtracted` gains `assertion: AssertionStatus` defaulting to the
   explicit default `affirmed / certain / current / report`, so an LLM answer
   without the field still validates — the default is explicit, and Stage 3d
   counts it in `llm_stats` (`rel_assertion_defaulted`).

2. **Stage 3 asks for it, Stage 3d renders it.** The chunk and document-level
   prompts of `pipeline/stage3_llm.py` describe the four dimensions and their
   textual cues, including the denying sentence. The verification pass
   (`pipeline/stage3d_verify.py`) returns the status with each verdict; the
   founding word of a non-certain modality is **required to appear in
   `evidence_text`**, otherwise the claim is held for review (ADR-0082), not
   guessed.

3. **A denied relationship is kept and marked, never silently removed.** When
   the text supports the *negation* of the claim, the verifier answers
   `verified=true` with `polarity=denied` and the denying sentence as quote:
   the relation stays in `relationships` and in the bundle with
   `x_assertion_polarity=denied`. `verified=false` (nothing in the text, not
   even a negation) still removes the claim. An empty, cut or unparseable
   verifier answer still holds every claim of its batch in `rel_review` —
   never a suppression.

4. **Persistence and surfaces.** Migration v0028 adds
   `relationships.assertion_json` (TEXT, nullable — expand-then-contract,
   ADR-0077). The relationships API reads and writes it and exposes
   `assertion` like `evidence_text`. Stage 4 writes four short whitelisted
   strings on every SRO built from an extracted relationship:
   `x_assertion_polarity`, `x_assertion_modality`, `x_assertion_epoch`,
   `x_assertion_source` (custom properties, `allow_custom=True`); the founding
   word and the named party stay in `evidence_text` / `assertion_json`, capped,
   not as extra STIX properties. `contract/stix.json` and
   `contract/openapi.json` are regenerated (`scripts/contract.py write`). The
   frontend rail shows a badge for a denied polarity and a non-certain
   modality; report text is rendered as React text nodes, so it is escaped.

5. **Known limit, accepted for this change.** `api/worker.py` is reserved to
   other issues (#1063/#690), so its relationships `INSERT` does not list
   `assertion_json` yet: rows the worker writes keep it NULL, and the API
   shows the explicit default for them. Within a run the status flows
   in-memory Stage 3 → 3d → 4 into the bundle; persisting it on the worker's
   insert is the one-line follow-up when worker.py is next touched.

   *Amendment 2026-12-19 (#1194): the limit is lifted.* The worker's
   relationships `INSERT` now lists `assertion_json` (written from
   `rel.assertion` via `assertion_to_json`, for `relationships` and
   `rel_review` rows alike), and the finalize (`re_run_final_stages`) re-reads
   it with `assertion_from_json` when it rebuilds `RelationshipExtracted` from
   the stored rows — so a denied/hypothetical/past/named_third_party status
   survives the run → store → rebuild round trip into the bundle's
   `x_assertion_*` properties, and an analyst PATCH of the assertion is no
   longer reset to the default at finalize. The Stage 3r baseline rewrite
   (`_stage3r_relation`) keeps the column on MATCHED rows; baseline-imported
   rows still store NULL (the baseline intake does not read `x_assertion_*`,
   a separate open point). The decision itself is unchanged.

## Amendment (2026-12-19): #1047 asked for the opposite — not retained

Issue #1047 (open, sub-task #954-c) asks that a denied relationship **not
leave** ("niée → la relation ne part pas, décision au ledger"). This ADR
decides the opposite, and this amendment records the explicit decision
(ADR-0060) that closes the contradiction: **a denied relationship stays in
the bundle, marked** `x_assertion_polarity=denied` (decision 3 above).

Why #1047's reading is not retained: the denying sentence is itself the
evidence. ADR-0034 already decided the equivalent question for Sigma
selections and IoC atoms — **a negation is data, not an absence**. Dropping
the denied relation would erase the proof and make "the report denies that X
used Y" indistinguishable in the bundle from "the report says nothing about
X and Y"; the denying quote stays in `evidence_text` / `assertion_json` as
the citation that carries the denial. What #1047 rightly wants — that a
denied link never *reads* as an affirmed one in OpenCTI, which drops `x_`
properties at import — is covered by the readable Claim line in the SRO's
description (ADR-0093) and the review-card badge (decision 4), not by
suppression.

Effectivity: on `main`, the status flows in-memory Stage 3 → 3d → 4 into the
bundle, and the relationships API reads and writes `assertion_json`
(migration v0028). #1194 (merged 2026-12-19) makes it effective end-to-end by
persisting `assertion_json` on the worker's INSERT and giving it back to
Stage 4 on a rebuild. #1047 stays open; its "ne part pas" requirement is
explicitly not retained by this decision.

*Amendment 2026-12-26 (#954).* The readable Claim line named above was not written
until this date: `pipeline/edge_justification.py` now puts it under the title of the
description for any status other than affirmed / certain / current / report, and the
review badge shows the epoch and the source as well. A relationship that is not
plainly affirmed still keeps its confidence: a ceiling is the open decision of #1047.

*Amendment 2026-12-27 (#954).* `past` is kept only when the quoted sentence places the claim in time: a year, or a
word such as "previously". Without one, the epoch is `current`, the default. The model gave `past` to any verb in the
past tense, so most links marked so were not. The claim is not held for review, unlike one whose modality word is
missing: the link stays right without the mark. Stage 3d counts these in `llm_stats` (`rel_assertion_past_unbacked`).
The words are looked for in English; a year is read in any language.

*Amendment 2026-12-28 (#954).* The prompts define `past`: the report says that the relationship was over before the
activity it describes. A verb in the past tense, or the date of that activity, is `current`. The check of the date stays.
Measured in `docs/eval/assertion-accuracy-2026-12.md`.

## Consequences

- The evaluation gold's `negatives` (36 cases, 12 of them relations) must be
  re-read as *denied claims kept and marked*, not as claims that must be
  absent: a denied relation in the bundle is a correct outcome when the text
  denies it. No numeric target is set here; `tests/test_assertion_status.py`
  counts the gold cases and checks the behaviour, not a score.
- Out of scope: negation of IoC detections (ADR-0034, `ioc_role.py`), issue
  #670, and any change to confidence thresholds.
- Security: the report text is untrusted and reaches the LLM prompt
  (injection), the quote lands in `evidence_text` → `assertion_json` → the
  bundle JSON → the frontend. All values are whitelist-bounded or capped at
  200 chars, DB writes are parameterised, and the frontend renders the quote
  as escaped React text. No shell, no network from any of these paths.
