# ADR-0121: Stage 3t, entity type verification with a citation, is off by default

**Status:** Accepted (2026-12-19; proposed 2026-12-14 — delivered on main: `ENABLE_ENTITY_TYPE_VERIFICATION=false` by default in `contract/config.json` and `.env.example`)
**Date:** 2026-12-14
**Deciders:** maintainer
**Relates to:** ADR-0082 (a held decision waits for an analyst, with its
reason), ADR-0064 / ADR-0072 (the citation check of Stage 3d, the model of
3t), ADR-0104 (a degraded stage), ADR-0028 (evidence is a locatable quote),
issue #949, the measurement
[docs/eval/entity-type-citation-2026-12-14-off.md](../eval/entity-type-citation-2026-12-14-off.md)
(neutral witness, pass disabled, same seed) and
[docs/eval/entity-type-citation-2026-12-14-auto.md](../eval/entity-type-citation-2026-12-14-auto.md)
(pass enabled).

## Context

Stage 3t asks the LLM, for every named-entity candidate (malware, tool,
threat actor, campaign — every source: gazetteer, CyNER, GLiNER, LLM), for a
type from a closed list or "aucun", plus the report sentence that establishes
the type. The code locates the quote in the report text word-for-word (bounded
offsets, never a substring match) and requires the entity name as a whole word
inside it; without a valid citation the entity is **held for review**
(`held_reason`), never silently dropped, and the MappingLedger and the review
card show the reason. Candidates whose (name, type) is an unambiguous ATT&CK
gazetteer entry (one MITRE id, one type) skip the call; an unreadable gazetteer
index grants no exemption.

The issue fixed the adoption criterion **before** the measurement: default ON
iff (a) false-kept with the pass ≤ 50 % of false-kept without it, (b) true-lost
with the pass ≤ 5 % of the true-typed candidates, (c) ≤ 0.10 LLM calls per
candidate.

Measurement: 8 in-house gold reports, 483 candidates (258 true-typed, 225
false), provider vllm on the LAN (one IP literal, no DNS), model
qwen4-35b-a3b, `LLM_TEMPERATURE=0`, `LLM_SEED=13`.

## Measurement

Witness (off): all 483 candidates kept (258 true, 225 false), 0 LLM calls.

Pass enabled (auto): 35 of the 258 true-typed candidates kept with their type,
2 retyped to the gold type, **221 held for review (85.7 %)**; **0 of the 225
false candidates kept** (all 225 held or retyped). 435 held in total, with
reasons: answer silent on the entity 177, "aucun" 172, unparseable answer 58,
quote not found in the text 19, type without a quote 6, quote that does not
name the entity 3. Cost: 16 calls for 483 candidates (**0.0331 calls/candidate**),
100 371 prompt + 18 381 completion tokens, 248.8 s, 0 failed calls, 0 cut
answers. Gazetteer exemption: 42 of the 258 true names (16.3 %) would be spared
the call in production.

Verdict against the pre-fixed criterion: (a) 0 ≤ 112.5 — met; **(b) 221 > 12.9
— failed by a factor of 17**; (c) 0.0331 ≤ 0.10 — met.

## Decision

1. **`ENABLE_ENTITY_TYPE_VERIFICATION` defaults to `false` (opt-in).**
   `contract/config.json` records `{"set": false, "values": ["false"]}` and
   `.env.example` documents the variable commented out. With the default,
   pipeline output and LLM cost are unchanged.
2. **`ENTITY_TYPE_VERIFY_BATCH_SIZE=40` and `ENTITY_TYPE_VERIFY_MIN_ENTITIES=1`**
   keep the batch bounds of Stage 3d when the pass is on.
3. **The gazetteer exemption stays** (one MITRE id + one type skips the call;
   measured 16.3 % of gold true names), and an unreadable index exempts
   nothing.
4. **Re-enabling by default requires a new published measurement** in
   `docs/eval/` that meets all three clauses of the criterion above, fixed
   before that measurement.

## Options rejected

- **Default ON.** Clause (b) fails by a factor of 17: the model leaves most
  candidates unanswered (silent / "aucun" = 349 of the 435 held), so 85.7 % of
  true-typed entities would leave the bundle for review. The verification
  itself is precise — 0 false candidates kept — the recall failure is in the
  model's coverage of the batch, not in the citation check.
- **Drop the pass.** When the model does answer, the citation check works as
  designed (0 of 225 false kept; quotes located word-for-word with the name as
  a whole word). The pass stays available, opt-in, for reports where review
  capacity exists.

## Consequences

- Default runs make no extra LLM calls and produce the same bundles; the
  `BUNDLE_AFFECTING` entry is still added (scope "extraction"), because a run
  with the setting on writes different rows (held entities, retypes).
- An analyst who enables the pass gets held entities with their `held_reason`
  in the ledger and on the review card, never a silent drop; a cut or empty
  LLM answer holds the entities and feeds the call/token/cut counters.
- Measured cost when enabled: 0.0331 calls and ~119 800 tokens per 483
  candidates, ~249 s on the LAN vLLM.
