# ADR-0153: The answers of the model stay constrained by a JSON schema

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, measured on a local server (#955))

**Date:** 2026-12-23, AnnoCTR added on 2026-12-24

**Deciders:** maintainer

**Relates to:** [ADR-0060](0060-evaluation-protocol.md) (measure before a change),
[ADR-0140](0140-two-pass-relations.md) (the document pass)

## Context

Since version 1.1, each call to the model carries the JSON schema of its answer where the provider has a parameter for
it (`LLM_JSON_SCHEMA`, on by default). The effect was not measured, and the code still repairs answers that a schema
should make impossible. #955 asks for a default per provider decided from a measurement, and for the list of the repairs
that no longer serve.

[The measurement](../eval/llm-json-schema-2026-12.md): on a local server, every extraction answer is valid with the
schema, against about four in five without it. The relationships of the bundle do not move more than when a
blank line is added to the prompts, and the time per report is the same. Tools score a little lower with the schema in
both comparisons (−0.017 and −0.025 of F1); techniques go down in one and not in the other. The 16 reports of AnnoCTR
dev say the same: every extraction answer valid against five in six, techniques unchanged beyond what the blank line
moves, tools −0.032 and −0.051 (3 to 5 false names more, the same right ones).

## Decision

1. **The schema stays on by default for every provider that has the parameter.** `LLM_JSON_SCHEMA=false` turns it off.

   | Provider | Default | Based on |
   |---|---|---|
   | `vllm` | on | the measurement, on an OpenAI-compatible local server |
   | `ollama`, `lmstudio` | on | the same request field; not measured |
   | `anthropic`, `mistral`, `gemini` | on | their documentation; not measured |

2. **An answer that is a list is not constrained** outside Anthropic (3d and 3t): some servers refuse the call.
3. **No repair is removed here.** The table says which ones a constrained answer no longer needs. A provider without the
   parameter, or a deployment that turns the schema off, still needs them all.

   | Repair | With the schema |
   |---|---|
   | `_normalize_llm_json` and its key tables (`_TIME_LIST_KEYS`, `_TIME_TEXT_KEYS`, `_TIME_VALUE_KEYS`) | no key or value to mend; it still adds the default values (`times`, the `assertion` fields) to nearly every answer, so the function stays |
   | `_drop_invalid_entries` | not used in these runs, with or without the schema |
   | `_try_extract_complete_items` | not used with the schema; once without it, on an AnnoCTR document answer cut at the limit |
   | `salvage_selection` | not used in these runs; a selection cut at the limit would need it |
   | `_try_complete_truncated_json` | **needed**: 5 to 7 of the 8 in-house document answers are cut at the token limit, 2 to 5 of the 16 of AnnoCTR |
   | The reading of a list in text or a code fence (3d) | **needed**: those answers are not constrained |

## Alternatives considered

- **Turn it off**: a fifth of the extraction answers would depend on the repairs again, and up to half of the document
  passes would not be read, for a gain on tools alone: about 0.02 on the eight in-house reports, 0.03 to 0.05 on AnnoCTR.
- **On for `vllm` only, off where nothing was measured** (rejected): it would change what 1.1 does for them with no
  evidence either way. The table says what was not measured instead.
- **Remove the unused repairs now** (rejected): #955 leaves it to another ticket, and a removal must keep the providers
  that are not constrained working.

## Consequences

- Nothing changes in the code or in the bundles.
- The document pass is still cut at the token limit on long reports. A schema does not solve that.
- A measurement on a hosted provider or on Ollama can still change its row of the table.
