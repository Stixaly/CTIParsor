# ADR-0159: Mistral 5 Nano on a local server is the qualified LLM configuration

**Status:** Accepted (2026-12-29)
**Date:** 2026-12-29
**Deciders:** maintainer
**Amends:** ADR-0100 decision 1 (the model and its settings) and the model named in its decision 3
**Relates to:** ADR-0060 (one reading of the test split), ADR-0072, ADR-0074 (amendment of 2026-12-28), ADR-0097

## Context

- The server of `Inferact/Qwen3.8-27B-NVFP4` was decommissioned in December 2026. The configuration that ADR-0100
  qualifies can no longer be run, so no release can repeat its measurement.
- The maintainer's server now serves `mistral-5-nano`. It reads text and images, and always reasons before it
  answers: a request can only ask for more or less of it.
- The prompts changed on 2026-12-28 (ADR-0074, amendment). Every earlier score describes other prompts.

## Decision

**1. The qualified LLM configuration is a local server with an OpenAI-compatible API serving `mistral-5-nano`, for the
text and for the figures.**

| Setting | ADR-0100 | Now |
|---|---|---|
| `LLM_PROVIDER`, `VISION_PROVIDER` | `vllm` | unchanged |
| `VLLM_MODEL` | `Inferact/Qwen3.8-27B-NVFP4` | `mistral-5-nano` |
| `VLLM_ENABLE_THINKING` | `false` | `true` |
| `LLM_TEMPERATURE` | `0` | `0.6` |
| `LLM_SEED`, `LLM_TIMEOUT` | `13`, `600` | unchanged |
| `LLM_MAX_OUTPUT_TOKENS` | default | `16384` |
| `LLM_MAX_RESPONSE_LENGTH` | default | `100000` |
| `LLM_PARALLELISM` | `1` | `4` |
| `VISION_TIMEOUT_S`, `VISION_CONCURRENCY` | default | `600`, `4` |
| `WORKER_JOB_TIMEOUT` | `3600` | unchanged |

**2. Decisions 2 and 4 of ADR-0100 stay**: Anthropic is supported and not qualified, and `.env.example` ships neither
this configuration nor the address of a server.

**3. What 1.0 and 1.1 published stays as written.** Their figures describe the former model.

## Why these settings

- **Temperature 0.6.** 154 recorded calls were replayed. At 0, 7 answers ran in a loop until the ceiling; at 0.3, 2; at
  0.6, 1.
- **Thinking declared on.** It cannot be turned off, and the technique selection gives a reasoning model a higher
  ceiling.
- **A seed does not vary the answers by itself.** With a fixed seed the model gives the same answer again, even at 0.6.
  The two measured runs therefore take 13 and 14.

## Evidence

Code of `1cae1991`, ATT&CK 19.2, 2026-12-28 and 2026-12-29. No report failed in any run, and no call failed on AnnoCTR.

**AnnoCTR test, 34 reports, read once after the settings were frozen.** F1, strict:

| | Qwen3.8 (`qualified-vllm-annoctr-1`, 2026-11) | Mistral 5 Nano (`candidate-mistral-5-nano-test`) |
|---|---:|---:|
| Techniques, parent level | 0.695 (P 0.694, R 0.696) | 0.705 (P 0.712, R 0.699) |
| Techniques, mean per report | 0.544 | 0.583 |
| Malware | 0.317 | 0.323 |
| Threat actors | 0.408 | 0.411 |
| Tools | 0.360 | 0.429 |
| Identities | 0.391 | 0.345 |
| Locations | 0.526 | 0.458 |

**In-house set, 8 reports, two runs with figures on**, scored on the exported bundle against the annotation of
2026-11-07. Precision / recall:

| | Qwen3.8 | Mistral, seed 13 | Mistral, seed 14 |
|---|---|---|---|
| Techniques | 0.63 / 0.64 | 0.70 / 0.76 | 0.68 / 0.73 |
| Relationships, kinds the annotation covers | 0.16 / 0.40 | 0.45 / 0.30 | 0.46 / 0.36 |
| Indicators of compromise | 0.39 / 0.67 | 0.52 / 0.73 | 0.52 / 0.73 |

- The two runs differ by 0.02 on the F1 of the techniques and by 0.04 on that of the relationships.
- For two AI models that read the reports, 66 % and 70 % of the relationships of the two runs are right (applied
  later, with the third version of the annotation)
  ([readings](../eval/relation-readings-1022.md)).

The counts and the commands are in the [measurement page](../eval/mistral-5-nano-2026-12.md).

## What it does not say

- **That Mistral is better than Qwen3.8.** The code, the prompts and the settings changed between the runs, not the
  model alone. The comparison shows only that the qualified level did not drop on the techniques. Identities and
  locations are lower on AnnoCTR.
- One reading of the test split has no spread.
- The in-house annotation was prepared with an AI and arbitrated by one person.
- **Answers can still reach the ceiling**: 8 in the two in-house runs and 1 on AnnoCTR test. What was complete is kept;
  in the technique selection, the rest goes to review.
- **The runs had CyNER, GLiNER and both verifications on**, as on the maintainer's machine. CyNER is off by default
  (ADR-0099), and the image has no spaCy model: #1377 measures what ships.
- The quality of the figure reading alone was not measured with this model.
- The server announces a name, not the revision of the weights. No other quantisation, server or hardware was measured.

## Consequences

- `docs/configuration.md`, `docs/support-policy.md`, the installation page and the measurement script name the new
  configuration.
- The tutorial shows a run of it ([example](../tutorial/example-llm.md)).
- A reading of AnnoCTR test for another setting of this model is a new decision (ADR-0060).

## What would reverse it

- The maintainer's server serves another model.
- A run of a release candidate that falls clearly below these figures.
