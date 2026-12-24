# ADR-0152: the text provider and its model, chosen from the settings within a list the deployment sets

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1450)
**Date:** 2026-12-23
**Deciders:** maintainer
**Amends:** ADR-0148, section 1 (the provider and model names were excluded from the settings)
**Relates to:** ADR-0112 (LLM diagnostic), ADR-0148 to ADR-0150 (administrable settings), #1445 (inference test),
#1452 (vision and OCR)

## Context

The text provider and its model are read from `LLM_PROVIDER` and one model variable per provider. Changing either
means editing `.env` and restarting the API and the workers. ADR-0148 left them out of the settings, because they
decide where a report is sent: a name typed by mistake can send reports to a hosted provider, or make every new
analysis fail.

## Decision

### 1. The deployment sets the list, the administrator chooses in it

`LLM_ADMIN_PROVIDERS` lists the providers that may be chosen. The deployment's own provider is always one of them.
Unset, it is the only one, and an administrator can change its model only. The list, the addresses (`*_BASE_URL`),
the keys and `LLM_LOCAL_HOSTS` stay in the deployment: the settings refuse those names, and no route takes an
address.

### 2. A revision holds the pair, or nothing

A settings revision may hold `LLM_PROVIDER` and that provider's model variable (`VLLM_MODEL`, `ANTHROPIC_MODEL`…).
They are saved together or not at all: half a pair would mix a choice with a deployment value that can change later.
Without them the deployment's pair applies, as before. A restore that leaves
one of the two names out leaves both out. `api/llm_choice.py` checks them; the closed registry of
ADR-0148 and the rerun overrides do not change.

A model name has 1 to 200 characters, among letters, digits and `. _ : / @ + -`. A URL, a `..` and a text that
looks like a credential are refused.

### 3. A worker answers for the pair before it is saved

`POST /api/llm/inference-test` takes an optional `{ provider, model }`. The worker checks the pair against its own
list, then runs the two steps of #1445 with that pair and the other active settings. The pair asked for is stored
with the test (migration v0037).

A pair that differs from the active one is saved, or restored, only when the last inference test:

- was asked for exactly that pair;
- had its text step answered (`ok`);
- finished less than 15 minutes ago, on the database clock.

The image step is shown and does not block: a text-only model may be chosen. The deployment's own pair needs no test.
It is the way back when no worker answers.

### 4. An analysis keeps its pair

The pair is part of the revision an analysis is submitted with (ADR-0148, section 3). Its process applies it before
the pipeline is imported. A later rebuild of its bundle can ask the model again (Stage 4c): it uses the analysis's
pair, through `pipeline.stage3_llm.text_choice`, a context of the call that never touches the process's environment.
The diagnostic, the TLP preview and the inference test use the active pair in the same way.

### 5. No provider takes the place of another

When the deployment withdraws a provider from its list, an analysis submitted with it fails and names
`LLM_ADMIN_PROVIDERS`. The diagnostic then lists that variable among what the provider lacks. A rebuild of a finished analysis leaves Stage 4c out. Nothing falls back to another provider,
local or hosted. The TLP policy applies to the provider chosen, as it does to the deployment's.

### 6. What the screen shows

The diagnostic lists each allowed provider (`choices`): the host of the deployment's address, whether it is local,
the names of what it lacks, and the models a local server lists. A hosted provider is not called. The preview says
when a choice sends reports to a remote provider, and when the figures follow the text (`VISION_PROVIDER=auto`, or
vLLM without `VISION_MODEL`).

## Consequences

- **A new pair needs a running worker.** Without one, only the deployment's own pair can be saved.
- **A hosted provider can be chosen only when the TLP policy lets the test through.** The test uses the default
  marking (`STIX_TLP`). When that marking forbids the provider, the test sends nothing and proves nothing. Such a
  provider can still be set in the deployment.
- **The proof is of an answer, not of quality.** The test checks that the model answers. It says nothing about the
  extraction, which is measured apart (ADR-0060).
- **A server may ignore the model name.** Some local servers answer with the model they have loaded. The test then
  passes, and the run records the name that was asked for.
- **The API and the workers need the same list.** A worker with a shorter one refuses the test (`not_allowed`) and
  fails the analysis.
- **Every worker must run this version before a pair is chosen.** An older worker does not read the pair of a test
  and tests its active settings. The upgrade procedure stops the workers before the migration.

- **The test covers the pair, not the other settings of the same save.** It runs with the active settings, so a budget
  or a timeout changed together with the pair is not tested.
- **The second opinion stays in the deployment.** `CONSENSUS_PROVIDER` is not part of the choice; the TLP policy
  applies to it as before.

## Alternatives considered

- **A free address in the settings** (rejected): the API would send reports to any host an administrator types.
- **Saving first and testing after** (rejected): the analyses submitted in between would fail.
- **Falling back to the deployment's provider when the chosen one fails** (rejected): a report could go to a provider
  nobody chose for it.
- **Setting `os.environ` in the API for a rebuild** (rejected): the API serves several requests at once, and each
  would see the others' provider.
