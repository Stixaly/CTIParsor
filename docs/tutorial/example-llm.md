# The sample report with an LLM: the expected bundle

This page shows what the qualified LLM configuration
([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)) adds
to the bundle of the [tutorial](first-report.md). Its bundle is
[expected-bundle.llm.json](expected-bundle.llm.json), to compare with yours.

**Expect close counts, not always the same ones.** It is one run, on 2026-12-29. A
second run on the same server, with the same seed, gave the same counts; another
server or another model can give others. This page measures no
quality; for that, see the [measurement](../eval/mistral-5-nano-2026-12.md).

## The run

| | |
|---|---|
| Report | [sample-report.txt](sample-report.txt), TLP:AMBER, PAP:AMBER |
| Code | the pipeline of `main` at `0023555e` |
| Model | `mistral-5-nano`, on a server of the local network with an OpenAI-compatible API: the report left for no external provider |
| Settings | a `.env` copied from `.env.example`, with the [qualified configuration](../configuration.md#qualified-for-10) |
| Local models | off (`SKIP_HEAVY_MODELS=1`), as in the tutorial |
| Duration | 6 min 55 s, from the upload to `for_review`, four calls at a time |

![The review page of the run with an LLM: 84 entities, 63 relationships](llm-review.png)

## What changes in the bundle

Before any review, both bundles are `validated` by Stage 5:

| STIX type | [Without an LLM](expected-bundle.no-llm.json) | [With this LLM](expected-bundle.llm.json) |
|---|---:|---:|
| `course-of-action` | 0 | 49 |
| `tool` | 7 | 20 |
| `attack-pattern` | 22 | 23 |
| `identity` | 1 | 2 |
| `location` | 0 | 1 |
| `malware` | 1 | 1 |
| `relationship` | 36 | 38 |
| `indicator`, `file`, `url`, `ipv4-addr`, `vulnerability` | 75 | 75 |
| `marking-definition` | 1 | 2 |
| `artifact`, `report` | 2 | 2 |
| **All objects** | **145** | **213** |

- **The indicators and observables are the same.** The deterministic stages find
  them; the LLM adds none.
- **No actor appears**: the advisory names none.
- **The second marking is the PAP** chosen at the upload, not the work of the LLM.
- **The names need a review.** The model gives both `Stowaway` and
  `Stowaway Proxy Tool`. Of the 84 entities, 21 wait for a decision.

## Why 63 relationships give two more links

The review page lists 63 relationships, all under **To Review** until a person
decides, and the bundle only gains two. This is the intended behaviour: a link that
is not sure waits, or is left out with a reason.

- 43 relationships **wait for your decision**. 33 are generic
  links: STIX does not list that verb for those two types, so they would ship as
  `related-to`, and only after a review ([ADR-0146](../adr/0146-retain-llm-related-to.md)).
- 20 are accepted by default (the API gives `"accepted": true` with
  `"decision_origin": "default"`). Most of them still do not ship, and the ledger
  says why. For example `cyber threat actors drops China Chopper` is
  `unresolved_source`, because no actor of that name exists in the bundle.

Read the reasons of your own run:

```bash
curl -s http://127.0.0.1:8000/api/jobs/$JOB/bundle/ledger
```

## Run it yourself

Set the variables of the [qualified configuration](../configuration.md#qualified-for-10) in
`.env` with the address of your server, restart the stack, then
upload the report again (Step 2 of the [tutorial](first-report.md)).
