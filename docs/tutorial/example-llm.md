# The sample report with an LLM: one recorded run

This page shows what an LLM adds to the bundle of the
[tutorial](first-report.md). It is **one run of one model**, on 2026-12-24, to
read next to your own. It is not a reference: another model, or the same one on
another server, gives another result. It measures no quality either; for that, see
the [evaluation reports](../eval/README.md).

**The model is not the one qualified for 1.0.** That server
([ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)) was not
available that day.

## The run

| | |
|---|---|
| Report | [sample-report.txt](sample-report.txt), TLP:AMBER (the default) |
| Code | the pipeline of `main` at `075c8549` |
| Model | `qwen4-35b-a3b`, on a server of the local network with an OpenAI-compatible API: the report left for no external provider |
| Settings | `LLM_PROVIDER=vllm`, `VLLM_ENABLE_THINKING=false`, `LLM_TEMPERATURE=0`, `LLM_SEED=13`, `LLM_TIMEOUT=600`, `LLM_PARALLELISM=1`; every other setting at its default |
| Local models | off (`SKIP_HEAVY_MODELS=1`), as in the tutorial |
| Duration | 4 min 30 s, from the upload to `for_review`, one call at a time |

![The review page of the run with an LLM: 91 entities, 56 relationships](llm-review.png)

## What changes in the bundle

Before any review, both bundles are `validated` by Stage 5:

| STIX type | Without an LLM | With this LLM |
|---|---:|---:|
| `tool` | 7 | 20 |
| `attack-pattern` | 22 | 25 |
| `malware` | 1 | 2 |
| `course-of-action` | 0 | 42 |
| `identity` | 1 | 3 |
| `location` | 0 | 1 |
| `relationship` | 38 | 43 |
| `indicator`, `file`, `url`, `ipv4-addr`, `domain-name`, `vulnerability` | 79 | 79 |
| `artifact`, `marking-definition`, `report` | 3 | 3 |
| **All objects** | **151** | **218** |

- **The indicators and observables are the same.** The deterministic stages find
  them; the LLM adds none.
- **No actor appears**: the advisory names none.
- **The names need a review.** The model gives both `Stowaway` and
  `Stowaway Proxy Tool`, and `BusyBox` both as malware and as a tool. Of the 91
  entities, 20 wait for a decision.

## Why 56 relationships give five more links

The review page lists 56 relationships, all under **To Review** until a person
decides, and the bundle only gains five. This is
the intended behaviour: a link that is not sure waits, or is left out with a
reason.

- 46 relationships **wait for your decision**. Most are generic `related-to`
  links, which do not ship before a review
  ([ADR-0146](../adr/0146-retain-llm-related-to.md)).
- 10 are accepted by default (the API gives `"accepted": true` with
  `"decision_origin": "default"`). Nine of them still do not ship, and the ledger says
  why. For example `PowerShell uses T1059.001` is `ambiguous_name`, because
  PowerShell is both a tool and a technique here, and
  `cyber threat actors exploits CVE-2024-36401` is `unresolved_source`, because no
  actor of that name exists in the bundle.

Read the reasons of your own run:

```bash
curl -s http://127.0.0.1:8000/api/jobs/$JOB/bundle/ledger
```

## Run it yourself

Set the variables of [Qualified for 1.0](../configuration.md#qualified-for-10) in
`.env` with the address and the model of your server, restart the stack, then
upload the report again (Step 2 of the [tutorial](first-report.md)).
