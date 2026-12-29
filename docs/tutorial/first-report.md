# Your first report in ten minutes

This tutorial takes a machine that has only Docker to an exported STIX 2.1
bundle, using a sample report that ships with the repository. No LLM key is
needed: the shipped Docker Compose configuration runs the extraction models
off (`SKIP_HEAVY_MODELS=1` in `compose.yaml`) and Stage 3 is skipped, so the
first bundle holds what the non-LLM stages found — which is exactly the bundle
frozen in [expected-bundle.no-llm.json](expected-bundle.no-llm.json) and checked
in CI by `tests/test_tutorial_944.py`. With a qualified LLM configuration
([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)) the same
report gives a richer bundle; see [Going further with an LLM](#going-further-with-an-llm).

![The journey in five screens: import, review, decision, bundle, graph](tutorial.gif)

The sample report is [sample-report.txt](sample-report.txt): CISA Cybersecurity
Advisory AA25-266A, a U.S. Government work in the public domain (see
Appendix A below). It is short (about 30 KB), with
indicators of compromise, ATT&CK technique IDs and a figure — enough for every
stage to show something.

## Prerequisites and real costs

- Linux x86-64, or Windows with WSL2; Docker Engine 24+ and Compose v2.24+;
  `bash`, `curl`, `tar`, `sha256sum`. See [the README's quick start](../../README.md#quick-start).
- Disk: about 1.4 GB to download the two pinned images (5.6–6 GB on disk:
  `api` 2.07 GB + `worker` 3.51 GB, measured 2026-12-17), then about 5 GB of
  volumes after bootstrap (models 2.6 GB in `cti-cache`, corpora 0.2 GB, the
  PostgreSQL database with its rule store 1.6 GB; measured 2026-11-08). See
  [docs/docker.md#prerequisites](../docker.md#prerequisites).
- RAM/CPU: about 10 GB and 8 CPUs for the always-on services
  ([docs/docker.md](../docker.md)).
- Time: the clean-install check of 2026-11-14 (WSL2) ran every step PASS; the
  first `bootstrap` took 184 s on 2026-11-08 and 387 s on 2026-11-01
  ([docs/releases/1.0-qualification.md](../releases/1.0-qualification.md)).
  The sample report below reaches `for_review` in about a minute (59 s measured
  end to end on 2026-12-22, no LLM).

## Step 1 — install and start

Install a release exactly as the [README's quick start](../../README.md#quick-start)
writes it: download the release archive and its `SHA256SUMS`, verify, unpack,
`bash setup.sh`, pin the two image digests in `.env`. Then:

```bash
docker compose pull
docker compose up -d
docker compose --profile bootstrap run --rm bootstrap   # once: models, corpora, rule store
```

Expected: the web UI answers at <http://127.0.0.1:8000> and
`curl -s http://127.0.0.1:8000/api/health` prints a 200 status. With the default
`AUTH_MODE=off` there is no login; if you enabled authentication, sign in first
([Web UI](../web-ui.md)).

Leave the LLM key empty in `.env`: with `ANTHROPIC_API_KEY=` empty, Stage 3 is
skipped and each bundle holds what the other stages found — the mode this
tutorial freezes.

## Step 2 — import the sample report

```bash
curl -s -F "file=@docs/tutorial/sample-report.txt" http://127.0.0.1:8000/api/upload
# {"job_id": "…", "filename": "sample-report.txt", "status": "queued"|"processing"}
```

The web UI does the same: **New report**, choose the file, set the TLP and PAP
markings, then **Create job**. There the marking is your choice; the upload above
takes the default, TLP:AMBER.

![The New report window with the sample report and its markings](1-import.png)

Then poll the job until the pipeline is done:

```bash
JOB=<the job_id>
curl -s http://127.0.0.1:8000/api/jobs/$JOB | grep -o '"status": *"[^"]*"'
# … "processing" … then "for_review"
```

Expected: `for_review` in about a minute for this report. The job's summary
(`GET /api/jobs/$JOB/summary`) names the extracted entities and the stage
report; Stage 3 is recorded as skipped (no LLM configured).

## Step 3 — read the review page

Open <http://127.0.0.1:8000> and click the job: the [review page](../web-ui.md#review-page)
lists every extracted entity and relationship with its evidence (the quote it
was extracted from). Which entities are left to confirm varies from one run to
the next: part of them is drawn at random as a control sample.

![The review page: the report in the middle, its entities on the right](2-review.png)

Do the four review actions:

- **accept** an entity or relationship (it lands in the bundle);
- **refuse** one (it stays out, with your reason);
- **read the proof of a relationship**: each relationship row shows the quote
  (`evidence_text`) it was built from;
- **treat a held element**: entities still pending (`accepted: null`, with a
  `held_reason`) are decided one by one — accept or refuse.

A click on an entity's name shows it in the report:

![China Chopper highlighted in the sentence that names it](3-decide.png)

The same actions over the API:

```bash
curl -s http://127.0.0.1:8000/api/jobs/$JOB/entities            # list entities
curl -s -X PATCH http://127.0.0.1:8000/api/jobs/$JOB/entities/<entity_id> \
     -H 'Content-Type: application/json' -d '{"accepted": true}'   # accept
curl -s -X PATCH http://127.0.0.1:8000/api/jobs/$JOB/entities/<entity_id> \
     -H 'Content-Type: application/json' -d '{"accepted": false}'  # refuse
curl -s http://127.0.0.1:8000/api/jobs/$JOB/relationships         # list relationships
curl -s -X PATCH http://127.0.0.1:8000/api/jobs/$JOB/relationships/<rel_id> \
     -H 'Content-Type: application/json' \
     -d '{"accepted": true, "evidence_text": "…", "evidence_label": "reported"}'
```

## Step 4 — look at the graph and the decisions journal

- The [graph page](../web-ui.md#graph-page) draws the bundle: the report, its
  indicators, observables, ATT&CK techniques and the relationships you accepted
  (`GET /api/jobs/$JOB/bundle` returns the same STIX bundle as JSON).

  ![The graph of the bundle, without an LLM](5-graph.png)

- The decisions journal is the [audit trail](../api.md#audit-trail-adr-0097):
  `curl -s http://127.0.0.1:8000/api/audit` lists every accept/refuse/edit with
  who made it and when.

## Step 5 — export and read the validation verdict

On the review page, **Complete Review** then **Download STIX** give the file:

![The review completed, with the Download STIX button](4-bundle.png)

Or over the API:

```bash
curl -s http://127.0.0.1:8000/api/jobs/$JOB/bundle -o bundle.json   # the STIX 2.1 bundle
curl -s http://127.0.0.1:8000/api/jobs/$JOB/bundle/status
# {"validation": "validated", …}  — Stage 5 checked the bundle against the
# STIX 2.1 schemas; "invalid" would list the errors.
```

Expected for this sample report, in the shipped no-LLM configuration: the bundle
of [expected-bundle.no-llm.json](expected-bundle.no-llm.json) — 145 objects:

| STIX type | count | | STIX type | count |
|---|---:|---|---|---:|
| indicator | 35 | | file | 30 |
| relationship | 36 | | attack-pattern | 22 |
| tool | 7 | | url | 5 |
| ipv4-addr | 3 | | vulnerability | 2 |
| artifact, identity, malware | 1 each | | marking-definition, report | 1 each |

Compare your counts with the frozen bundle:

```bash
python3 - <<'EOF'
import json
from collections import Counter
for name, path in (("yours", "bundle.json"), ("expected", "docs/tutorial/expected-bundle.no-llm.json")):
    bundle = json.load(open(path, encoding="utf-8"))
    print(name, dict(sorted(Counter(o["type"] for o in bundle["objects"]).items())))
EOF
```

The same run from the command line (no LLM key, `SKIP_HEAVY_MODELS=1` as
Compose sets it), producing the same counts:

```bash
SKIP_HEAVY_MODELS=1 python main.py docs/tutorial/sample-report.txt --output /tmp/sample-bundle.json
```

`tests/test_tutorial_944.py` re-runs the pipeline on the sample report without
an LLM in CI and fails if those counts drift from the frozen bundle.

## Step 6 — export the detection rules

```bash
curl -s "http://127.0.0.1:8000/api/jobs/$JOB/detections/export" -o detections.zip
unzip -l detections.zip    # one file per rule + MANIFEST.json + README
```

The ZIP holds the canonical rules linked to the report's accepted ATT&CK
techniques; see [Detection coverage](../detection-coverage.md) for the filters
(`format`, `corpus`, `license`, `severity`) and the per-rule selection POST.

## Step 7 (optional) — import into OpenCTI

Administer an OpenCTI destination once (Settings → export destinations, or
`POST /api/export/opencti-destinations`), then:

```bash
curl -s -X POST http://127.0.0.1:8000/api/jobs/$JOB/export/opencti/preview \
     -H 'Content-Type: application/json' -d '{"destination": "<name>"}'
curl -s -X POST http://127.0.0.1:8000/api/jobs/$JOB/export/opencti \
     -H 'Content-Type: application/json' -d '{"destination": "<name>"}'
```

See [STIX 2.1 output & OpenCTI](../stix-output.md) and the
[API guide](../api.md) for what the preview checks.

## Going further with an LLM

The one qualified configuration is a local model server: copy the exact variables from
[docs/configuration.md](../configuration.md#qualified-for-10) ("Qualified configuration", ADR-0159)
into `.env`, restart the stack (`docker compose up -d`), and upload the sample
report again. Stage 3 then runs and the counts above grow. A different model
gives a different result, and CI checks only the no-LLM bundle.
[The expected bundle with an LLM](example-llm.md) shows what the qualified model
added to this report, and what it left for you to decide.

## Appendix A — the sample report

[sample-report.txt](sample-report.txt) is CISA Cybersecurity Advisory
**AA25-266A**, “CISA Shares Lessons Learned from an Incident Response
Engagement” (released 2025-09-23), saved as plain text from
<https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-266a>
(retrieved 2026-12-22). CISA is a U.S. federal agency, so the advisory is a
U.S. Government work, in the public domain in the United States (17 U.S.C.
§105); the repository distributes it under CC0-1.0 — see the annotation for
`docs/tutorial/sample-report.txt` in `REUSE.toml`. It contains an indicators
of compromise section (defanged C2 addresses such as `45.32.22[.]62`, MD5 file
hashes), ATT&CK technique IDs (T1595.002 and 39 more), and “Figure 1. Overview
of Threat Actor Activity”.

## Appendix B — the expected bundle

[expected-bundle.no-llm.json](expected-bundle.no-llm.json) was generated on
2026-12-27 from this checkout (base `origin/main` `cefd60fe`, with #975) by running the
sample report (SHA-256
`49e2dc82b7afc9d7bb1a9343190b78e6376ca757a9e1f3fea930ebdfd9280d33`) through the
pipeline in the shipped degraded mode: `SKIP_HEAVY_MODELS=1` (as `compose.yaml`
sets it), no LLM key, default relationship policy (none saved yet), TLP:AMBER
default. To regenerate it after an intentional pipeline change:

```bash
SKIP_HEAVY_MODELS=1 python main.py docs/tutorial/sample-report.txt \
    --output docs/tutorial/expected-bundle.no-llm.json
```

then check the diff of the counts table in Step 5 and let
`tests/test_tutorial_944.py` judge it.

## Screenshots

The screens above were taken on 2026-12-24 without an LLM, by
`scripts/capture_tutorial.mjs` (its header says how to run it), with the markings
TLP:CLEAR and PAP:WHITE. `tutorial.gif` is
the five of them, 2.5 seconds each.

The older captures under [docs/screenshots](../screenshots/README.md) show
the pages this tutorial walks through: the home page, the
[review page](../screenshots/review-page.png), the
[graph](../screenshots/graph-report-view.png) and the detection rules
([sigma-rules.png](../screenshots/sigma-rules.png)).
