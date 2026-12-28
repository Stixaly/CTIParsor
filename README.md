# CTIParsor

<p align="center">
  <img src="docs/screenshots/homepage.png" alt="CTIParsor dashboard" width="720">
</p>

**Turn unstructured CTI reports into validated STIX 2.1 bundles, with the evidence behind every claim.**

<p>
  <a href="https://github.com/Stixaly/CTIParsor/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI on main" src="https://github.com/Stixaly/CTIParsor/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/Stixaly/CTIParsor/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/Stixaly/CTIParsor"></a>
  <img alt="STIX 2.1" src="https://img.shields.io/badge/STIX-2.1-1f6feb">
  <img alt="MITRE ATT&CK" src="https://img.shields.io/badge/MITRE-ATT%26CK-c0392b">
  <img alt="Python 3.14" src="https://img.shields.io/badge/python-3.14-3776ab?logo=python&logoColor=white">
  <img alt="React + FastAPI" src="https://img.shields.io/badge/UI-React%20%2B%20FastAPI-61dafb?logo=react&logoColor=white">
  <img alt="Docker Compose" src="https://img.shields.io/badge/install-Docker%20Compose-2496ed?logo=docker&logoColor=white">
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-green"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Stixaly/CTIParsor"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Stixaly/CTIParsor/badge"></a>
</p>

**New here?** [Your first report in ten minutes](docs/tutorial/first-report.md): from a machine that has only Docker to an exported STIX 2.1 bundle, with a sample report and no LLM key.

**Documentation:** [stixaly.github.io/CTIParsor](https://stixaly.github.io/CTIParsor/) (searchable, versioned by release).

CTIParsor reads a threat-intelligence report — a PDF, DOCX, PPTX, XLSX, CSV,
HTML, TXT or Markdown file, pasted text, or a URL — and produces a valid **STIX 2.1 bundle**
ready for OpenCTI — qualified per OpenCTI version, see the
[compatibility table](docs/support-policy.md#opencti-compatibility) in the
support policy.
It can also push a validated bundle to a **TAXII 2.1** server (experimental): the
[capability table](docs/support-policy.md#capabilities-implemented-qualified-limits)
says which servers it was tested with.
MISP is not supported in 1.0. Given a STIX 2.1 bundle you already hold, it
enriches that bundle instead: the bundle's objects ship as received (what it
cannot keep is listed with the reason), CTIParsor adds what the report states,
and the Report object is re-issued under its id
([enrich mode](docs/web-ui.md#enrich-mode-adr-0090), ADR-0090).

**Deterministic extraction** (regex + multi-layer NER) does the groundwork;
**LLM enrichment** adds TTPs, relationships and malware attribution. Every LLM
claim then has to survive a **post-LLM hallucination filter**,
**self-verification** of relationship *and* TTP claims (the model must quote
the supporting sentence), optional **cross-model consensus**, and NATO-style
**evidence grading**. Techniques are normalised **offline against MITRE
ATT&CK**, and every bundle carries **STIX provenance markings** (TLP, optional
PAP, authoring identity). The LLM stage is optional: without an API key the
pipeline still produces valid STIX.

Each report is also mapped to a **detection-coverage matrix** against local
**Sigma, Suricata and YARA** corpora, from which you export exactly the rules
you want.

Two ways to use it:

- **Web UI** (React + FastAPI) — interactive review, relationship editing, STIX
  graph with the official OASIS icons, detection coverage and corpus settings.
- **CLI** (`main.py`) — scripting and batch processing.

---

## Contents

- [Highlights](#highlights)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Usage](#usage)
- [What the bundle contains](#what-the-bundle-contains)
- [Detection coverage](#detection-coverage)
- [Configuration](#configuration)
- [Installation and deployment](#installation-and-deployment)
- [Development](#development)
- [Documentation](#documentation)
- [Feedback and contributing](#feedback-and-contributing)
- [License](#license)

---

## Highlights

- **Hybrid extraction** — regex IoCs (IPs, domains, URLs, hashes, CVEs,
  registry keys, file paths…), an ATT&CK gazetteer, semantic TTP matching,
  then LLM enrichment; CyNER 2.0 and GLiNER zero-shot NER are optional and
  off by default. Stage 1f can read figures from a PDF, including a URL
  capture's PDF archive. By default it follows the text provider when that
  provider has a figure reader, its model passes the image probe, TLP allows the
  call and Stage 3 is enabled.
- **Built against hallucination** — every LLM-returned name is checked against
  the source text, a technique must be backed by a verbatim quote, and the
  relationships the LLM extracts are asked for one and checked against it. Each
  relationship carries a label for how the report states it (`observed` /
  `reported` / `assessed` / `inferred` / `gap`). The label is not a reliability
  level: [measured precision per label](docs/pipeline.md#what-the-evidence-label-does-not-say).
- **Clean STIX 2.1** — ATT&CK normalisation, alias canonicalisation
  (`APT34` = `OilRig`), IoCs routed through Indicators, TLP/PAP markings and
  `created_by_ref` on every object, the source document embedded as an
  `artifact`, and validation before export.
- **Analyst in the loop** — annotated text and original-file views, keyboard
  review, drag-to-relate, an interactive STIX graph, and a relationship policy
  that pins the links you require.
- **Detection coverage** — rules are matched on the report's actual observables,
  not just its ATT&CK tags, ranked with the evidence behind each rank, and
  exported as a ZIP of exactly the rules you selected.
- **Self-hosted and offline-capable** — one Docker Compose stack (API, workers,
  PostgreSQL). Local extraction stages can run offline after bootstrap;
  the full air-gapped install is experimental. Authentication is opt-in;
  simultaneous use by several analysts was checked with test accounts only
  ([what was checked](docs/releases/multi-analyst-qualification.md)).

**Release scope.** The [1.0.0 qualification dossier](docs/releases/1.0-qualification.md)
records the run on `ee7847f`: one analyst, the local vLLM configuration with
figures on, and OpenCTI 7.260930.0. The shipped Anthropic default was not
qualified. A French scanned report and a non-English text report went through
the workflow; OCR and multilingual extraction accuracy were not measured.
This README also describes work on `main`; see [Unreleased](CHANGELOG.md#unreleased)
and the [support policy](docs/support-policy.md#capabilities-implemented-qualified-limits)
for the distinction.

---

## Measured limits

Extraction quality is measured and published, including the bad numbers: per-stage
precision/recall on the in-house gold set, relation false-positive taxonomy, LLM
selection cut-off studies — see [docs/eval/](docs/eval/README.md). The review workflow is
the other half of the measurement: [review-effort](docs/eval/review-effort.md) tracks
how long a review takes and what is left wrong after it.

ATT&CK techniques have two scores, and both matter. The **parent** score accepts `T1059` for `T1059.001`; the
**exact id** is what OpenCTI or a Navigator layer receives.

| Measured on | F1, parent | F1, exact id |
|---|--:|--:|
| [AnnoCTR test](docs/eval/baseline-2026-10.md), 34 reports, which annotates almost no sub-technique | 0.690 | 0.415 |
| [In-house set](docs/eval/ttp-exact-id-935-981.md), 8 reports, half of the techniques are sub-techniques | 0.714 | 0.629 |

The two lines used different models, so they do not compare with each other.

## Screenshots

<p align="center">
  <img src="docs/screenshots/review-page.png" alt="Review workspace — annotated entities, marginalia and relationships" width="92%">
  <br><em>Review workspace — entity annotation, marginalia, and evidence-graded relationship review</em>
</p>

| | |
|:---:|:---:|
| <img src="docs/screenshots/homepage.png" alt="Dashboard" width="430"><br>**Dashboard** — drag-and-drop upload + kanban | <img src="docs/screenshots/review-page-PDF-view.png" alt="Review — Source view" width="430"><br>**Source view** — inline original file (PDF / HTML / TXT / MD) |
| <img src="docs/screenshots/graph-report-view.png" alt="STIX graph" width="430"><br>**STIX graph** — relationships with official OASIS icons | <img src="docs/screenshots/detection-coverage.png" alt="Detection coverage — format board, matrix and granular export" width="430"><br>**Detection coverage** — per-format readiness + granular rule selection |
| <img src="docs/screenshots/relationships-settings.png" alt="Relationship policy" width="430"><br>**Relationship policy** — canonical STIX links, pin / auto | <img src="docs/screenshots/Sigma-rules-settings.png" alt="Settings" width="430"><br>**Settings** — Sigma corpus management |

---

## Quick start

Docker is the only supported way to install, develop and run CTIParsor
(ADR-0054). The host needs:

- Linux on x86-64, or Windows with WSL2: the image is published for
  `linux/amd64` only;
- Docker Engine 24+ and Compose v2.24+ (`docker compose version`), with your
  user in the `docker` group: the commands below run as that user, not under
  `sudo` (`setup.sh` stops at its Docker check without access to the daemon,
  and under `sudo` it writes `.env` and `.secrets/` as root's);
- `bash`, `curl`, `tar` and `sha256sum`, which every Linux distribution has;
  `git` and `make` only to build from source;
- about 5 GB of disk for the image and 5 GB for the volumes after
  bootstrap, and the memory of [docs/docker.md](docs/docker.md#prerequisites).

**Install a release.** Each release on the
[Releases page](https://github.com/Stixaly/CTIParsor/releases) has an archive
of the repository at its tag (`compose.yaml`, `docker/`, `setup.sh`,
`.env.example`: what Compose needs beside the images) and, in its notes, the
digests of its images: the `api` image and the `worker` image (#1067). The
first two lines name 1.1.0, the latest release when this was written; for a
newer one, take the three values from its notes.

<!-- scripts/check_clean_install.sh: INSTALL_FILES -->
```bash
version=1.1.0 digest=sha256:ae333094d46f8dde58354f70c07647b5db9266831ce60a33e8b3dc48ae913fd1
worker_digest=sha256:86891982f013216072bdad2a0992ee4c9a11caa783dcbec3dafc65b590310b27
curl -fsSLO https://github.com/Stixaly/CTIParsor/releases/download/v$version/ctiparsor-$version.tar.gz
curl -fsSLO https://github.com/Stixaly/CTIParsor/releases/download/v$version/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf ctiparsor-$version.tar.gz
cd ctiparsor-$version
bash setup.sh
echo "CTI_IMAGE=ghcr.io/stixaly/ctiparsor@$digest" >> .env
echo "CTI_WORKER_IMAGE=ghcr.io/stixaly/ctiparsor-worker@$worker_digest" >> .env
```

`sha256sum` must print `ctiparsor-1.1.0.tar.gz: OK` (with your version).
`setup.sh` writes `.env` from `.env.example` and a database password; it
downloads and starts nothing. Choose the LLM provider in `.env` now
([Configuration](#configuration)). With `ANTHROPIC_API_KEY=` empty, Stage 3 is
skipped and each bundle holds what the other stages found. A key does not turn
Stage 3 on by itself: `.env.example` ships `STIX_TLP=amber`, which refuses the
hosted providers (anthropic, gemini, mistral), so Stage 3 is skipped there too.
Set `STIX_TLP=clear` or `green`, or use a local provider, for Stage 3 to run
([egress policy](docs/configuration.md#egress-policy-tlp)). The one qualified
configuration is a local vLLM — the exact variables to copy are in
[docs/configuration.md#qualified-for-10](docs/configuration.md#qualified-for-10)
(ADR-0100); until you set them, the app's **Installation** page (`/install`)
says in one screen that Stage 3 did not run, what the bundles are missing and
why (ADR-0112, issue #939). The `.env` of 0.2.0
holds a placeholder key instead (`sk-ant-xxxxxxxxxxxxxxxxxxxx`), which makes
Stage 3 fail on every report wherever the TLP lets it run: empty it unless you
set a real key (`sed -i 's/^ANTHROPIC_API_KEY=.*/ANTHROPIC_API_KEY=/' .env`). Releases
after 0.2.0 ship it empty. Then, from the same directory:

<!-- scripts/check_clean_install.sh: INSTALL_START -->
```bash
docker compose pull
docker compose up -d
docker compose --profile bootstrap run --rm bootstrap
```

`pull` fetches the two images by their digests (about 1.4 GB to download,
5.6 GB on disk, [docs/docker.md](docs/docker.md#prerequisites)) and those of
PostgreSQL and the capture proxy. Pinned by digest, an image is never built
instead: if the pull fails, `up` stops with `build tag cannot
contain a digest`. `up -d` starts `app`, `worker`, `postgres` and
`capture-proxy`; the web UI is at <http://127.0.0.1:8000>. `bootstrap`, once,
downloads the models (2.6 GB) into the `cti-cache` volume, clones the
detection corpora (0.2 GB) and builds the rule store of about 85,600 rules in the
database (1.6 GB): 184 s for the first `bootstrap` in the clean-install check of
2026-11-08 (0.6.0, then upgraded; [docs/releases/1.0-readiness.md](docs/releases/1.0-readiness.md)),
and 387 s on the clean install of
[TESTING.md](TESTING.md#clean-install-from-the-published-image) (2026-11-01,
without an `HF_TOKEN`). Restarting, upgrading to the next
release and backing up are in
[docs/docker.md](docs/docker.md#day-to-day-operations) and
[docs/upgrading.md](docs/upgrading.md#from-one-release-to-the-next).

**Build from source instead** (to change the code, or for a commit that is not
a release): a clone at a release tag, with no `CTI_IMAGE` or
`CTI_WORKER_IMAGE` in `.env`, builds the images `ctiparsor:local` and
`ctiparsor:worker`.

```bash
git clone https://github.com/Stixaly/CTIParsor.git && cd CTIParsor
git checkout v1.1.0              # a release tag; main is where development happens
bash setup.sh
docker compose build             # or: make docker-build (stamps the git revision)
docker compose up -d
docker compose --profile bootstrap run --rm bootstrap
```

> [!IMPORTANT]
> **`docker compose up -d` alone fetches no detection rules.** The
> Sigma/Suricata/YARA corpora live in the same `postgres` database as the job
> store (ADR-0053) — Postgres being reachable has no bearing on whether
> corpora get downloaded, that only happens once something parses and
> ingests them. Without the `bootstrap` run above, `app` and `worker` start
> fine but Settings → Detection Corpora shows 0 rules for every corpus.
> Bootstrap clones every corpus and rebuilds the store in one process; if you
> instead sync corpora one-by-one from Settings → Redownload, do them **one
> at a time** — each sync rewrites the whole store, and two overlapping ones
> contend for the same rows.

**Process your first report**

- **Web UI** — open <http://127.0.0.1:8000>, drop a file, paste text or give a
  URL, then review the result and download the bundle.
- **CLI** — `worker cli` runs the pipeline in the `worker` image (the `app`
  image is the slim API target without the ML stack, #1067), the report
  read from `input/` and the bundle written to the `cti-state` volume
  ([docs/docker.md](docs/docker.md#day-to-day-operations), *CLI mode*):

  ```bash
  docker compose run --rm -v "$PWD/input":/input:ro worker cli /input/your_report.pdf --output /app/output/your_report.json
  ```

  `docker compose run --rm dev cli …` and `make run-dir` (every file dropped in
  `input/`) use the `dev` image instead, with the repository bind-mounted
  live (ADR-0054). It is not published: the first call builds it from the
  source tree (the Dockerfile's `dev` stage), which takes the network and
  several minutes. They are for development, from a clone.

Supported input formats: `.pdf` `.docx` `.pptx` `.xlsx` `.csv` `.html` `.htm` `.txt` `.md`

The full container guide is [docs/docker.md](docs/docker.md); moving an
existing install is [docs/upgrading.md](docs/upgrading.md).

---

## How it works

### The pipeline

A report goes through the stages below, in this order. **The API worker, the
`main.py` CLI and the `--stage full` benchmark run the same sequence**
(`pipeline/orchestrator.py`, ADR-0059), and every run records which stages
ran, were skipped (disabled, model missing, no LLM provider) or failed.

| Stage | What it does | Runs |
|---|---|---|
| **1** Ingestion | PDF / DOCX / HTML / TXT / MD (plus PPTX / XLSX / CSV on `main` since #1025) → normalised text; experimental OCR for scanned PDFs; refangs `hxxps://`, `[.]`, `[at]`…; paragraph-aware chunks with overlap | always |
| **1f** Figure reading | A vision model transcribes figures from a PDF upload or capture archive into the text | `VISION_PROVIDER=auto` follows the text provider (not `gemini` or `lmstudio`, which have no figure reader), subject to the image probe, TLP egress and Stage 3 being enabled |
| **2** Regex IoCs | IPs, domains, URLs, emails, MACs, ASNs, paths, registry keys, hashes, CVEs, raw ATT&CK IDs | always |
| **2b** Gazetteer NER | Aho-Corasick scan for the malware, tools and groups ATT&CK knows | always |
| **2c** TTP candidates | Retrieves ranked ATT&CK candidates per passage (descriptions and procedure examples, BM25 and dense) for 3f to choose from; with `TTP_MODE=verify`, emits techniques by sentence-transformer similarity instead | always |
| **2d** CyNER 2.0 | DeBERTa-v3 cybersecurity NER — malware and threat groups | off by default — `CYNER_ENABLED=true` turns it on (ADR-0099) |
| **2e** GLiNER | Zero-shot NER — sectors, campaigns, infrastructure, actors not yet in ATT&CK | on by default for sectors and countries — `GLINER_ENTITY_TYPES`, `GLINER_ENABLED` |
| **2g** Alias lists | Splits "X (aka Y, Z)" constructs into threat-actor names no dictionary knows yet | always |
| **3** LLM enrichment | Actors, malware, tools, TTPs, relationships with an evidence quote, targets, mitigations | with an LLM provider that the TLP allows ([egress policy](docs/configuration.md#egress-policy-tlp)) |
| **3b** Hallucination filter | Fuzzy-matches every LLM-returned name against the source chunk | with Stage 3 |
| **3d** Relationship verification | A second LLM call must quote the sentence supporting each relationship; what it cannot decide waits for an analyst, out of the bundle (ADR-0082) | on by default — `ENABLE_STIX_VERIFICATION` (false turns it off) |
| **3f** TTP selection | Chooses the techniques among 2c's candidates and the LLM's proposals, each with a quote the code finds in the text; a failed call ships nothing (`TTP_MODE=verify`: checks the LLM's techniques after the fact) | on by default — `ENABLE_TTP_VERIFICATION` (false turns it off) |
| **3e** Cross-model consensus | A second provider re-runs relationship-bearing chunks; agreement raises confidence | opt-in — `ENABLE_CONSENSUS` |
| **3doc** Document-level relations | One call over the whole report for relationships between facts stated far apart | on by default — `ENABLE_DOCUMENT_LEVEL_RELATIONS` (false turns it off) |
| **3c** ATT&CK normalisation | Canonical technique names and IDs, once per document; parent dropped when a sub-technique is present | always |
| **3r** Baseline reconciliation | Matches the run's entities and relationships to the STIX 2.1 bundle the analyst gave, and imports the bundle's entries nothing extracted; Stage 4 then merges what the report adds into that bundle (ADR-0090) | enrich jobs only — `STIX_ENRICHMENT_ENABLED`, on by default |
| **2f** CVE enrichment | Description and CVSS v3 score for each CVE, from a local cache; the CIRCL lookup that fills it is opt-in | always (cache) — network with `CVE_ENRICHMENT` |
| **4** STIX mapping | SCOs, SDOs, Indicators, relationships, TLP/PAP markings, authoring identity | always |
| **4b** Graph completion | ATT&CK-curated edges and transitive inference, each labelled as inferred or reported; the ATT&CK-curated ones stay out of the exported bundle unless `completion.reference` is on (ADR-0106) | on by default — policy `completion` |
| **4c** Long-distance prediction | The LLM links disconnected sub-graphs — a quote is required | opt-in — policy `completion.long_distance` |
| **5** Validation & export | `stix2` + `stix2-validator`, then `output/{report}_bundle.json` | always |

Every stage that needs no LLM runs offline once `bootstrap` has cached the
models, except the opt-in CVE lookup. The full stage diagram, what each
quality layer catches and why, the ATT&CK indexes and the offline matrix are in
**[docs/pipeline.md](docs/pipeline.md)**.

### Architecture

High-level component map — ingress/API, the CTI pipeline stages, persistence,
the analyst UI, and the detection-coverage subsystem, with how they talk to
each other and to external services (LLM provider, web sources, rule
corpora). For the file-by-file layout see
[Project structure](docs/development.md#project-structure); for deployment
topology (processes, stores, sizing) see
[docs/architecture.md](docs/architecture.md). The edges labelled *enrich* exist
only when the analyst also gives a STIX 2.1 bundle to enrich (ADR-0090);
[docs/pipeline.md](docs/pipeline.md#stages) draws the two workflows, full
extraction and enrich mode, side by side.

```mermaid
flowchart TD

subgraph group_ingress["Ingress &amp; API"]
  node_api_gateway["FastAPI API<br/>[main.py]"]
  node_web_capture["Web Capture<br/>[web_capture.py]"]
  node_worker["Pipeline Worker<br/>[worker.py]"]
  node_auth_gate["Auth Gate<br/>[api/auth/middleware.py]"]
end

subgraph group_pipeline["CTI Pipeline"]
  node_cli_runner["CLI Runner<br/>[main.py]"]
  node_document_ingestion["Document Ingestion"]
  node_entity_extraction["Entity Extraction"]
  node_llm_enrichment["LLM Enrichment<br/>[stage3_llm.py]"]
  node_egress_check["Egress Check<br/>[pipeline/egress.py]"]
  node_claim_verification["Claim Verification<br/>[stage3d_verify.py]"]
  node_mitre_normalization["MITRE Normalization<br/>[stage3c_mitre.py]"]
  node_baseline_reconciliation["Baseline Reconciliation<br/>[baseline_stix.py]"]
  node_stix_builder["STIX Builder"]
  node_bundle_validation["Bundle Validation"]
end

subgraph group_persistence["State &amp; Storage"]
  node_job_queue["Job Queue<br/>[queue_loop.py]"]
  node_job_store[("Job Store<br/>[db.py]")]
  node_baseline_store[("Baseline Store<br/>[baseline_store.py]")]
  node_audit_store[("Audit Trail<br/>[api/audit.py]<br/>audit_events")]
end

subgraph group_ui["Analyst UI"]
  node_review_ui["Review Workspace<br/>[Review.tsx]"]
  node_graph_ui["STIX Graph<br/>[Graph.tsx]"]
  node_policy_ui["Policy Settings<br/>[Policy.tsx]"]
end

subgraph group_coverage["Detection Coverage"]
  node_coverage_ui["Coverage Matrix<br/>[Coverage.tsx]"]
  node_settings_ui["Corpus Settings<br/>[Settings.tsx]"]
  node_coverage_engine["Coverage Engine<br/>[coverage.py]"]
  node_rule_store[("Rule Corpus Store<br/>[store.py]")]
end

node_analyst(("Analyst"))
node_web_source(("Web Source"))
node_llm_provider(("LLM Provider"))
node_corpus_sources(("Rule Sources"))

node_analyst -->|"submits report (+ STIX bundle)"| node_auth_gate
node_auth_gate -->|"checks session or token"| node_api_gateway
node_api_gateway -.->|"writes audit_events"| node_audit_store
node_api_gateway -.->|"enrich: stores the bundle"| node_baseline_store
node_web_source -.->|"serves page"| node_web_capture
node_api_gateway -.->|"captures URL"| node_web_capture
node_web_capture -.->|"returns content"| node_api_gateway
node_api_gateway -->|"creates job"| node_job_store
node_api_gateway -->|"queues job"| node_job_queue
node_job_queue -->|"dispatches job"| node_worker
node_worker -->|"runs pipeline"| node_document_ingestion
node_cli_runner -->|"reads report"| node_document_ingestion
node_document_ingestion -->|"passes text"| node_entity_extraction
node_entity_extraction -->|"passes entities"| node_llm_enrichment
node_llm_enrichment -->|"checks TLP"| node_egress_check
node_egress_check -.->|"allowed providers only"| node_llm_provider
node_llm_enrichment -->|"passes claims"| node_claim_verification
node_claim_verification -->|"passes claims"| node_mitre_normalization
node_mitre_normalization -->|"maps techniques"| node_stix_builder
node_mitre_normalization -.->|"enrich: passes rows"| node_baseline_reconciliation
node_baseline_store -.->|"enrich: validated index"| node_baseline_reconciliation
node_baseline_reconciliation -.->|"enrich: matched rows, merge"| node_stix_builder
node_stix_builder -->|"passes bundle"| node_bundle_validation
node_bundle_validation -->|"saves result"| node_job_store
node_worker -->|"updates progress"| node_job_store
node_review_ui -->|"edits review"| node_api_gateway
node_api_gateway -->|"serves entities"| node_review_ui
node_graph_ui -->|"reads bundle"| node_api_gateway
node_api_gateway -->|"returns relationships"| node_graph_ui
node_policy_ui -->|"updates policy"| node_api_gateway
node_settings_ui -->|"manages corpora"| node_api_gateway
node_coverage_ui -->|"requests coverage"| node_api_gateway
node_api_gateway -->|"computes coverage"| node_coverage_engine
node_coverage_engine -->|"reads rules"| node_rule_store
node_corpus_sources -.->|"syncs rules"| node_rule_store
node_coverage_ui -->|"exports rules"| node_api_gateway

click node_api_gateway "https://github.com/stixaly/ctiparsor/blob/main/api/main.py"
click node_auth_gate "https://github.com/stixaly/ctiparsor/blob/main/api/auth/middleware.py"
click node_egress_check "https://github.com/stixaly/ctiparsor/blob/main/pipeline/egress.py"
click node_audit_store "https://github.com/stixaly/ctiparsor/blob/main/api/audit.py"
click node_web_capture "https://github.com/stixaly/ctiparsor/blob/main/pipeline/web_capture.py"
click node_job_queue "https://github.com/stixaly/ctiparsor/blob/main/api/queue_loop.py"
click node_job_store "https://github.com/stixaly/ctiparsor/blob/main/api/db.py"
click node_worker "https://github.com/stixaly/ctiparsor/blob/main/api/worker.py"
click node_cli_runner "https://github.com/stixaly/ctiparsor/blob/main/main.py"
click node_document_ingestion "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage1_ingestion.py"
click node_entity_extraction "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage2_extraction.py"
click node_llm_enrichment "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage3_llm.py"
click node_claim_verification "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage3d_verify.py"
click node_mitre_normalization "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage3c_mitre.py"
click node_stix_builder "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage4_stix_mapping.py"
click node_bundle_validation "https://github.com/stixaly/ctiparsor/blob/main/pipeline/stage5_validation.py"
click node_baseline_reconciliation "https://github.com/stixaly/ctiparsor/blob/main/pipeline/baseline_stix.py"
click node_baseline_store "https://github.com/stixaly/ctiparsor/blob/main/api/baseline_store.py"
click node_review_ui "https://github.com/stixaly/ctiparsor/blob/main/frontend/src/pages/Review.tsx"
click node_graph_ui "https://github.com/stixaly/ctiparsor/blob/main/frontend/src/pages/Graph.tsx"
click node_policy_ui "https://github.com/stixaly/ctiparsor/blob/main/frontend/src/pages/Policy.tsx"
click node_coverage_ui "https://github.com/stixaly/ctiparsor/blob/main/frontend/src/pages/Coverage.tsx"
click node_settings_ui "https://github.com/stixaly/ctiparsor/blob/main/frontend/src/pages/Settings.tsx"
click node_coverage_engine "https://github.com/stixaly/ctiparsor/blob/main/pipeline/detection/coverage.py"
click node_rule_store "https://github.com/stixaly/ctiparsor/blob/main/pipeline/detection/store.py"

classDef toneNeutral fill:#f8fafc,stroke:#334155,stroke-width:1.5px,color:#0f172a
classDef toneBlue fill:#dbeafe,stroke:#2563eb,stroke-width:1.5px,color:#172554
classDef toneAmber fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#78350f
classDef toneMint fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d
classDef toneRose fill:#ffe4e6,stroke:#e11d48,stroke-width:1.5px,color:#881337
classDef toneIndigo fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#312e81
classDef toneTeal fill:#ccfbf1,stroke:#0f766e,stroke-width:1.5px,color:#134e4a
class node_api_gateway,node_web_capture,node_worker,node_auth_gate toneBlue
class node_cli_runner,node_document_ingestion,node_entity_extraction,node_llm_enrichment,node_egress_check,node_claim_verification,node_mitre_normalization,node_baseline_reconciliation,node_stix_builder,node_bundle_validation toneAmber
class node_job_queue,node_job_store,node_baseline_store,node_audit_store toneMint
class node_review_ui,node_graph_ui,node_policy_ui toneRose
class node_coverage_ui,node_settings_ui,node_coverage_engine,node_rule_store,node_analyst,node_web_source,node_llm_provider,node_corpus_sources toneIndigo
```

### Containers

How the stack runs: the containers, their networks and ports, and what
reaches the internet.

```mermaid
flowchart LR
    analyst(("Analyst"))
    internet(("Internet"))
    subgraph frontend ["network frontend, has egress"]
        proxy["proxy (profile)<br/>nginx, TLS + password<br/>:8443"]
        app["app<br/>API + web UI<br/>:8000"]
        worker["worker x N<br/>the pipeline"]
        bootstrap["bootstrap (run once)<br/>models, corpora, rule store"]
        capproxy["capture-proxy<br/>Squid egress filter<br/>:3128"]
    end
    subgraph backend ["network backend, internal, no route out"]
        pg[("postgres :5432<br/>job store + rule store")]
    end
    subgraph llm ["network llm"]
        ollama["ollama (profile)<br/>local LLM :11434"]
    end
    analyst -->|"HTTPS, other machines"| proxy --> app
    analyst -.->|"HTTP, 127.0.0.1 only"| app
    app --> pg
    worker --> pg
    bootstrap --> pg
    bootstrap -->|"model and corpus downloads"| internet
    worker --> ollama
    app -->|"URL capture"| capproxy -->|"public addresses only"| internet
    app -->|"corpus sync"| internet
    worker -->|"LLM APIs, HuggingFace, CVE"| internet
```

| Container | Image | What runs in it | Port |
|---|---|---|---|
| `app` | the CTIParsor image, command `serve` | the API, the web UI, URL capture, finalize | 8000, published on 127.0.0.1 |
| `worker` | the same image, command `worker` | the pipeline, one subprocess per report | none |
| `bootstrap` (run once) | the same image, command `bootstrap` | the schema, the models, the corpora, the rule store | none |
| `postgres` | `postgres:18-alpine` | both stores, and the job queue | 5432, internal |
| `capture-proxy` | Squid | the URL tab's egress filter | 3128, internal |
| `proxy` (profile) | nginx | TLS and a password in front of `app` | 8443, published |
| `ollama` (profile) | Ollama | a local LLM | 11434, internal |

**One image for three roles.** `app`, `worker` and `bootstrap` are the image
published to `ghcr.io/stixaly/ctiparsor`, started with different commands, so
the API and the workers always run the same code (ADR-0044). The other
containers run upstream images, pinned by digest and configured from
`docker/`.

[docs/architecture.md §2](docs/architecture.md#2-the-pieces) has the details:
the code in each container, every flow with its port, and every outbound
destination with the setting that turns it off.

---

## Usage

### Web UI

```
Ingest — one of three (ADR-0029)
  │   File   drag-and-drop or file picker (PDF/DOCX/PPTX/XLSX/CSV/HTML/TXT/MD, 50 MB)
  │   Paste  plain text, Markdown, or HTML source — markup is stripped
  │   URL    headless Chromium renders the page server-side; the PDF is
  │          archived for review, its DOM text is what gets ingested
  │
  ▼
Processing  ─── Real-time progress bar (SSE)
  ▼
For Review  ──►  Reviewing  ──►  Completed
  (Kanban)       (Review page)   (Graph + Download)
```

| Page | What you do there |
|---|---|
| **Dashboard** | Ingest reports, follow their progress, track them on a kanban board |
| **Review** | Accept, reject or add entities and relationships on the annotated text, a rendered preview, the original file, or the ranked **Detections** tab — with keyboard shortcuts |
| **Graph** | Explore the bundle that will ship, see why each link exists, edit links, download the bundle |
| **Policy** (`/policy`) | Choose which `source → verb → target` links are pinned, and how graph completion behaves |
| **Coverage** (`/coverage/:jobId`) | Read the detection-coverage matrix, select rules, export them |
| **Settings** (`/settings`) | Manage the detection-rule corpora |
| **Login** (`/login`) | Sign in with a local account or the identity provider, when `AUTH_MODE` is not `off` |
| **Account** (`/account`) | Your user and your own API tokens |
| **Access** (`/access`) | Admin only: users, roles, and every API token |

Page-by-page guide, keyboard shortcuts and auto-accept rules:
[docs/web-ui.md](docs/web-ui.md).

### CLI

```bash
docker compose run --rm dev cli input/report.pdf                          # one file
docker compose run --rm dev cli input/report.pdf --output output/apt29.json
docker compose run --rm dev cli --input-dir input/ --output-dir output/   # a whole folder

docker compose run --rm dev cli input/report.pdf --no-llm                 # no LLM call, figures included
docker compose run --rm dev cli input/report.pdf --disable-stage 2d,2e    # ablation
docker compose run --rm dev cli input/report.pdf --require-stage 3        # fail if the LLM cannot run
```

Stage ids: `1 1f 2 2b 2c 2d 2e 2g 3 3d 3f 3e 3doc 3t 3i 3r 2f 4 4b 4c 5`; `1`
(ingestion) and `3r` (baseline reconciliation) cannot be disabled.
`PIPELINE_DISABLED_STAGES` (comma-separated) does the same for every run of a
process, the API worker included. `--no-llm` (Stage 3 disabled) sends nothing
to an LLM, figures included: under the default `VISION_PROVIDER=auto` figures go
where the text goes, so Stage 1f is skipped too. A `VISION_PROVIDER` that names a
provider is an explicit choice and still reads them. The CLI applies the relationship policy
saved in the job store, like the worker (`--policy db`, the default), or
`--policy none` / `--policy file.json`.

### REST API

Everything the UI does goes through a REST API: upload and ingestion, jobs,
entities, relationships, the relationship policy, progress (SSE), coverage and
rule export, queue status, corpora and NER thresholds. Interactive docs are
served at `http://localhost:8000/docs`; the reference is
[docs/api.md](docs/api.md).

---

## What the bundle contains

- **Observables** — one SCO per IoC: `ipv4-addr` / `ipv6-addr`, `domain-name`,
  `url`, `email-addr`, `file` (hashes, paths, file names), `mac-addr`,
  `autonomous-system`, `windows-registry-key`.
- **Domain objects** — `attack-pattern` (ATT&CK, with its external reference),
  `malware`, `threat-actor`, `intrusion-set`, `tool`, `campaign`,
  `vulnerability` (CVE), `infrastructure`, `course-of-action`, and the targets:
  `location` (country) and `identity` (sector).
- **Indicators** — every accepted IoC gets an `indicator` with its STIX
  pattern, linked `based-on` to the observable. A YARA, Suricata, Snort or
  Sigma rule quoted in the report becomes an `indicator` holding the rule
  itself — only if it compiles or parses the way OpenCTI requires.
- **Relationships** — `relationship` SROs with a confidence score and an
  label for how the report states them (`x_evidence_label`, not a reliability
  level); edges added by graph completion or by
  the policy say which rule produced them.
- **Provenance** — a TLP (and optional PAP) marking and `created_by_ref` on
  every object, the source document as an `artifact` SCO, and a `report` SDO
  wrapping it all.

Full mapping table and custom properties: [docs/stix-output.md](docs/stix-output.md).

---

## Detection coverage

Each report is scored against local rule corpora — a mix of **public** repos
(committed in `detection_corpora.yaml`, reproducible) and **private** repos
(the gitignored `detection_corpora.local.yaml` overlay). This is detection
*readiness*, not lab validation.

| Format | Extension | Deploys to |
|---|---|---|
| Sigma | `.yml` | SIEM · log correlation |
| Suricata | `.rules` | IDS · network sensor |
| YARA | `.yar` | Scanner · files & memory |

A real store holds **85,639 rules in 12 corpora** (measured 2026-11-08, in
[docs/releases/1.0-readiness.md](docs/releases/1.0-readiness.md)), and coverage,
drill-in and export keep the three formats distinct throughout (ADR-0015 /
ADR-0022).

- **The Coverage page** lays the report's ATT&CK techniques out by tactic and
  colours each by a readiness score: rules in two or more corpora, in one, or
  in none. The rules listed under a technique are only those that hold a value
  the report actually contains — a hash, domain, path, tool or malware name
  (ADR-0030) — because sharing an ATT&CK tag says little about the report:
  across two real reports the tag join selects **25,493 rules of which 4 match
  anything in them**.
- **Artifact coverage** (ADR-0025) scores the report's own hashes, addresses,
  domains, paths, registry keys, tools and malware names instead of its
  techniques, grouped by **Pyramid of Pain** tier. It is served by
  `GET /api/jobs/{id}/coverage/artifacts`; the UI does not show it yet.
- **Rule proposals** — the Review page's **Detections** tab ranks rules on the
  report's observables (weighted by how rare each value is) and platform, and
  shows which value matched which rule field (ADR-0014).
- **Granular export** — select per rule, technique, tactic, corpus or format,
  then download a ZIP with each rule in its native extension and a manifest
  of licences and exclusions.

The `bootstrap` run already clones the corpora and builds the rule store,
including the rule-title index for brand evidence (ADR-0031, rebuilt with the
store since #363). One thing it leaves to you:

```bash
docker compose --profile bootstrap run --rm bootstrap bootstrap --no-models  # later: re-clone every corpus and rebuild the store
```

`bootstrap` takes `--no-models` (skip the model downloads), `--no-corpora` (skip
the corpus clone and the rule store) and `--strict`, which exits 1 when a model
does not download, when the models do not load from the cache with the network
off (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`), or when a corpus does not
sync. The air-gap packager runs it with `--strict`.

Walkthrough, scoring details and troubleshooting:
[docs/detection-coverage.md](docs/detection-coverage.md).

---

## Configuration

All configuration lives in `.env`, which `setup.sh` creates from
`.env.example`. The one choice you have to make is the LLM provider:

| Provider | `LLM_PROVIDER` | Settings | Runs locally |
|---|---|---|---|
| Anthropic (default; not qualified for 1.0) | `anthropic` | `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` | |
| Google Gemini | `gemini` | `GEMINI_API_KEY`, `GEMINI_MODEL` | |
| Mistral AI | `mistral` | `MISTRAL_API_KEY`, `MISTRAL_MODEL` | |
| Ollama | `ollama` | `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_API_KEY` (if the server needs a key) | ✅ (`--profile ollama`) |
| vLLM (qualified for 1.0) | `vllm` | `VLLM_BASE_URL`, `VLLM_MODEL`, `VLLM_API_KEY` (if the server needs a key) | ✅ |
| LM Studio | `lmstudio` | `LMSTUDIO_BASE_URL`, `LMSTUDIO_MODEL`, `LMSTUDIO_API_KEY` (if the server needs a key) | ✅ |

The configuration qualified for 1.0 is a local vLLM serving
`Inferact/Qwen3.8-27B-NVFP4`, with figures read through the same server — the
exact variables to copy are the single qualified block of
[docs/configuration.md#qualified-for-10](docs/configuration.md#qualified-for-10)
([settings](docs/configuration.md#qualified-for-10)). Anthropic is supported as an
option and is not qualified for 1.0 ([ADR-0100](docs/adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)).

With no provider configured (`ANTHROPIC_API_KEY` left empty, as
`.env.example` ships it), Stage 3 is skipped and the pipeline still produces a
valid STIX bundle from every offline stage — and the interface says so: a banner
on the dashboard and on each report processed without an LLM, and the
[Installation page](docs/web-ui.md#installation-page-adr-0112) (`/install`),
which reads `GET /api/llm/diagnostic` and lists what runs, what is skipped and
why, with the qualified configuration to copy (ADR-0112, issue #939). A key that
is not a real one is worse: where `STIX_TLP` allows a hosted provider, Stage 3
then runs and fails on every report. The shipped `STIX_TLP=amber` refuses the
hosted providers before any call, so Stage 3 is skipped even with a key. Stage 3
runs with a configured provider under `STIX_TLP=clear` or `green`, or with a
local provider under any TLP ([egress policy](docs/configuration.md#egress-policy-tlp)).

Other settings worth knowing:

| Setting | What it controls |
|---|---|
| `VISION_PROVIDER` | Stage 1f figure reading — `auto` (default: the provider of `LLM_PROVIDER`, if its model can see; never another), `none`, or a provider by name: `anthropic`, `ollama`, `mistral`, `vllm` |
| `ENABLE_STIX_VERIFICATION` / `ENABLE_TTP_VERIFICATION` | Stages 3d / 3f self-verification |
| `ENABLE_CONSENSUS` + `CONSENSUS_PROVIDER` | Stage 3e cross-model consensus |
| `TTP_EMBEDDING_MODEL`, `GLINER_MODEL` | The Stage 2c and 2e models |
| `STIX_TLP`, `STIX_AUTHOR_NAME` | The marking and authoring identity stamped on every object |
| `JOB_RETENTION_DAYS` | Delete finished reports older than N days — `0`, the default, keeps them until someone deletes them |
| `DATABASE_URL` | PostgreSQL — set for you by `compose.yaml` |
| `AUTH_MODE` | Sign-in: `off` (the default), `local`, `oidc` or `both`. With `off`, a `CTI_BIND` beyond `127.0.0.1` is refused at start; see [Authentication](docs/deployment.md#authentication) |

Every variable, with its default and the reasoning behind it:
[docs/configuration.md](docs/configuration.md).

---

## Installation and deployment

### What the container stack gives you

- runs as a non-root user on a **read-only root filesystem** with every Linux
  capability dropped; the Chromium sandbox for the URL tab stays **on** via
  the seccomp profile in `docker/` (the usual `--no-sandbox` shortcut is not
  taken);
- splits the API from the pipeline: `app` only queues reports, one or more
  `worker` containers claim and run them from the PostgreSQL job store
  (ADR-0046, `--scale worker=2`), each with its own measured CPU and memory
  limit;
- keeps uploads and outputs on the `cti-state` volume, both the reports and
  the rule corpus in the `postgres` service (ADR-0045, ADR-0053), and the
  2.6 GB of models plus the corpora source clones on the rebuildable
  `cti-cache` volume;
- publishes the API on **127.0.0.1 only** by default (`CTI_BIND`), the same
  posture as `run_api.py`; the `proxy` profile adds TLS and a password in front
  (`docker compose --profile proxy up -d`; you create its certificate, key and
  htpasswd, see [docs/docker.md](docs/docker.md)), the `ollama` profile a local LLM
  with no published port;
- sends the URL tab's traffic through `capture-proxy`, a Squid egress filter
  that only lets it reach public addresses; a URL capture is refused without
  that proxy (see [docs/configuration.md](docs/configuration.md));
- adds isolation; the containers do not authenticate anyone. With the default
  `AUTH_MODE=off`, [docs/deployment.md §2](docs/deployment.md#2-what-no-authentication-actually-means)
  applies unchanged; `AUTH_MODE=local`, `oidc` or `both` turns on sign-in
  ([Authentication](docs/deployment.md#authentication)).

`bash scripts/docker_smoke.sh` builds, starts and verifies all of the above.

> [!WARNING]
> **Do not run the API/worker containers as root**, and don't set
> `CTIPARSOR_ROLE=all` under `sudo`. URL ingestion (ADR-0029) renders the
> page in a sandboxed Chromium, and Chromium refuses to run as root with its
> sandbox on — the images already run as a non-root user (uid 1001) for
> exactly this reason. A container runtime that genuinely cannot grant
> unprivileged user namespaces can set `CTIPARSOR_CAPTURE_UNSANDBOXED=1`,
> which renders without the sandbox and logs a warning naming the risk on
> every capture.

### What `setup.sh` does

It only prepares the environment — it builds, downloads and starts nothing:

```
[1]   Docker            — checks docker + docker compose (or the standalone
                           docker-compose; --offline needs the plugin) are on
                           PATH and the daemon is reachable
[2]   .env              — creates it from .env.example if missing; generates
                           CTI_DB_PASSWORD if not already set
[3]   DB password secret — writes .secrets/db_password from CTI_DB_PASSWORD
                           (compose.yaml bind-mounts it into every service)
```

Everything the old host install did — system packages, the Python/Node
toolchains, NLP models, MITRE data, the detection corpora, the frontend
build — is now either baked into the image (`Dockerfile`) or done by
`docker compose --profile bootstrap run --rm bootstrap`.

### Offline (air-gapped) installation

This procedure is experimental. CI checks the bundle image round trip, not a
full install on an isolated host ([support policy](docs/support-policy.md#capabilities-implemented-qualified-limits)).

Docker itself is the only thing that has to already be on the air-gapped
host (ADR-0054, supersedes ADR-0040's wheel/deb bundle). Build a bundle on a
**connected machine with Docker, the same CPU architecture as the target**
— Docker images are architecture-specific:

```bash
# On the connected machine, in a clean checkout (no uncommitted changes),
# after a normal `bash setup.sh`:
bash scripts/package_offline_docker.sh              # options: --with-llm[=MODEL[,MODEL...]], --with-proxy
# → dist/cti-parsor-offline-docker-<rev>-<arch>.tar (+ .sha256)
git archive --format=tar.gz -o ctiparsor-src.tar.gz HEAD   # the source tree, same commit

# Before transferring it, verify it restores and the stack actually works.
# Run this on a machine you're willing to cut network access to. The check
# restores the bundle's database into it, and stops if that database holds any
# row outside the rule store. Its .env must name the LLM the bundle carries (see
# the caveats below).
tar xf dist/cti-parsor-offline-docker-*.tar
OFFLINE_BUNDLE_DIGEST=<sha256> bash scripts/check_offline_bundle_docker.sh offline

# On the air-gapped host, with ctiparsor-src.tar.gz and the bundle in the
# same directory. Check the transfer, unpack the source tree, then the bundle in
# an empty directory of its own:
sha256sum -c cti-parsor-offline-docker-*.tar.sha256
mkdir ctiparsor && tar xzf ctiparsor-src.tar.gz -C ctiparsor
mkdir bundle && tar xf cti-parsor-offline-docker-*.tar -C bundle
cd ctiparsor
# The sha256 of SHA256SUMS, printed by the packaging script and sent by another
# channel than the bundle:
OFFLINE_BUNDLE_DIGEST=<sha256> bash setup.sh --offline=../bundle/offline
docker compose up -d
```

The bundle carries a saved copy of every image the stack needs (`app`,
`postgres`, `capture-proxy`; `ollama` with `--with-llm`; the `proxy` nginx
image with `--with-proxy`), a tar of the `cti-cache` volume (NLP models and
corpus clones), and a `pg_dump` of the `public` schema, without large objects.
The dump has the schema of every table, but the data only of the rule store and
of `schema_migrations`: the bundle holds no reports, and the packager stops if the
dump's table of contents shows another table's data, another schema, or a large
object.
Together they are everything `docker compose --profile bootstrap run --rm
bootstrap` would otherwise fetch over the network. `--with-llm=MODEL[,MODEL...]`
bundles several Ollama models: the first is the text model, and a
vision-capable one can serve Stage 1f. `--with-proxy` does not create the
proxy's certificate, key or htpasswd; those stay on the target
([docs/docker.md](docs/docker.md)).

`setup.sh --offline` needs a proof of where the bundle comes from: the digest
above, a signature (`OFFLINE_SIGNING_KEY` when packaging,
`OFFLINE_ALLOWED_SIGNERS=<file>` on the target), or an explicit
`OFFLINE_ALLOW_UNVERIFIED=1`
([docs/deployment.md](docs/deployment.md#7-air-gapped-hosts)).
It verifies that, then the bundle's checksums and architecture before
touching anything, `docker load`s the images, restores the volumes and
database, and leaves `docker compose up -d` as the only remaining step — no
`bootstrap` run needed, the data is already there. A missing `cti-cache.tar.gz`,
or a missing `ollama-models.tar.gz` when the bundle has a model, stops the
install, and so does a database that already holds a row outside the rule store
(see below).
It also writes the air-gap settings into `.env`: `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`
when absent, so the worker does not wait on the Hugging Face Hub. For a `.env`
it creates, when the bundle carries a model, it also sets the Ollama starting
points (`LLM_PROVIDER`, `OLLAMA_MODEL`, `OLLAMA_BASE_URL=http://ollama:11434`,
`LLM_PARALLELISM=1`, `LLM_TIMEOUT=600`, `WORKER_JOB_TIMEOUT=10800`, and
`CTI_OLLAMA_CPUS` set to the host's CPU count when it has fewer than 8). An
existing `.env` keeps its LLM keys; setup.sh prints the lines to set instead.

On a host with the classic image store (overlay2 without the containerd
snapshotter), `setup.sh --offline` writes `compose.override.yaml` next to
`compose.yaml`, naming the plain tag of each service whose pinned image came
from the bundle, because `docker load` there restores the tag but not the
digest. Compose reads that file on every `docker compose` run in the
directory, so pulls use the plain tag until you delete it; delete it once the
host can pull, to go back to the digest pins. `docker info` tells you which
store a host uses: `driver-type: io.containerd.snapshotter.v1` under Storage
Driver means the containerd store, where no override is needed. A
`compose.override.yaml` that the script did not write is never overwritten;
setup.sh stops and prints the lines to merge into it.

Caveats:

- A bundle built before the dump was limited to the rule store still holds the
  packaging machine's reports. Build a new one.
- `check_offline_bundle_docker.sh` reads `.env` first. With a model in the bundle, `.env` must name it
  (`LLM_PROVIDER=ollama`, `OLLAMA_MODEL=<model>`, `OLLAMA_BASE_URL=http://ollama:11434`).
  Without one, `LLM_PROVIDER` must be `ollama`, `vllm` or `lmstudio`, unless you
  pass `--allow-no-llm`. A `--job` run leaves a job in the database, and a second
  run on the same host is then refused at the restore: run `docker compose down -v`
  first, or set `OFFLINE_FORCE_RESTORE=1`.
- The bundle does not include the source tree. The target needs this
  repository's files at the bundle's revision (`BUNDLE_GIT_REV` in
  `offline/bundle.env`): `setup.sh` and `compose.yaml` read them, and the
  images and the database schema come from that revision. Nothing checks the
  revision today.

`setup.sh --offline` refuses to restore over an install whose database holds a
row outside the rule store (a report, a review decision, an override, a cache),
because `pg_restore --clean` would drop and recreate every table. The refusal
names the tables. `OFFLINE_FORCE_RESTORE=1 bash setup.sh --offline=../bundle/offline`
restores over them and erases those rows. The report files in the `cti-state`
volume are not touched. New images, models or code need a new full bundle, which the same guard
covers. Back up first ([docs/docker.md](docs/docker.md#data-and-backups)) and
keep that dump: nothing merges it back in. Images and models are frozen at the
bundle's build date (`offline/bundle.env`).

The corpora can be refreshed without losing reports. On the connected machine,
`bash scripts/package_offline_corpora.sh` writes
`dist/cti-parsor-offline-corpora-<rev>-<YYYYMMDD>.tar` (`--no-sync` ships the
clones as they are, without the network sync). On the air-gapped host, in a
checkout at the same revision with the app image built from it:

```bash
mkdir ../bundle-corpora && tar xf cti-parsor-offline-corpora-*.tar -C ../bundle-corpora \
  && OFFLINE_BUNDLE_DIGEST=<sha256> bash scripts/update_offline_corpora.sh ../bundle-corpora/offline-corpora
```

This replaces `corpora/` in the `cti-cache` volume and rebuilds the rule store
from the clones; the rebuild needs no network, since it reads them from disk.
The models and the job store are not touched. Run it while no report is running:
the rebuild commits one statement at a time. A private corpus is not in the
bundle. The rebuild only ingests the corpora that the target's image and its
own `detection_corpora.local.yaml` list.

### Going further

| Guide | For |
|---|---|
| [docs/docker.md](docs/docker.md) | Running the stack day to day: volumes, backups, scaling, troubleshooting |
| [docs/operations.md](docs/operations.md) | What to watch on a running install: health, the queue and its workers, failed reports, disk, sizing |
| [docs/deployment.md](docs/deployment.md) | Serving several analysts: bind address, what "no authentication" means, TLS proxy, systemd |
| [docs/architecture.md](docs/architecture.md) | Processes, stores, the life of a report, sizing |
| [docs/upgrading.md](docs/upgrading.md) | Moving an existing install to PostgreSQL and workers |
| [docs/releasing.md](docs/releasing.md) | Versions, cutting a release, verifying a released image and its files |
| [SECURITY.md](SECURITY.md) | Security model, its limits, and reporting a vulnerability |

---

## Development

**Development mode** (live reload, no host Python/Node install):

```bash
docker compose run --rm dev pytest -v                # or: make test
docker compose --profile dev up frontend-dev           # Vite HMR → http://localhost:5173
```

`dev` bind-mounts the repo over `/app` (edits need no rebuild); `frontend-dev`
bind-mounts `frontend/` into a plain `node:26` container and proxies `/api`
to the `app` service. Both are `profiles: [dev]`, so a plain
`docker compose up -d` never starts them.

| Command | Description |
|---|---|
| `make test` | Run all tests, in the `dev` container — no API key needed, the LLM is mocked |
| `make ci` | Every check the pull-request CI runs, locally: lint, types, tests + coverage floors, frontend |
| `make run` | Run the pipeline on `tests/fixtures/sample_report.txt` |
| `make check` | Diagnostic: list which pipeline stages are available |
| `make check-docs` | Verify the numbers claimed in the docs against the source of truth (CI runs it too) |
| `make audit` | Scan Python + npm dependencies for known CVEs |

The full list of `make` targets, the extraction-quality benchmarks, the
project structure and the usual extension points are in the
**[development guide](docs/development.md)**. Before opening a pull request,
read [CONTRIBUTING.md](CONTRIBUTING.md); the test strategy is in
[TESTING.md](TESTING.md), the evaluation protocol in
[docs/eval/README.md](docs/eval/README.md), and every design decision in the
[ADRs](docs/adr/README.md).

---

## Documentation

The searchable, versioned documentation site is published at **[https://stixaly.github.io/CTIParsor/](https://stixaly.github.io/CTIParsor/)**.

| Topic | Page |
|---|---|
| Every pipeline stage, the quality layers, ATT&CK data, offline support | [docs/pipeline.md](docs/pipeline.md) |
| The full `.env` reference | [docs/configuration.md](docs/configuration.md) |
| The web UI, page by page | [docs/web-ui.md](docs/web-ui.md) |
| How related reports are proposed | [docs/related-reports.md](docs/related-reports.md) |
| What each extracted value becomes in STIX | [docs/stix-output.md](docs/stix-output.md) |
| Detection coverage, walkthrough | [docs/detection-coverage.md](docs/detection-coverage.md) |
| REST API reference | [docs/api.md](docs/api.md) |
| Database schema | [docs/database-schema.md](docs/database-schema.md) |
| Containers, deployment, architecture, upgrades | [docker](docs/docker.md) · [deployment](docs/deployment.md) · [architecture](docs/architecture.md) · [upgrading](docs/upgrading.md) |
| Watching a running install, and what each signal does not say | [docs/operations.md](docs/operations.md) |
| What 1.0 promises: stable surfaces, breaking changes, capability matrix, maintenance | [docs/support-policy.md](docs/support-policy.md) |
| The recorded contracts: reading the `x_` STIX properties, changing a recorded surface, official image and fork | [docs/contracts.md](docs/contracts.md) |
| What 1.0 delivered, what comes after it, what is not planned | [ROADMAP.md](ROADMAP.md) |
| Development guide: `make` targets, benchmarks, project structure, extending | [docs/development.md](docs/development.md) |
| Dependencies and how to keep them current | [docs/dependencies.md](docs/dependencies.md) |
| Evaluation protocol | [docs/eval/README.md](docs/eval/README.md) |
| Architecture Decision Records | [docs/adr/README.md](docs/adr/README.md) |
| Review of STIX relationship generation (in French) | [docs/stix-relationships-review.md](docs/stix-relationships-review.md) |
| Tests, security, contributing, changes | [TESTING.md](TESTING.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) |

---

## Feedback and contributing

- **Bugs and feature requests:** open an issue in
  [GitHub Issues](https://github.com/Stixaly/CTIParsor/issues). Say what you
  ran, what you expected and what happened; attach the stage report or the
  bundle if the report itself can be shared.
- **Vulnerabilities:** never in a public issue. Report them privately, as
  [SECURITY.md](SECURITY.md#reporting-a-vulnerability) describes.
- **Code, docs, tests:** pull requests are welcome.
  [CONTRIBUTING.md](CONTRIBUTING.md) explains how a change gets in and what
  it must pass.

---

## License

CTIParsor is released under the [GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). [NOTICE](NOTICE) identifies the project's origin and
explains the licence's attribution and modification-notice obligations.
The [name and logo policy](TRADEMARKS.md)
distinguishes independent products and services from the official project.

Commercial use, sale and hosting are allowed when the licence is respected;
they do not require contacting the maintainers or paying the project.
The AGPL's source-availability obligations still apply.

Some files come from other projects and keep their own licence: OpenCTI's
Snort parser, OASIS's STIX schemas and graph viewer, EclecticIQ's STIX icons
(CC BY-SA 4.0), and data built from MITRE ATT&CK and CAPEC. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); [REUSE.toml](REUSE.toml)
gives each file's copyright and licence.
