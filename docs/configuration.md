# Configuration

Every setting CTIParsor reads from `.env`. The [README](../README.md#configuration)
covers the minimum to get a first report through. `.env.example` carries every
variable with its default and is the reference when this page and it differ;
`bash setup.sh` copies it to `.env` on a fresh clone. The containers receive the
whole file, so a change takes effect at the next `docker compose up -d`.

- [Database](#database--postgresql-required)
- [LLM provider](#llm-provider)
- [NLP stages](#nlp-stages)
- [Vision (Stage 1f)](#vision-stage-1f--figures)
- [Advanced: checking passes, throughput, STIX output](#advanced)
- [TTP mode: select or verify](#ttp-mode-select-or-verify)
- [Document-level relations (Stage 3doc)](#document-level-relations-stage-3doc)
- [LLM request limits and sampling](#llm-request-limits-and-sampling)
- [CVE enrichment (Stage 2f)](#cve-enrichment-stage-2f)
- [Analyst feedback](#analyst-feedback)
- [Worker, queue and retention](#worker-queue-and-retention)
- [OCR](#ocr)
- [Logging](#logging)
- [Monitoring](#monitoring)
- [Expert tuning](#expert-tuning)
- [Web server and Docker Compose](#web-server-and-docker-compose)
- [Authentication](#authentication)
- [Webhooks](#webhooks-684)
- [TAXII 2.1 push client](#taxii-21-push-client-1023)

Every on/off flag below reads the same vocabulary, case- and whitespace-
insensitive: `1`, `true`, `yes`, `on` enable; `0`, `false`, `no`, `off` disable.
Anything else, including an empty value, leaves the flag at its documented
default rather than being read as "on". (Each flag used to parse its own
spelling — `ENABLE_CONSENSUS=1` did *not* enable consensus, while
`ENABLE_STIX_VERIFICATION=1` did. `scripts/check_flag_equivalence.py` reports
every value whose meaning differs between the old and current readings.)

## Database — PostgreSQL, required

One store, PostgreSQL only (ADR-0045, ADR-0053 — CTIParsor no longer
supports SQLite at all). The **rule store** — the detection corpus, a
`tsvector`/GIN full-text index rebuilt by `make detection-index` — and the
**job store** — jobs, entities, relationships, progress events, the
relationship policy, figure provenance, the figure and CVE caches — are the
same PostgreSQL database:

```dotenv
DATABASE_URL=postgresql://ctiparsor@localhost:5432/ctiparsor
PGPASSWORD=...          # read by the driver; keeps the password out of the URL
```

`DATABASE_URL` is mandatory: the API/worker and `pytest` both fail fast
with a clear message if it is unset — already set for you by `compose.yaml`
for every service, `dev` included (ADR-0054). Rows are read by column name
through a small adapter (`api/db_backend.py`) that translates `?`
placeholders to `%s`, and every upsert uses the standard `ON CONFLICT`
syntax. An install still on the pre-ADR-0053 single-SQLite-file layout
moves its rows once, with both scripts (they cover different tables):

```bash
docker compose run --rm dev python scripts/migrate_jobs_to_postgres.py   # --dry-run first if you like
docker compose run --rm dev python scripts/migrate_rules_to_postgres.py  # --dry-run first if you like
```

The compose stack runs PostgreSQL for you (`docker compose up` starts a
hardened `postgres` service; set `CTI_DB_PASSWORD` in `.env`). A backup is a
`pg_dump` of that database, which holds both stores, and an archive of the
`cti-state` volume, taken together ([docker.md](docker.md#data-and-backups)).

Under Compose, `DATABASE_URL` is built from `CTI_DB_USER` and `CTI_DB_NAME`,
both `ctiparsor` by default (`compose.yaml`). Changing either once the database
volume exists does not change the server: alter the role in `psql`, or start
from a fresh volume (`.env.example`, section 11).

Every start of the API, of a worker and of `bootstrap` brings the schema up to
date (ADR-0077). The first process to start migrates, under a PostgreSQL
advisory lock; the others wait for it, then find nothing left to do.
`DB_MIGRATION_LOCK_TIMEOUT_S` stays in force across the advisory lock and every
migration step (`schema_migrations` DDL, snapshots, schema statements, data
backfills) until `pg_advisory_unlock`, then resets once at the end. When the
database is busy — another process migrating, or an open transaction holding a
conflicting lock on a table a migration touches — the starting process fails
with `LockNotAvailable` after this delay, rolls back the failing version,
releases the advisory lock, and stops. Setting `0` disables the lock timeout
(PostgreSQL waits without limit); non-integer values fall back to `600` with
a warning. Compose restarts the API and the worker (`restart: unless-stopped`),
not `bootstrap`:

```env
# Seconds a starting process waits for the migration advisory lock or for a
# lock needed by a migration statement (0 = no limit, PostgreSQL semantics).
# Raise it before an upgrade whose preceding migration or table lock wait is
# known to be long.
# DB_MIGRATION_LOCK_TIMEOUT_S=600
```

## LLM provider

Set `LLM_PROVIDER` to choose your backend.

**The one qualified configuration is [below](#qualified-for-10) (ADR-0159) — copy
its variables from there; `.env.example` deliberately does not ship them** (it
would name a server that exists on one machine only). A fresh install without
them runs with Stage 3 off, and says so in the interface: a banner on the
dashboard and on every report processed without an LLM, and the
[Installation page](web-ui.md#installation-page-adr-0112) (`/install`), which
reads `GET /api/llm/diagnostic` ([api.md](api.md#install-diagnostic-adr-0112))
and lists what runs, what is skipped and why.

The diagnostic is evaluated where the steps run: each worker publishes its own
answer (#1442), and the API serves the newest one of a running worker, with
`evaluated_by` naming the worker, how fresh the answer is, and the fields on which
running workers disagree. Without a running worker the API probes nothing and
says why (`no_worker`); `POST /api/llm/diagnostic/refresh` asks the worker to
answer again. The model and image probes each have a TOTAL time budget:
`LLM_PROBE_TIMEOUT_S` (3 s by default) and `VISION_PROBE_TIMEOUT_S` (10 s), within
[1, 60]; a value out of range or not a number is one warning and the default. A
probe that runs out of time is reported as `timeout`, and the budget it ran under
is shown. They are not the analysis's own `LLM_TIMEOUT` and `VISION_TIMEOUT_S`.

`INFERENCE_TEST_TIMEOUT_S` (60 s by default, within [10, 300]) is the budget of each step of
the on-demand inference test (`POST /api/llm/inference-test`, #1445). The text step and the
vision step each run in their own child process, one after the other, and the child sets its
own `LLM_TIMEOUT` to the same budget; the other administrable settings are those of the active
revision, as for a new analysis. A step that outlives the budget plus 10 s is killed and
reported as `timeout`. A hosted provider is called by this test only when the TLP policy allows
the default marking, and only because an administrator asked for it. An out-of-range value is one
warning and the default.

### Administrable LLM settings

Fourteen LLM settings (sampling, timeout, total retry time, parallelism, length and token budgets, JSON
schema, vLLM thinking and its budget, vLLM `top_p` and `top_k`) can be replaced by a stored revision, from
the **LLM settings** section of the Settings page
([ADR-0148](adr/0148-administrable-settings-registry.md)). Without a revision, the
value of `.env` or the default applies, as before. An analysis keeps the revision
that was active when it was submitted, and a rerun's own overrides win over it.
`GET /api/settings/llm` shows each value, where it comes from, and whether a provider in use reads it. Secrets, server
addresses and the TLP policy stay in `.env`.

The text provider and its model can be chosen there too ([ADR-0152](adr/0152-provider-and-model-choice.md)), among
the providers the deployment allows:

```env
LLM_ADMIN_PROVIDERS=vllm,ollama
```

The deployment's own `LLM_PROVIDER` is always allowed. Unset, it is the only one, and only its model can be changed.
Set the same value for the API and for the workers, and restart them. The keys and the server addresses of each
provider stay in `.env`. A new provider or model is saved only after a worker's inference test of that pair, less
than 15 minutes before; going back to the deployment's own needs no test. When a provider is removed from the list,
the analyses submitted with it fail and say so: no other provider takes its place.

The figures and the OCR are set there too, apart from each other ([ADR-0155](adr/0155-figures-and-ocr-settings.md)):

- **Figures:** `VISION_PROVIDER` with `VISION_MODEL`, among the same allowed providers, `VISION_TIMEOUT_S`,
  `VISION_CONCURRENCY` and `FIGURES_MAX_READ`. A new vision pair is saved only after a worker's inference test read
  an image with it. A saved `VISION_PROVIDER` also replaces the deployment's `VISION_MODEL`.
- **OCR:** `OCR_LANG` and `OCR_MAX_PAGES`. A language that a running worker does not have is refused. Install its
  `tesseract-ocr-<lang>` package on the workers first.

`VISION_ASSUME_CAPABLE` stays in `.env`: it waives a check, and is not a proof that the model reads images.

A set is checked before it is saved, and `POST /api/settings/llm/preview` says what
would change without writing it ([ADR-0149](adr/0149-settings-preview-and-write.md)).
Three combinations are refused: `LLM_MAX_RESPONSE_LENGTH` below four times
`LLM_MAX_OUTPUT_TOKENS` (a valid answer would be cut), and `LLM_TIMEOUT` or `LLM_RETRY_MAX_DELAY` above
`WORKER_JOB_TIMEOUT`. They are checked on
the values a new analysis would use, deployment values included. `WORKER_JOB_TIMEOUT` is
read from the API's environment (1800 s by default; 0 means no limit). The preview also
gives the provider's state from the diagnostic a worker published; it never probes the
provider, and an unavailable probe does not make a set invalid.

A failed call is tried 3 times in all, and that number is fixed. `LLM_RETRY_MAX_DELAY` (1 to 3600 s) is the total
time after which it is not tried again: unset, 3 times `LLM_TIMEOUT`. A value that is not above `LLM_TIMEOUT`
means that a call that times out is not tried again. The preview warns about it, and about a computed total time
above `WORKER_JOB_TIMEOUT`.

The earlier revisions stay in the history: `GET /api/settings/llm/revisions` lists them, newest first, and
`GET /api/settings/llm/compare` compares two of them ([ADR-0150](adr/0150-settings-history-and-restore.md)). A restore
of an earlier revision appends it as a new one. Its values are checked again against today's registry, bounds and
combinations: a field that is no longer valid is refused until it is set aside, and then takes the deployment's
value. A revision does not record the deployment's values of its time, so a comparison shows them as `null`.

<a id="qualified-for-10"></a>

### Qualified configuration

The qualified LLM configuration is a local server with an OpenAI-compatible API
serving `mistral-5-nano`, for the text and for the figures
([ADR-0159](adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md), since 2026-12-29):
```env
LLM_PROVIDER=vllm
VLLM_BASE_URL=http://<server>:8000
VLLM_MODEL=mistral-5-nano
VLLM_ENABLE_THINKING=true
LLM_TEMPERATURE=0.6
LLM_SEED=13
LLM_TIMEOUT=600
LLM_MAX_OUTPUT_TOKENS=16384
LLM_MAX_RESPONSE_LENGTH=100000
LLM_PARALLELISM=4
VISION_PROVIDER=vllm
VISION_TIMEOUT_S=600
VISION_CONCURRENCY=4
WORKER_JOB_TIMEOUT=3600
```
At temperature 0 this model sometimes repeats itself until the output ceiling, so
keep 0.6. It always reasons before it answers: `VLLM_ENABLE_THINKING=true` says so,
and gives the technique selection the ceiling of a reasoning model. The seed
reaches vLLM only. `LLM_TIMEOUT=600` allows a local model's long answers
(`.env.example`, section 1). `WORKER_JOB_TIMEOUT=3600` gives one report an
hour: with the former model and the figures read by the same server, a 15-chunk PDF
ran past the default 1,800 s (1,932 s, 408 s of it reading 21 figures). A server named by a host name, rather than by an
address, must also be listed in `LLM_LOCAL_HOSTS`, or its provider counts as
external and an AMBER report is refused ([egress policy](#egress-policy-tlp)).

What this qualifies is this model with these settings. The measured runs also had
CyNER on, which the image ships off
([measurement](eval/mistral-5-nano-2026-12.md)). Anthropic remains supported as an
option; it is not qualified.

**The configuration of 1.0 and 1.1** was vLLM serving
`Inferact/Qwen3.8-27B-NVFP4`, thinking off, temperature 0
([ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)). It passed the
gate `default_provider_measured` on the 1.0 candidate
([qualification](releases/1.0-qualification.md#the-qualified-configuration-measured)).
Its server was decommissioned in December 2026: later code has no measurement with it.

### Anthropic (default)
```env
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-xxxxxxx
ANTHROPIC_MODEL=claude-sonnet-5-5
```
The system prompt is sent with `cache_control` so Anthropic caches it across
chunks — it is identical on every call, which is what makes it cacheable at all.
Whether the cache actually fires is worth checking rather than assuming: the
minimum cacheable prefix is model-dependent (512–4096 tokens) and this prompt
sits at roughly 1 170, so `usage.cache_read_input_tokens` is the only proof. The
chunk text itself is never cached — it differs every call by construction.

### Google Gemini
```env
LLM_PROVIDER=gemini
GEMINI_API_KEY=xxxxxxxxxxxxxxxx
GEMINI_MODEL=gemini-2.5-pro
```

### Mistral AI
```env
LLM_PROVIDER=mistral
MISTRAL_API_KEY=xxxxxxxxxxxxxxxx
MISTRAL_MODEL=mistral-small-latest
```

### LM Studio (local)
```env
LLM_PROVIDER=lmstudio
LMSTUDIO_BASE_URL=http://localhost:1234
LMSTUDIO_MODEL=lmstudio-model
```
`LMSTUDIO_API_KEY` is sent as a Bearer token, and only when LM Studio's server
requires a key. Unset, Stage 3 sends the placeholder `lmstudio`. LM Studio has no
vision backend, so the key does not apply to figures.

### vLLM (local)
```env
LLM_PROVIDER=vllm
VLLM_BASE_URL=http://localhost:8000
VLLM_MODEL=vllm-model
VLLM_ENABLE_THINKING=false
```
`VLLM_MODEL` must match the id the server lists at `/v1/models`, organisation
prefix included when it has one (e.g. `Inferact/Qwen3.8-27B-NVFP4`); a wrong name 404s and
Stage 3 comes back empty. `VLLM_ENABLE_THINKING=false` (the default) turns off
Qwen3-style thinking, which on the Stage 3 prompt used the whole output budget
without returning JSON. The same server reads figures by default (`VISION_PROVIDER=auto`).
`VLLM_API_KEY` is sent as a Bearer token when the server was started with a key
(`vllm serve --api-key`). It applies to Stage 3 and to figures. Unset, Stage 3
sends the placeholder `vllm`, and figure requests carry no `Authorization` header.

Three optional fields can be added to the text calls. The figure reads and the other
providers do not send them. Unset, the request does not change.

| Variable | Request field | Values |
| --- | --- | --- |
| `VLLM_TOP_P` | `top_p` | 0.01 to 1 |
| `VLLM_TOP_K` | `top_k` (vLLM extension) | 1 to 1,000,000 |
| `VLLM_THINKING_BUDGET_TOKENS` | `thinking_token_budget` | 0 to 1,000,000 |

The budget needs a server started with `--reasoning-parser` and `--reasoning-config`.
It is not sent when `VLLM_ENABLE_THINKING` is false, or when it is not below the output
ceiling of the call: a call with a ceiling lower than `LLM_MAX_OUTPUT_TOKENS`, such as
the technique selection, may then go without it. A value out of range is not sent
either, and a warning says why. vLLM reads -1 as unlimited: leave the variable unset.

The run config records each option that is set, under `vllm_options`, as `sent` or
`not_sent` with the reason. `sent` says that the field goes with the text calls the run
makes to vLLM. It does not say that a call was made: when Stage 3 is skipped, none is. The
server does not say whether it followed the field: a server that answers in the OpenAI form
but is not vLLM may follow `top_p` and `top_k` and ignore the budget without an error
([what one server did](eval/llm-vllm-options-1436.md)).

### Ollama (local, free)
```env
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=mistral
```
Pull a model first: `ollama pull mistral`. Models smaller than ~13B may produce malformed JSON.
If `OLLAMA_MODEL` is left unset the code falls back to `llama3.2`, not `mistral` — set it explicitly.
`OLLAMA_API_KEY` is sent as a Bearer token when the server requires a key, for Stage 3 and for figures (`VISION_PROVIDER=ollama`). Unset, the placeholder `ollama` is sent.

Inside a container, `localhost` is the container itself: the bundled `ollama` profile is reached at `http://ollama:11434`, which the air-gap install writes. The context window is the server's, because the pipeline calls Ollama's OpenAI-compatible endpoint and that takes no per-request window. Ollama 0.40.8 defaults to 4096 tokens and truncates a longer prompt silently: a 14,322-token prompt was cut to 2,050 tokens and answered wrongly (measured). The bundled service sets the window from `CTI_OLLAMA_CONTEXT_LENGTH` (default 16384); an Ollama you run yourself needs `OLLAMA_CONTEXT_LENGTH` on its server. The KV cache grows with the window (about 2 GB per 16384 tokens for a 7B model), so raise `CTI_OLLAMA_MEMORY` with it.

Ollama 0.40.8 handles one request at a time by default (`OLLAMA_NUM_PARALLEL`, measured), and the air-gap install starts `LLM_PARALLELISM=1` to match. `CTI_OLLAMA_CPUS` (default 8) must not exceed the host's CPUs: Docker refuses to start the container otherwise (measured on a 4-CPU host: `range of CPUs is from 0.01 to 4.00`). On a host with fewer than 8 CPUs, the air-gap install sets it to the host's CPU count in a `.env` it creates.

The bundled service reserves no GPU. The commented `deploy.resources.reservations.devices` block in `compose.yaml` enables one and needs the NVIDIA container toolkit; on an air-gapped host, the driver and that toolkit must be installed from offline packages too.

`.env.example` recommends `mistral-nemo` over `mistral` for JSON adherence. The pipeline's quality was measured with the models of the [evaluation pages](eval/README.md) only, not with these, so evaluate the model you choose on your own reports ([docs/eval/](eval/)).

`--with-llm=MODEL[,MODEL...]` on the packager bundles several models: the first is the text model, and a vision-capable one can serve Stage 1f. `setup.sh --offline` then prints the `VISION_PROVIDER` and `VISION_MODEL` lines to set.

A reasoning block (`<think>…</think>`) in a reply is removed before Stage 3 reads the JSON. When the opening tag was in the prompt, the reasoning ends at the first `</think>`. A reply that starts with `{`, `[` or a code fence is an answer, and a `</think>` inside it is data, so nothing is cut. A block with no closing tag leaves an empty answer. This holds for every provider that uses the OpenAI-compatible call: Gemini, Mistral, Ollama, LM Studio and vLLM.

### Running without an LLM
Leave `ANTHROPIC_API_KEY` unset. Stage 3 is skipped. The pipeline still produces a valid STIX bundle from the Stage 1, 2, 2b, 2c, 2d and 2e results (every offline stage). This is the state of a fresh install as shipped, and the interface says so rather than leaving the bundle silently poorer (ADR-0112, issue #939): the dashboard and each report's page carry a banner naming what the result is missing (technique selection, LLM relationships, figure reading) and linking to the [Installation page](web-ui.md#installation-page-adr-0112), whose diagnostic route (`GET /api/llm/diagnostic`, [api.md](api.md#install-diagnostic-adr-0112)) reports the provider, whether its model answers, whether the image probe passes and whether the default marking may leave — and the qualified configuration of [ADR-0159](#qualified-for-10) to copy.

## NLP stages

```env
# Stage 2c — Semantic TTP embedding model
# Default: all-MiniLM-L6-v2 (80 MB, fast)
# Alternative: ehsanaghaei/SecureBERT-Plus (500 MB; its paper's +8-12% F1 on CTI text
# did not carry over: ADR-0023 measured no gain here, so it is not recommended)
# After changing: docker compose run --rm dev python scripts/build_indexes.py --only embeddings,
# then make docker-build: the cache lives in pipeline/data/, baked into the image
TTP_EMBEDDING_MODEL=all-MiniLM-L6-v2

# Stage 2c — semantic precision tuning (ADR-0011 Phase A). Thresholds are
# model-specific and resolved automatically (per-model defaults → embedding
# manifest → these overrides). Set only to hand-tune; leave unset for defaults.
# TTP_HIGH_THRESHOLD=0.62     # ≥ this → high confidence (wins over the LLM)
# TTP_MEDIUM_THRESHOLD=0.48   # ≥ this → medium candidate; < this → discarded
# TTP_TOP2_MARGIN=0.05        # drop a 2nd match for the same sentence beyond this
#                             # cosine gap from the top match

# Stage 2d — CyNER 2.0 cybersecurity NER (DeBERTa-v3; model card F1 91.88%, not measured here)
# CYNER_ENABLED=false   # off by default (ADR-0099); true runs the stage
# CYNER_MODEL=PranavaKailash/CyNER-2.0-DeBERTa-v3-base   # default; override to swap models

# Stage 2 and 2d, precision filters (ADR-0088, docs/eval/ner-precision-2026-10.md):
# a CyNER threat actor written as ordinary language ("cybercriminals",
# "Chinese threat actors", "Iran") is dropped, and a spaCy location is kept
# only when it can be a place name ("C&C", "XSS" go; "the United States"
# becomes "United States").  false = the behaviour before the filters.
# NER_PRECISION_FILTERS=true

# Stage 2, spaCy NER: at most this many characters of the text one
# extract_entities() call parses.  When the cap cuts, the stage report says
# how much of the document spaCy read (#940, ADR-0110).
# A positive integer is expected; 0 or a negative value is clamped to 0
# ("read nothing"), and reported as such.
# SPACY_MAX_TEXT_CHARS=100000

# Stage 2e — GLiNER zero-shot NER
# urchade/gliner_large-v2.1  (recommended, best accuracy, ~1.8 GB)
# urchade/gliner_medium-v2.1 (good accuracy/speed balance, ~0.8 GB)
# urchade/gliner_small-v2.1  (fastest, lower recall, ~0.6 GB)
GLINER_MODEL=urchade/gliner_large-v2.1
GLINER_THRESHOLD=0.40
GLINER_ENABLED=true
# ADR-0098 — the entity types Stage 2e asks its model for, separated by commas,
# among: identity (targeted sectors), location (targeted countries), campaign,
# infrastructure, malware, threat_actor.  Default: identity,location,infrastructure
# (ADR-0098, #977).  Empty: the stage is skipped ("disabled: GLINER_ENTITY_TYPES
# names no entity type") and its model is not loaded.  Each type named adds
# entities to the bundles: the measures per type are in the ADR.
GLINER_ENTITY_TYPES=identity,location,infrastructure

# ADR-0051 — per-(source, entity_type) cutoffs calibrated from the analysts'
# accept/reject decisions override GLINER_THRESHOLD / CyNER's 0.70 once stored
# (`docker compose run --rm dev python -m scripts.calibrate_thresholds --apply`,
# or POST /api/thresholds/recalibrate).  false ignores every stored row.
THRESHOLD_CALIBRATION_ENABLED=true
# ADR-0052 — deny / promote rows grown from the same decisions (a value the
# analysts keep rejecting is dropped at every NER stage; a name they keep
# accepting joins the gazetteer), proposed by `docker compose run --rm dev
# python -m scripts.promote_overrides` and activated by a person.  false ignores them.
ENTITY_OVERRIDES_ENABLED=true
# Stage 2b — the ordinary-word policy (docs/gazetteer-ordinary-words.md).
# shadow: match as before, count what the policy would withhold (the stage
# report's policy_* counts); apply: withhold it, for measurement until the
# acceptance gates pass (scripts/measure_gazetteer_policy.py); off: no policy.
# GAZETTEER_POLICY=shadow
```

## Egress policy (TLP)

A report's TLP decides which providers may receive its text and its figures
(ADR-0097). A report without a marking has the one its bundle gets: `STIX_TLP`,
AMBER when unset.

| TLP | Providers allowed |
|---|---|
| CLEAR, GREEN | any configured provider |
| AMBER, AMBER+STRICT, RED | local providers only |

A provider is **local** when it is `vllm`, `ollama` or `lmstudio` and the host of
its base URL (`VLLM_BASE_URL`, `OLLAMA_BASE_URL`, `LMSTUDIO_BASE_URL`) is a loopback
or private address (IPv4 or IPv6), or a name listed in `LLM_LOCAL_HOSTS` that
resolves to such addresses, or to 100.64.0.0/10, only (the answer is kept 30 seconds; a name that does not
resolve is external). A hostname that is not in the list is external, whatever it
resolves to. A listed name refused for what it resolves to (a public address, a global
IPv6 one) is made local by putting the server's private IP address in the base URL.
The HTTP client resolves the name again when it connects, so an answer that changes in
between is not seen. Link-local (169.254.0.0/16, the cloud metadata address, and fe80::/10)
and unspecified (0.0.0.0, ::) addresses are not local, nor is a base URL with a
backslash, a space or a control character. An `LLM_LOCAL_HOSTS` entry is a bare
hostname: one with a colon is ignored, with a warning. When `HTTPS_PROXY`,
`HTTP_PROXY` or `ALL_PROXY` is set and `NO_PROXY` does not cover the provider's host
(exact name, domain suffix, address or network), the provider is not local, and the
refusal says so. `anthropic`, `gemini` and `mistral` are always external; the
recorded host of `anthropic` is the one of `ANTHROPIC_BASE_URL` when set.

```env
# Hostnames that count as local, comma-separated, case-insensitive. Replaces the
# default: localhost, the Compose service name and the Docker host alias.
# LLM_LOCAL_HOSTS=localhost,ollama,host.docker.internal
```

A forbidden combination is refused before any call. Stage 3, and with it 3d, 3e,
3f, 3doc and the Stage 4c long-distance inference, are skipped with the reason
`TLP:<level> forbids sending the report to <provider> (<host>): only a local
provider may process it (ADR-0097)`; with Stage 3 required, the run fails with that
reason. Stage 1f is checked the same way against the vision provider (under
`VISION_PROVIDER=auto`, the one of `LLM_PROVIDER`). The consensus provider
(`CONSENSUS_PROVIDER`) is checked on its own: refused, Stage 3e is skipped and
Stage 3 goes on. The Stage 3 and Stage 1f records carry `egress`: the effective
TLP, the provider, the host (never a URL or a key), and whether it is local and
allowed. Embedding and NER models run in the process and are not concerned.

## Vision (Stage 1f — figures)

Stage 1f reads the figures in a PDF and injects their transcription into
`report_text`. It is **on by default**: `VISION_PROVIDER=auto` reads the figures with
the provider chosen for the text (`LLM_PROVIDER`), on the model it would use if
`VISION_PROVIDER` named it. Without a provider that can see, Stage 1f is skipped, as
Stage 3 is without a provider, and the stage report says why. A figure never goes to
another provider than the one chosen for the text, so under `auto` a run with
Stage 3 disabled (`main.py --no-llm`, `PIPELINE_DISABLED_STAGES=3`,
`evaluation inhouse-run --disable 3`) reads no figure either, and the stage report
says so; a named `VISION_PROVIDER` is the operator's explicit choice and is not
affected. A PDF costs up to 40 reads (`claude-haiku-5-5` by default on
`anthropic`). An existing `.env` that says `VISION_PROVIDER=none` keeps figures off
until it says `auto`.

```env
# Vision backend for Stage 1f:
# auto       (default) the provider of LLM_PROVIDER, when it is one of the four
#            below, on the model it would use if named here; gemini and
#            lmstudio have no figure reader, so Stage 1f is skipped
# none       Stage 1f is off; figures are not read
# anthropic  default model claude-haiku-5-5
# ollama     default model qwen3.8 — needs a model with the `vision`
#            capability; check with: curl -s $OLLAMA_BASE_URL/api/tags
# mistral    VISION_MODEL is REQUIRED — no default is assumed, because no
#            vision-capable Mistral model name was verified against a live
#            account and a guessed one fails confusingly
# vllm       default model VLLM_MODEL, on VLLM_BASE_URL — must be a multimodal
#            model; the probe checks the name is served, then sends one image
#
# The model is probed for image support before any figure is sent, unless
# VISION_ASSUME_CAPABLE is set (below). A model that
# cannot see disables Stage 1f (a warning for a named provider, INFO and not
# WARNING under auto); it is never called anyway. A named provider overrides
# LLM_PROVIDER.
VISION_PROVIDER=auto
VISION_MODEL=
VISION_TIMEOUT_S=120

# Figure reads kept in flight. Ollama sits at 1 — one GPU, shared with other
# local workloads (ADR-0033 §5), and measured: raising it to 4 overlapped the
# work (1.89x) but inflated each call ~43s -> ~127s, so per-figure throughput got
# worse. Raise it for a hosted endpoint. anthropic and mistral use 4 regardless.
# 1 to 32; another value is read as 1.
# VISION_CONCURRENCY=1

# Waives the capability probe above. Only set this when you KNOW your model
# reads images and its provider does not publish a capability endpoint we can
# read (Mistral). It logs a warning every time it fires.
# VISION_ASSUME_CAPABLE=1

# At most this many figures read per PDF.  When the cap cuts, the stage report
# says how many figures were left unread (#940, ADR-0110).
# A positive integer is expected; 0 or a negative value is clamped to 0
# ("read no figure"), and reported as such.
# FIGURES_MAX_READ=40
```

`docker compose run --rm dev python -m pipeline.vlm` reports what the current
environment resolves to and why, without starting the pipeline.

## Advanced

```env
# Stage 3 — Parallelism (LLM chunks processed concurrently)
LLM_PARALLELISM=3
# Stage 3 — Checkpoint frequency (save every N chunk completions)
CHECKPOINT_EVERY=5
# Stage 3 — Per-request timeout (seconds)
LLM_TIMEOUT=120

# Stage 3d — Self-verification of relationships
# Adds ~1.4× LLM calls.  The aCTIon paper reports 27% → 8% hallucination on its
# own benchmark; CTIParsor's measured figure is the grounding harness's (docs/eval/)
ENABLE_STIX_VERIFICATION=true
STIX_VERIFY_MIN_RELS=1

# Stage 3f — Self-verification of TTPs (ADR-0011 Phase B).  On by default (`ENABLE_TTP_VERIFICATION=false` turns it off):
# TTP analogue of 3d: each LLM-extracted technique must be supported by a quoted
# sentence describing its use.  Only a HIGH-confidence semantic match waives the
# check — a medium one (≥ 0.48) is the nearest-but-wrong tier and must not grant
# a bypass.  Without this stage TTPs have no evidence gate at all.
ENABLE_TTP_VERIFICATION=true
TTP_VERIFY_MIN=1

# TTP mode (ADR-0072) — see "TTP mode: select or verify" below.
# TTP_MODE=select

# Stage 2c — taxonomies the semantic matcher may return (ATT&CK-only default;
# "all" restores CAPEC, which otherwise shadows the real ATT&CK technique)
# TTP_SEMANTIC_DOMAINS=enterprise-attack,mobile-attack,ics-attack

# Stage 3e — Cross-model consensus (anti-hallucination)
# Re-runs relationship-bearing chunks through a SECOND provider; agreement
# boosts confidence, single-model claims are penalised and can't auto-promote.
# CONSENSUS_PROVIDER must differ from LLM_PROVIDER and have its key set.
# CONSENSUS_PROVIDER=none, or an empty value, turns consensus off whatever
# ENABLE_CONSENSUS says.
ENABLE_CONSENSUS=false
CONSENSUS_PROVIDER=mistral

# Stage 4 — STIX provenance & sharing metadata
# Every object is stamped with a TLP marking (object_marking_refs) and a
# created_by_ref pointing at an authoring Identity (the pipeline, not the actor).
STIX_TLP=amber               # clear | green | amber | amber+strict | red (ADR-0073)
STIX_AUTHOR_NAME=CTIParsor
# The positions of each entity in the report (x_ctiparsor_mentions, #966): true by
# default.  false leaves them out of the bundle; the review page keeps them.
# STIX_MENTIONS=true

# Stage 4/5 export — the mode of the bundle a finalize stores (ADR-0111, #929):
# all (default, the historical behaviour) ships pending rows too; reviewed_only
# ships only elements with a recorded positive decision (accepted = 1),
# an analyst's or the auto-accept policy's; human_only ships only what an analyst
# accepted, plus the objects of a supplied STIX bundle.  Every
# export stays downloadable per report (?mode=… on GET /api/jobs/{id}/bundle).
# EXPORT_MODE=all

# HuggingFace token (removes rate limits on model downloads)
HF_TOKEN=
```

## TTP mode: select or verify

`TTP_MODE` (ADR-0072) decides how techniques are found.

| | `select` (default) | `verify` |
|---|---|---|
| Stage 2c | only **retrieves** ranked candidates per passage, from ATT&CK descriptions *and* procedure examples, BM25 and dense rankings fused — it emits no technique | emits techniques from cosine similarity to ATT&CK descriptions |
| Stage 3f | **chooses** among those candidates and the LLM's own proposals, each with a quote the code must find in the text; a failed call ships nothing and sends its candidates to review | checks the LLM's techniques after the fact; a high-confidence 2c match skips the check; a technique the check gave no verdict on goes to review |
| Measured on AnnoCTR dev ([baseline-2026-10](eval/baseline-2026-10.md)) | technique F1 **0.607** (P 0.587, R 0.628), +18% time per report | 0.465 with Stage 2c off, the best `verify` configuration |

Keep `ENABLE_TTP_VERIFICATION=true`: with 3f off, select mode drops the
retrieved candidates and lets the LLM's techniques through unchecked.

Retrieval reads its corpus from `pipeline/data/attack_retrieval_*` (~35 MB),
committed and baked into the image. Rebuild it after a MITRE ATT&CK release,
then rebuild the image:

```bash
docker compose run --rm dev python scripts/build_indexes.py --only retrieval \
  --mobile <mobile-attack.json> --ics <ics-attack.json>
make docker-build && docker compose up -d
```

Without the corpus, Stage 2c reports itself unavailable and 3f selects among
the LLM's own proposals only: technique F1 0.443 on dev, recall 0.364, below
`verify` without 2c ([baseline-2026-10](eval/baseline-2026-10.md)).

Without an LLM provider, select mode cannot select: Stage 2c falls back to the
`verify` detector and the run records it as an offline fallback.

```env
# Corpus retrieved from: short (the legacy cache), description, procedure or both
# TTP_RETRIEVAL_CORPUS=both
# Retriever: dense, bm25, minrank or rrf
# TTP_RETRIEVAL_METHOD=rrf
# Candidates kept per passage, then per chunk (the LLM's own proposals are added
# on top, never cut).  10 / 40 put 86% of the gold techniques in their own
# chunk's list on AnnoCTR dev, 21 per chunk on average.
# TTP_CANDIDATES_PER_PASSAGE=10
# TTP_CANDIDATES_PER_CHUNK=40
# The technical-keyword allow-list, applied to retrieval
# TTP_RETRIEVAL_KEYWORD_GATE=true
# Chunks Stage 3 skips (no IoC, no known name) but with candidates get a
# selection call each: 36 more calls for at most 4% more recall on dev
# TTP_SELECT_SKIPPED_CHUNKS=false
# A selection quote shorter than this many words goes to review
# TTP_SELECT_MIN_QUOTE_WORDS=3
# Output-token ceiling of the selection call, never above LLM_MAX_OUTPUT_TOKENS:
# a looping answer stops there and keeps its complete choices (ADR-0072).
# Unset: 4096 on vLLM with thinking off, where it was measured; any other
# provider keeps LLM_MAX_OUTPUT_TOKENS (a model that reasons first can spend
# part of the budget before it answers)
# TTP_SELECT_MAX_OUTPUT_TOKENS=
# File of URL fragments: procedure examples citing one are not retrieved (the
# evaluation sets it so examples written from a scored report stay out)
# TTP_RETRIEVAL_EXCLUDE_CITED=
# ATT&CK domains the selection's retrieval queries (#979): auto (default) is
# Enterprise, plus Mobile or ICS when the report names them twice or more;
# all is every domain TTP_SEMANTIC_DOMAINS enables; or a comma list.
# TTP_RETRIEVAL_DOMAINS=auto
```

## ATT&CK release

`ATTACK_RELEASE` (ADR-0087) selects the ATT&CK release the pipeline reads. A
release is a **track**: the files built from MITRE's bundles
(`mitre_index.json`, `gazetteer.json`, `attack_relationships.json`,
`attack_revoked.json`, the embeddings of `mitre_index.json` with their meta file,
and the retrieval corpus with its embeddings), which Stages 2b, 2c, 3c and 4b
read, and which the interface reads through `GET /api/attack/index`.

| `ATTACK_RELEASE` | Files read |
|---|---|
| unset, empty, `19.2`, `v19.2`, `default` | `pipeline/data/` (the default track, release 19.2) |
| `20.0`, `v20.0` | `pipeline/data/attack/20.0/` (ATT&CK v20.0, released 2026-10-13) |

```env
# ATTACK_RELEASE=20.0
```

* **The default track is 19.2.** `pipeline/data/attack_manifest.json` names the
  release and lists, per file, what was checked against a rebuild from the
  official v19.2 assets. Two files are older than 19.2 and say so under
  `exceptions`: `gazetteer.json` (14 name variants of 19.2 missing) and
  `attack_relationships.json` (237 pairs missing, 1 extra).
* **An unknown value stops the run.** A value that names no track, or that is
  not a version number, raises `UnknownAttackRelease` before Stage 1, before
  Stage 4 (so a finalize too) and when the run manifest is built. The message
  lists the releases this installation has. There is no fallback to the default:
  a run is never given another release than the one it asked for (ADR-0073's
  rule for a TLP level). `python -c "from pipeline import attack_data;
  print(attack_data.available())"` lists them. A track directory counts only
  when its `attack_manifest.json` is usable and names that track's version, so a
  directory with an empty or unreadable manifest is not listed.
* **It is read when the process starts.** The loaders cache what they read, like
  `TTP_EMBEDDING_MODEL`. Set it in `.env` (the `app`, `worker` and `dev`
  services read that file) and restart. The first use fixes the release for the
  process: a later call that resolves another version raises, so a value loaded
  late from `.env` cannot split a process across two tracks. The API and the
  worker check it at start and log `ATT&CK release: <version>`.
* **A finalize uses the release of the process that serves it**, which is not
  necessarily the run's. The build record (ADR-0086) holds the finalize's own
  manifest.
* **The interface follows the API's release.** The Coverage page takes technique
  names and tactics from `GET /api/attack/index`: the `mitre_index.json` of the
  track the API runs, with its version in `X-Attack-Release`. The page shows
  that version (`ATT&CK 20.0`) next to the report's name. Like the pipeline, it
  shows the release of the process that serves it, which may not be the
  release of the job's run.
* **Measured on AnnoCTR dev** ([attack-v20-2026-10](eval/attack-v20-2026-10.md)):
  20.0 against 19.2, technique F1 0.584 → 0.609, a difference that is not
  significant ([−0.019, +0.076]). No technique new in v20 reaches a candidate
  list on dev. The default stays 19.2 until a comparison meets ADR-0060's
  rule.

### Build a track for a new release

```bash
# from the host: the three bundles of the release, into data/attack-stix/v20.1/
# (git-ignored; 67 MB for v20.0). Each is checked against the sha256 GitHub
# publishes for it
python scripts/download_attack.py --release 20.1
# pipeline/data/attack/20.1/; needs sentence-transformers for the embeddings
docker compose run --rm dev python scripts/build_attack_release.py --release 20.1
make docker-build && docker compose up -d
```

The build refuses a bundle that is not the file GitHub published or whose
`x-mitre-collection` says another release, and refuses to overwrite a track
without `--force`. It writes next to the target and renames, so a failure leaves
no half-built track. Embeddings use `TTP_EMBEDDING_MODEL`; with a model other
than the default, the track gets a `mitre_embeddings_manifest.json` (model,
dimensions, thresholds) for Stage 2c. The CAPEC entries of
`mitre_index.json` are carried over from the default track
(`--capec-index` names another file, `--out-dir` another directory, and
`--stix-dir` another place for the bundles). Commit the directory: a track that
is not in the repository cannot be selected from the image. Each track is about
40 MB (v20.0: 39,900,662 bytes).

`scripts/download_attack.py` without `--release` fetches the default track's
release, checks it as `--release` does, and copies its Enterprise bundle to
`data/enterprise-attack.json`.

### What the run manifest records

`api/run_config.build_manifest` (ADR-0059, ADR-0086) holds, for the release:

* an `attack` block: `release`, `default`, `requested` (the raw setting),
  `directory`, `manifest_sha256`, the sha256 of the source bundles per domain
  (16 hex characters, like the other hashes), `exceptions`, and
  `built_with` (how the track was built), and `modified_files`, the files whose
  hash is no longer the one the track's manifest records, or that it does not
  know (`<name> (not in the manifest)`). For those, the announced release is no
  longer proven;
* `data`: the hash of the files the process actually loads, `attack_manifest.json`
  included;
* `ATTACK_RELEASE` in the captured environment;
* the Stage 3 checkpoint's fingerprint carries `attack_release`, so a checkpoint
  does not resume on another track.

## Document-level relations (Stage 3doc)

One extra LLM call per report reads the **whole** document and extracts
relationships only, linking facts stated far apart ("X is a variant of Y" in
paragraph 2, "Y is attributed to Z" in paragraph 40) — ADR-0057, ADR-0064.
Measured on 7 real reports: about 60% more correct relationships, but only 40%
of the ones it adds are strictly correct (vague `related-to`, generic
endpoints). When Stage 3d is on, its result goes through 3d like the chunks'. On by default; `ENABLE_DOCUMENT_LEVEL_RELATIONS=false` turns it off.

It needs a context window that fits the whole report and room for a long
answer: on a 37 000-character report it wrote 50 000 characters, 11 minutes at
~15 tokens/s. Raise `LLM_TIMEOUT` and `LLM_MAX_OUTPUT_TOKENS` with it, or the
call times out and adds nothing.

The stage report says what became of the call, so an empty result is never
ambiguous (#1403). The 3doc entry carries `outcome`, `proposed` (relationships
read in the answer, before the checks) and `answer_cut` (the answer stopped at
`LLM_MAX_OUTPUT_TOKENS` or `LLM_MAX_RESPONSE_LENGTH`; with `ran`, only the
complete relationships before the cut were read):

| Status | `outcome` | Meaning |
|---|---|---|
| `ran` | `relationships` | relationships were kept |
| `ran` | `none_found` | the model answered that there is none |
| `ran` | `all_removed` | the model proposed some, the checks kept none |
| `ran` | `no_entities` | no entity to relate, no call made |
| `skipped` | `provider_not_ready` | the provider is not configured, no call made |
| `failed` | `request_failed`, `empty_answer`, `unreadable_answer`, `exception` | the report was not searched for relationships between distant passages; those of each passage are kept |

A `failed` 3doc is shown on the review page, counts in the
`ctiparsor_jobs_with_failed_stages` metric and does not fail the report. The
pass is not run a second time.

```env
ENABLE_DOCUMENT_LEVEL_RELATIONS=true
# Prompt ceiling for this pass only (largest report of this project's corpus: ~110k chars)
# LLM_DOC_MAX_PROMPT_LENGTH=300000
```

## LLM request limits and sampling

```env
# Keep LLM_MAX_RESPONSE_LENGTH above ~4 x LLM_MAX_OUTPUT_TOKENS: a response cut
# shorter than the model may write loses its JSON, and the chunk with it.
# LLM_MAX_OUTPUT_TOKENS=8192
# LLM_MAX_PROMPT_LENGTH=32000
# LLM_MAX_RESPONSE_LENGTH=48000
# Claims per Stage 3d call: a document-level pass's ~100 claims in one call
# would outgrow the output budget (ADR-0064)
# STIX_VERIFY_BATCH_SIZE=40

# Unset: each provider's default (temperature 0.7 for Qwen on vLLM, 1.0 on
# Anthropic), so two runs of one report can differ.  Set them to make runs
# repeatable, e.g. for an evaluation.  The seed reaches vLLM, Ollama and LM Studio only.
# LLM_TEMPERATURE=0
# LLM_SEED=13
```

`CHUNK_MAX_CHARS`, `CHUNK_OVERLAP` and `LLM_MAX_RETRIES` appear in
`.env.example` but **have no effect**: the worker picks the chunk size itself
(3 000 characters, 4 000 above 30k, 5 000 above 60k, with a 400-character
overlap) and Stage 3 retries a failed call 3 times. They are read into a
config object nothing uses. `LLM_MODEL` has no effect either: `models/config.py`
reads it in `PipelineConfig.from_env()`, which nothing calls, and Stage 3 reads
`ANTHROPIC_MODEL` directly (`pipeline/stage3_llm.py`). It is not in
`.env.example`.

## CVE enrichment (Stage 2f)

Stage 2f adds a description and a CVSS v3 score to each CVE's `vulnerability`
object (`x_cvss_v3_score`, `x_cvss_v3_vector`). It always reads the
`cve_cache` table; with the flag on, it also looks up what the cache does not
hold on the public CIRCL API — at most 25 lookups and 30 s per report — and
caches the answer, including a CVE CIRCL has no record of, or whose record has neither a description nor a score (a remembered miss). A lookup that gets no
answer (CIRCL unreachable, a 5xx, an unreadable reply) is not cached and ends
that report's lookups: the next run asks again. Off by default, because Stages 1, 2, 4
and 5 otherwise run fully offline.

```env
# CVE_ENRICHMENT=false
```

## Benign values without an Indicator (Stage 4)

A value the report names without accusing it ships as an observable without
an Indicator, so no consumer alerts on it: a non-routable address, the four
big public DNS resolvers, a security vendor's or sandbox's site (a reference
link), one of the 10,000 most popular domains (that exact domain only). The
lists are MISP warninglists (CC0 1.0), vendored by
`scripts/build_warninglists.py` into `pipeline/data/warninglists.json`; the
ledger records why each value has no Indicator. On by default.

```env
# BENIGN_IOC_FILTER=true
```

## Observable roles from the citing sentence (Stage 4, #958)

A value the report cites as the victim's, sinkholed, a reference link or a
legitimate service abused gets no Indicator either: Stage 4 reads each
observable's role in the window around its mention, under the nearest section
title (rules only, `pipeline/ioc_role.py`, ADR-0116), after the list filter
above. The SCO still ships and the ledger records the role and why. On by
default.

```env
# IOC_ROLE_FILTER=true
```

### Host artifact extraction (#974)

Set `EXTRACT_HOST_ARTIFACTS=true` to extract cited mutex names and literal
commands for a small allowlist (PowerShell/pwsh, cmd, rundll32, reg, schtasks,
certutil, wmic, bash and curl). The setting defaults to `false` and the run
configuration records its effective value. When enabled, `mutex` and
`process` are selectable in a custom extraction scope and included in
Everything. Commands are handled as text. Only explicit, unambiguous layout
continuations are joined; ordinary file and network IoCs are still extracted.

Off, nothing is extracted. A command line or mutex typed by hand, and rows stored
while the setting was on, still ship at a rebuild. The API refuses a command line
with a control, bidi, zero-width, format or surrogate character (400, tab allowed),
as the extractor does; other types are unchanged.

Stage 2 records `host_artifacts` in its report when the pass is enabled,
including refusal counts. The pass limits values to 2,048 characters and
keeps at most 256 mentions per report. Exceeding either cap degrades Stage 2.

## Analyst feedback

Besides `THRESHOLD_CALIBRATION_ENABLED` and `ENTITY_OVERRIDES_ENABLED` above:

```env
# ADR-0058: the worker auto-accepts entities at >= 90% confidence when a job
# finishes, but leaves this share of them pending ("confirm" chip).  Analysts'
# verdicts on those measure how often auto-accept is right
# (GET /api/thresholds -> auto_accept_audit).  0 disables.
# REVIEW_CONTROL_SAMPLE_RATE=0.10
```

## Enriching a STIX bundle

```env
# ADR-0090: let a report come with a STIX 2.1 bundle the analyst already holds
# (/api/upload baseline_stix, /api/ingest/* baseline_bundle), and answer
# POST /api/baselines/inspect.  On by default (lot 7); false turns it off, and
# a request that carries a bundle then gets 400.  Read on every request.
# STIX_ENRICHMENT_ENABLED=true
```

The limits are not settings: a bundle is at most 20 MB and 10 000 objects
(`pipeline/baseline_stix.py`; `GET /api/baselines/status` reports them). The
report and the bundle travel in one request, so while `STIX_ENRICHMENT_ENABLED`
is on, a route's request budget has room for both: 70 MB for an upload, a 50 MB
report and a 20 MB bundle. The budget is counted as the body arrives, with or
without `Content-Length`; with the mode off, the bundle's room goes (the
budgets, route by route: [api.md](api.md#how-large-a-request-may-be)). The
reverse proxy (`client_max_body_size` in `docker/nginx/default.conf`) accepts
72 MB, the largest budget and a little more, and it is 72 MB **because of this
feature** (it was 50 MB). Behind another proxy, allow as much: 72 MiB, that is
75,497,472 bytes.

## Worker, queue and retention

```env
# Reports processed at the same time, per worker container.  Each holds ~4.4 GB
# (mostly GLiNER): size it from RAM, floor((RAM_GB - 4) / 4.4), and raise
# CTI_WORKER_MEMORY with it.  Default 1, host install and compose alike.
# At start the worker reads the memory limit of its container (cgroup v2
# memory.max, or v1 memory.limit_in_bytes) and logs a warning when
# WORKER_MAX_CONCURRENT x 4.4 GB is above it (ADR-0037).  The value is never
# changed, and an unreadable limit is silence; nothing is set automatically.
# WORKER_MAX_CONCURRENT=1
# Bundle rebuilds (after a finalize) one worker runs at the same time, 1 to 16; they do not
# take a report's place.
# REBUILD_MAX_CONCURRENT=1
# Seconds one report may run (figures and LLM included) before it is cancelled.
# A local LLM needs more: ~100 s for one short chunk with 3d and 3f on was
# measured with Qwen3.8-27B on vLLM.
# WORKER_JOB_TIMEOUT=1800
# Reports allowed to wait once every slot is busy; beyond it an upload gets
# HTTP 503 instead of being silently dropped.  0 = unbounded.
# API_QUEUE_MAX_DEPTH=50
# What one level of priority is worth in the queue, in minutes: a "high" report is
# taken as if it had been sent that much earlier, a "low" one that much later.
# So no report waits for ever behind urgent ones.  Read when a priority is changed.
# QUEUE_PRIORITY_HEAD_START_MIN=240

# Delete finished jobs (rows and files) idle for more than N days.  0 = never.
# Queued and running jobs are never swept.  A report is idle when nothing has
# changed it for N days: no update, and no decision or edit by an analyst on its
# entities or relationships (see "What counts as activity" in operations.md).
# Reading a report does not count.  The sweep runs at most every
# JOB_RETENTION_SWEEP_S seconds.
# JOB_RETENTION_DAYS=0
# JOB_RETENTION_SWEEP_S=3600

# A running job whose heartbeat is older than the lease goes back to the queue
# (keep the lease at least 3x the heartbeat); poll interval; how long a
# stopping worker lets running reports finish before requeueing them.
# WORKER_HEARTBEAT_S=30
# WORKER_LEASE_TIMEOUT_S=180
# WORKER_POLL_S=2
# WORKER_DRAIN_S=60

# A job whose lease expired is requeued while it has been claimed fewer times
# than this (each claim counts one attempt); then it is marked failed with the
# reason "quarantined after N attempts", not requeued (ADR-0097 item 20).
# JOB_MAX_ATTEMPTS=3

# Uploads and pasted text are refused with HTTP 507 while the disk that holds
# uploads/ has less free space than this, in MB.  0 turns the check off.
# UPLOAD_MIN_FREE_MB=1024

# The file the worker touches on every poll: its liveness.  The compose
# healthcheck reads the same variable and fails once the file is two minutes
# old.  It must be writable (the container's /tmp is a tmpfs).
# WORKER_ALIVE_FILE=/tmp/ctiparsor-worker.alive

# Stages to skip for every report this process runs (worker and CLI alike), to
# measure what a stage contributes.  Ids: 1f 2 2b 2c 2d 2e 2g 3 3d 3f 3e 3doc 3t 3i 2f 4 4b 4c 5
# (1 and 3r cannot be disabled: naming one fails the run)
# PIPELINE_DISABLED_STAGES=
```

`CTIPARSOR_ROLE` (`api`, `worker`, or `all` on a legacy host install) is set
per service by `compose.yaml`; leave it alone.

Corpus sync (`pipeline/detection/sync.py`) refuses a tarball whose download is
above `CORPUS_TARBALL_MAX_BYTES` (default 2 GiB, 2147483648 bytes), and an
archive whose members add up to more than `CORPUS_EXTRACT_MAX_BYTES` once
extracted (default 8 GiB, 8589934592 bytes). A refused download's partial file is
removed.

```env
# CORPUS_TARBALL_MAX_BYTES=2147483648
# CORPUS_EXTRACT_MAX_BYTES=8589934592
```

Three more folders are set here (`api/paths.py`). Unset, each is a folder of
that name at the project root:

```env
# uploads/: uploaded sources and URL-capture metadata.  output/: exported STIX
# bundles and Stage 3 checkpoints.  state/: what the app keeps between starts
# (db-identity.json, ADR-0077).  An empty value means the default.  In the
# image, uploads/ and output/ are links into the cti-state volume, which is
# mounted at /app/state.
# CTIPARSOR_UPLOADS_DIR=
# CTIPARSOR_OUTPUT_DIR=
# CTIPARSOR_STATE_DIR=
```

## OCR

```env
# Tesseract language(s) for scanned PDF pages: auto, or a list such as eng+fra.  OCR is decided page by page.
# OCR_LANG=auto
```

`OCR_LANG` defaults to `auto`. Each scanned page is then read in the languages
of its script: Tesseract's orientation and script detection (OSD) names the
script of the page, and the page is OCR'd with the languages of that script:

| Script found by OSD | Languages the page is read with |
|---|---|
| Latin, or a script not listed here | `eng+fra+spa+por+deu+ita+pol+tur+vie+ind` |
| Cyrillic | `rus+ukr` |
| Han | `chi_sim+chi_tra` |
| Japanese | `jpn` |
| Hangul | `kor` |
| Arabic | `ara+fas+urd` |
| Devanagari | `hin` |
| Bengali | `ben` |
| Hebrew | `heb` |
| Thai | `tha` |

The Latin set is also used when OSD finds no script (it fails on a page with
little text) or when its script confidence is below 1.0. A set is cut to the
languages Tesseract has data for; a script none of whose languages is installed
is read in the Latin set. The image installs the data for every language in the
table (`Dockerfile`, one list of `tesseract-ocr-<lang>` packages). A language
whose data is not installed is left out of the run, with one warning in the log.

An explicit value (`OCR_LANG=eng`, `OCR_LANG=eng+fra`, ...) is read as written, with
no OSD run. Use it for a source whose languages are known, or for a faster run:
`auto` takes longer per page because each page runs OSD and then up to ten
languages. `auto` was chosen as the default because, on the English pages measured
for it, the Latin set read English within a small margin of `eng`.

The run record keeps `auto` (or the languages of an explicit value). The Stage 1
entry of the stage report holds, under `details.ocr`, how many pages were OCR'd
and the languages each was read with; with `auto`, also the scripts OSD found.
These are counts only, no page text. The entry has no `details.ocr` when no page
was OCR'd.

A page is OCR'd when it has almost no text layer (under 50 characters outside
the top and bottom margins, where a scanner stamps its line) and
either an image covers half of it or its text is drawn as glyph outlines
(100 or more glyph-sized filled paths, as "Microsoft Print to PDF" writes a
page whose fonts it cannot embed). A PDF whose every page is such a page is
OCR'd whole; otherwise only those pages are, in place.

Another language needs its `tesseract-ocr-<lang>` package added to the
`Dockerfile` and an image rebuild.

## Size bounds on a report

```env
# MAX_REPORT_CHARS=10000000
```

After ingestion, at most `MAX_REPORT_CHARS` characters of a report's text are
kept (1000 to 50000000). A longer text is cut at the end of a line, and the
Stage 1 entry of the stage report says how much was read.

The other bounds are fixed:

- A PDF page is rendered (OCR, figures) to at most 40 million pixels. A larger
  page is rendered at a lower resolution, down to 72 DPI; below that it is
  skipped, and the stage report says so.
- A figure image above 10 MiB is not sent to the vision model.
- A YARA rule above 65,536 characters is not compiled, so it is not exported.
  The mapping ledger says `rule_too_large`, for a rule quoted in a report and
  for one of a baseline bundle.
- At most 500 quoted detection rules of one report are checked, all formats
  together, and at most 4 million characters are handed to the YAML parser for
  its Sigma rules. The others are not exported, and the mapping ledger says how
  many (`rule_limit_reached`).

## Logging

```env
# DEBUG | INFO | WARNING | ERROR
# LOG_LEVEL=INFO
# text | json
# LOG_FORMAT=text
# Also write to this file (empty = stdout only), rotated at MAX_LOG_SIZE bytes,
# LOG_BACKUP_COUNT old files kept
# LOG_FILE=
# MAX_LOG_SIZE=10485760
# LOG_BACKUP_COUNT=5
# Startup diagnostics: only the exact value `development` logs the LLM provider
# check (a missing key, the endpoint and the model in use).  Any other value
# skips it.
# ENV=development
```

Unset, `ENV` is `development`, so the check runs (`pipeline/stage3_llm.py`).

Under Docker, `docker compose logs -f app worker` reads stdout. The root
filesystem is read-only, so a `LOG_FILE` has to point into a volume, e.g.
`/app/state/ctiparsor.log`.

## Monitoring

```env
# The status file the `backup` service writes; GET /metrics reads it for the
# backup metrics.  A missing file leaves those metrics out.
# BACKUP_STATUS_FILE=/app/backup-status/status.json
# A secret: the bearer token for a scraper outside loopback.  Generate it with
# openssl rand -hex 32.  Empty: only loopback clients can read GET /metrics.
# METRICS_TOKEN=
```

`GET /metrics` needs no other setting. It is on by default and answers loopback
clients only. With `METRICS_TOKEN` set, a client that sends it as
`Authorization: Bearer <token>` is accepted from any address; a wrong token is
refused. Serve it only behind TLS, through the `proxy` profile
([operations.md](operations.md#monitoring-and-alerts)).

## Expert tuning

Calibrated values: change them only alongside a measurement
(`tests/eval_pipeline.py` is the harness for the TTP ones).

```env
# Stage 2c gates
# TTP_KEYWORD_GATE=true        # require technical keywords before proposing a technique
# TTP_ADVISORY_GATE=true       # ignore mitigation text and table captions
# TTP_UNWRAP_LINES=true        # rejoin lines broken by newlines before matching
# TTP_MAX_CANDIDATES=200       # candidates kept per document

# Stage 2d / 2e batching: phrases per batch, window size in characters
# CYNER_BATCH_SIZE=4
# CYNER_CHUNK_CHARS=1600
# GLINER_BATCH_SIZE=4
# GLINER_CHUNK_CHARS=1600

# Tests and audit scripts only: skip spaCy, CyNER, GLiNER and the
# sentence-transformers models, so nothing is downloaded.  Never in production.
# SKIP_HEAVY_MODELS=
```

The Stage 2c thresholds and `TTP_SEMANTIC_DOMAINS` are in [NLP stages](#nlp-stages)
and [Advanced](#advanced).

## Web server and Docker Compose

`API_HOST`, `API_PORT`, `API_WORKERS`, `API_RELOAD` and `FORWARDED_ALLOW_IPS`
configure the single API process; under Docker, compose forces the first three
and publishes with `CTI_BIND` / `CTI_PORT`.

### Authentication

`AUTH_MODE` (default `off`) turns authentication on (ADR-0097; how to set it up:
[deployment.md](deployment.md#authentication)):

```env
# off   = no authentication; the API refuses to start unless API_HOST is loopback
#         (127.0.0.0/8, ::1, localhost).
# local = local accounts, roles, sessions and API tokens, created with `python -m api.admin`.
# oidc  = sign-in with an OpenID Connect identity provider only (settings below).
# both  = local accounts and OIDC.
# Any other value is refused: a typo does not leave the API open.
# AUTH_MODE=off
# Lifetime of a web session, in hours; each request slides it.
# SESSION_TTL_HOURS=12
# Sign-in attempts allowed per client address (slowapi syntax).
# LOGIN_RATE_LIMIT=10/minute
```

Audit trail (ADR-0097 item 17): every state-changing request and command-line change is recorded
(the fields are in [operations.md](operations.md#audit-trail)). Rows older than the retention are deleted:

```env
# Days a row of the audit table is kept.  Older rows are deleted, at most once an hour, by the API process.
# 0 keeps every row.  The JSON lines on standard output are not deleted by CTIParsor.
# AUDIT_RETENTION_DAYS=365
```

`AUTH_MODE=oidc` and `both` need the settings below (set up in
[deployment.md](deployment.md#sign-in-with-an-identity-provider-oidc)). The API refuses
to start without the first five, with a non-https issuer or redirect URI (`http` only
for `localhost` and `127.0.0.1`), with an unreadable or empty secret file, with a role
map that is empty or names a role other than `reader`, `analyst`, `admin`, or with
`OIDC_SCOPES` lacking `openid`.

```env
# OIDC_ISSUER_URL=https://idp.example.org/realms/cti
# OIDC_CLIENT_ID=ctiparsor
# A file holding the client secret; read at each use.  No secret goes in an env var.
# OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
# The full callback URL, as registered at the provider.  Never guessed from the Host header.
# OIDC_REDIRECT_URI=https://cti.example.org/api/auth/oidc/callback
# group=role pairs; the highest role among the user's groups wins; no mapped group, no sign-in.
# OIDC_ROLE_MAP=cti-admins=admin,cti-analysts=analyst,cti-readers=reader
# OIDC_SCOPES=openid profile email
# OIDC_GROUPS_CLAIM=groups
# The username of a new account: this claim, else email, else sub.
# OIDC_USERNAME_CLAIM=preferred_username
# The role is read at sign-in only: this many hours after the last one (1 second to 8760),
# the account's sessions and API tokens are refused until its owner signs in again.
# OIDC_ROLE_MAX_AGE_HOURS=24
```

A new password (`set-password`, or an administrator) revokes the account's API tokens and
ends its sessions; so does a change of role.

**Scripts under `AUTH_MODE=oidc`.** A token of an OIDC account stops
`OIDC_ROLE_MAX_AGE_HOURS` after its owner's last sign-in. For an unattended script, create a
local account (`python -m api.admin create-user`, then `create-token`): local sign-in stays
refused in this mode, the account's tokens are accepted until they expire or are revoked.
Raising `OIDC_ROLE_MAX_AGE_HOURS` is the other way, and delays what a change in the identity
provider does.

Five sign-in attempts for a username within 15 minutes lock it for 15 minutes; the
attempt is counted before the password is checked, so the account's real owner is
locked too, and `python -m api.admin set-password` unlocks it. Start the API with
`python run_api.py` or Compose only; `API_PUBLISHED_HOST` is for Compose to set.

`run_api.py` and the app's own start both check it: `AUTH_MODE=off` with an
`API_HOST` that is not loopback stops the process with a message naming both
settings. Under Docker the container binds `0.0.0.0` and compose passes
`API_PUBLISHED_HOST` (from `CTI_BIND`, default `127.0.0.1`); when it is set, that
address is the one judged. The default stack therefore starts with `AUTH_MODE=off`,
and `CTI_BIND=0.0.0.0` needs `AUTH_MODE=local` (or `oidc`, `both`). The `proxy`
profile is not seen by the application: exposing it with `AUTH_MODE=off` leaves the
proxy's basic authentication as the only control, which ADR-0097 does not recommend
for a shared service.

### Other web server settings

`API_ALLOWED_HOSTS` is the list of `Host` names the API answers to. Its code
default is `localhost,127.0.0.1,[::1]` (`api/main.py`). Under Compose the default
is `localhost,127.0.0.1,[::1],app` (`compose.yaml`), where `app` is the name the
frontend-dev proxy sends. A value set in `.env` replaces either default. Any other
`Host` gets 400 before a handler runs, which is what stops DNS rebinding against
an unauthenticated app. **List the
name or address you reach the app on** when it is not loopback: the LAN
address behind `API_HOST=0.0.0.0`, the public name behind the `proxy`
profile. `*.example.org` patterns work; `*` turns the check off. The same
list decides which `Origin` a browser may write from. Cross-site writes
(`Sec-Fetch-Site: cross-site`, or a foreign `Origin`) are refused with 403;
curl and scripts send neither header and are not affected.

Four settings govern the URL-capture tab (ADR-0029):

```env
# URL capture renders the page in Chromium, whose sandbox needs unprivileged
# user namespaces.  1, true or yes render without the sandbox, for a host or
# container runtime that cannot grant them: a warning is logged on every
# capture, and a renderer exploit on a captured page then runs code on this
# host.  `on` does not count here.  Unset = the sandbox stays on.
# CTIPARSOR_CAPTURE_UNSANDBOXED=false
# The capture's traffic goes through this proxy, and a URL capture is refused
# without it (HTTP 503).  compose sets http://capture-proxy:3128, a Squid egress
# filter that lets the capture reach public addresses only and resolves and
# connects in one step, closing the DNS-rebinding gap for every request the
# capture makes, redirect hops included.  Without the proxy, the capture resolves
# the names a second time when it connects.  The proxy is http:// or https://.
# CTIPARSOR_CAPTURE_PROXY=
# Development and tests only: capture without the proxy.  The DNS-rebinding gap
# is then open, and each capture logs a warning saying so.
# CTIPARSOR_CAPTURE_ALLOW_DIRECT=false
# Largest response the capture keeps, in bytes (default 52428800, 50 MB).  It
# bounds what is received and what it decompresses to, while it is received: a
# response over it is dropped at that point, blocked and counted like a filtered
# resource.  At most six bodies over 1 MB are received at once.  gzip and
# deflate are read;
# another compression is refused, and the capture asks servers for none.
# A value of 0 or below is taken as unset.
# CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES=52428800
```

### Why the proxy is required

The capture checks each address a host resolves to, then the browser or the
driver resolves the name again and connects. An attacker's nameserver can answer
differently the second time (DNS rebinding), so the check alone does not hold.
The Squid proxy does its own resolution and connection in one step, which closes
the gap. The capture makes each request itself to check its redirects
(#801), so the Chromium DNS pin does not cover them, and without the proxy
nothing closes it for any request. That is why `CTIPARSOR_CAPTURE_PROXY` is required
and `CTIPARSOR_CAPTURE_ALLOW_DIRECT=1` exists only for development and tests.

The compose-level settings —
published ports, image name, `CTI_INSTALL_CAPTURE`, per-container CPU and memory
(`CTI_<SERVICE>_CPUS`, `CTI_<SERVICE>_MEMORY`) — are in sections 9 and 12 of
`.env.example`, with what each exposure means in
[docs/deployment.md](deployment.md) and the sizing in [docs/docker.md](docker.md).
The `proxy` profile publishes HTTPS on `CTI_TLS_BIND` (default `127.0.0.1`) and
`CTI_TLS_PORT` (default `8443`).

Scheduled backups (profile `backup`, [docs/docker.md](docker.md#data-and-backups)) read three compose-level settings, all in section 12 of `.env.example`: `BACKUP_TARGET` (the host directory the backups go to, with no default; unset, the service writes a failed status, `ok` false with the error "BACKUP_TARGET is not set", exits 1 and backs nothing up), `BACKUP_TIME` (default `02:30`, UTC) and `BACKUP_KEEP` (default `7` pairs). The status file of the last run is read by the app's `/metrics` through `BACKUP_STATUS_FILE` (default `/app/backup-status/status.json` in the app container; a missing file means no backup is known).

`CTI_GIT_REV` (empty by default) is the build argument `GIT_REV`. The image
records that revision in its `org.opencontainers.image.revision` label and as
`CTIPARSOR_GIT_REV`; the run config and the build record report it inside the
container, which has no repository to read. On a checkout, `git rev-parse HEAD`
wins.

## Webhooks (#684)

The webhooks are registered through the API; two variables belong to the operator. How to
register one, and what the receiver has to do, is in [webhooks.md](webhooks.md).

| Variable | Default | Meaning |
|---|---|---|
| `WEBHOOK_KEYS_FILE` | empty | A JSON object `{"key id": "key"}` of the signing keys. Each key has at least 32 bytes. The file must be `chmod 600`. The API and the worker read it at each use |
| `WEBHOOK_PRIVATE_HOSTS` | empty | The hosts, separated by commas, that a webhook may reach on a private network, still over HTTPS. Link-local addresses stay refused, and loopback too, except for a host of `OPENCTI_DEV_ALLOWLIST` (development only) |

## TAXII 2.1 push client (#1023)

Push a validated STIX 2.1 bundle (`bundle_validation == "validated"`,
[ADR-0084](adr/0084-a-bundle-stage-5-refuses-is-not-served.md)) to a TAXII 2.1
collection via `POST /api/jobs/{job_id}/push/taxii` ([api.md](api.md#taxii-21-push-1023-adr-0137))
or `main.py --push-taxii` ([ADR-0137](adr/0137-taxii-21-push-client.md)). Unlike
OpenCTI export (`.env.example` section 15, [ADR-0118](adr/0118-export-a-validated-bundle-to-opencti.md)),
TAXII 2.1 push is configured strictly via environment variables (no
`export_destinations` or `export_jobs` database rows, and no per-request URL or
credentials). TAXII 2.1 server, pull/polling, and channels (#701) are out of
scope.

```env
# Base URL of the TAXII 2.1 server (https required unless listed in
# TAXII_DEV_ALLOWLIST; never supplied per request).
# TAXII_SERVER_URL=
# Target TAXII 2.1 collection ID (safe path segment: ^[A-Za-z0-9._-]{1,128}$ without '..').
# TAXII_COLLECTION_ID=
# Optional API root path or URL override; when unset, discovered from /taxii2/.
# TAXII_API_ROOT=
# Authentication mode: none | bearer | basic (any other value fails closed).
# TAXII_AUTH_TYPE=none
# Path to a chmod 600 regular file holding <token> (bearer) or <user>:<password> (basic).
# TAXII_AUTH_FILE=
# Fail-closed TLP ceiling: CLEAR | GREEN | AMBER | AMBER+STRICT | RED.
# TAXII_MAX_TLP=GREEN
# Comma-separated host[:port] entries for private RFC1918/ULA TAXII hosts (https required).
# TAXII_ALLOWED_HOSTS=
# Dev/test only: comma-separated host[:port] entries allowed over plain http (loopback only).
# TAXII_DEV_ALLOWLIST=
# Verify TLS certificate chain and hostname.  false is refused unless TAXII_CERT_SHA256
# pins the certificate, or TAXII_ALLOW_INSECURE_TLS=1 is set.
# TAXII_TLS_VERIFY=true
# Send to an unverified TAXII server (credentials included).  Testing only.
# TAXII_ALLOW_INSECURE_TLS=0
# Optional 64-hex-char SHA-256 leaf certificate fingerprint (colons allowed).
# TAXII_CERT_SHA256=
# Seconds per HTTP attempt (connect phase capped at 10 s).
# TAXII_TIMEOUT_S=30
# Bounded retry count on transient network/429/5xx failures.
# TAXII_MAX_ATTEMPTS=3
# Backoff multiplier in seconds between transient retries (backoff * attempt).
# TAXII_RETRY_BACKOFF_S=2
# Maximum manual redirect hops (each hop re-validated against SSRF rules).
# TAXII_MAX_REDIRECTS=5
# STIX objects sent per POST /collections/<id>/objects/ batch.
# TAXII_BATCH_SIZE=100
# Hard cap on TAXII server response bodies, in bytes (10 MiB).
# TAXII_MAX_RESPONSE_BYTES=10485760
# Maximum STIX bundle size accepted for push, in bytes (32 MiB).
# TAXII_MAX_BUNDLE_BYTES=33554432
```

- **Fail-closed TLP (`TAXII_MAX_TLP=GREEN`):** checked before any DNS lookup or
  network call against both the job's `tlp_level` (falling back to `STIX_TLP`)
  and every STIX `object_marking_refs` / `granular_markings` entry in the
  bundle. Any unrecognized, conflicting, or dangling `marking-definition`
  reference is refused.
- **SSRF and TLS pinning:** `https` is required by default, and every address
  must be public unless listed in `TAXII_ALLOWED_HOSTS` (RFC 1918 / IPv6 ULA
  over `https` only) or `TAXII_DEV_ALLOWLIST` (loopback only). Cloud metadata,
  link-local, CGNAT, site-local, `0.0.0.0/8`, 6to4/Teredo, multicast,
  reserved, and unspecified addresses are always refused, and proxy environment
  variables are ignored (`trust_env=False`). When `TAXII_CERT_SHA256` is set,
  the peer leaf certificate SHA-256 is verified immediately after the TLS
  handshake before any HTTP request or credential is sent (plain `http` targets
  and redirects are refused).
- **Credentials (`TAXII_AUTH_FILE`):** opened with `O_NOFOLLOW` and verified
  with `fstat` to be a regular file with no group/other permission bits
  (`chmod 600`), printable ASCII/control-char checked, and never logged or
  printed in errors.

## Signed exports (#692)

```env
# File of the Ed25519 private key that signs exports (PEM, chmod 600). Unset: no signed
# export. Create it with `scripts/verify_export_signature.py keygen`; read at each export.
# EXPORT_SIGNING_KEY_FILE=
# Its passphrase, in a second chmod 600 file, when the key is encrypted.
# EXPORT_SIGNING_PASSPHRASE_FILE=
# The key's identifier in the trust store, and the trust store: the public file that says
# whether the key may still sign (rotation, revocation, dates).
# EXPORT_SIGNING_KEY_ID=
# EXPORT_SIGNING_TRUST_STORE=
```

- **Off by default.** Without `EXPORT_SIGNING_KEY_FILE`, the route `GET /api/jobs/{id}/bundle/signed` answers 404, the button
  does not appear, and every other download is the same as before.
- **The key stays on the server.** Its file must be readable by its owner only (`chmod 600`); the installation refuses to sign
  otherwise. Neither the API nor the logs show the key, its passphrase or their paths.
- **Under Docker**, put the key and its passphrase in `./.secrets/` and mount them read-only on the `app` service in
  `compose.override.yaml`, like the other secrets.

The [signature guide](eval/export-signing-692.md) explains how to create the key and how a recipient checks a file.
