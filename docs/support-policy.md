# Support policy

What CTIParsor 1.0 promises, what it does not, and how each promise is checked.
The decision and the options rejected are in
[ADR-0094](adr/0094-what-1-0-promises.md), accepted on 2026-11-01.

**1.0.0 was released on 2026-11-15**, from commit `ee7847f`: the promises
below hold from that release on. The candidate `ee7847f` was qualified on 2026-11-14 and 2026-11-15
([1.0-qualification.md](releases/1.0-qualification.md)). Each row below says
what that evidence covers and what it leaves open. The capability tables also
describe code on `main`; later evidence is identified by its date or commit.

- [Who 1.0 is for](#who-10-is-for)
- [What 1.0 promises](#what-10-promises)
- [What 1.0 does not promise](#what-10-does-not-promise)
- [Stable surfaces](#stable-surfaces)
- [Breaking changes and deprecation](#breaking-changes-and-deprecation)
- [Capability matrix](#capability-matrix)
- [Capabilities: implemented, qualified, limits](#capabilities-implemented-qualified-limits)
- [Quality: what is measured and published](#quality-what-is-measured-and-published)
- [Release blockers](#release-blockers)
- [Maintenance of 1.x](#maintenance-of-1x)
- [How to report a problem](#how-to-report-a-problem)

## Who 1.0 is for

A team sharing one self-hosted install, behind authentication, with roles:
[ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md) (accepted on
2026-11-08) amends ADR-0094, which aimed 1.0 at one analyst. The candidate was
used by one analyst with `AUTH_MODE=local`; no run has several analysts working
at once. The authentication is in the code and opt-in; with
`AUTH_MODE=off`, the default, there is no authentication, the install is one
analyst's, and the API refuses to start on a bind address beyond loopback
([deployment.md](deployment.md)). The qualification of several users at once is open
([#1040](https://github.com/Stixaly/CTIParsor/issues/1040), [1.0-readiness.md](releases/1.0-readiness.md), and the
[capabilities table](#capabilities-implemented-qualified-limits)). Every user
sees every report: isolation between teams is after 1.0.

The journey 1.0 covers, for an analyst who reviews the extractions before they
are exported:

1. import a report (a file, pasted text or a captured URL), alone or with a
   STIX 2.1 bundle to enrich;
2. review the extracted entities and relationships, then finalize;
3. export the STIX 2.1 bundle, and import it into OpenCTI;
4. upgrade to the next release;
5. restore a backup.

One person maintains the project.

## What 1.0 promises

Three things, and only these.

1. **A stable contract.** The surfaces under [Stable surfaces](#stable-surfaces)
   change incompatibly only in a new major version.
2. **Data that survives.** An upgrade from the previous release, and a restore
   from a backup, keep the reports, the review decisions, the baselines and the
   bundles.
3. **Measured, published limits.** Each release publishes the extraction
   measured on the bundle it exports, with the denominators and the limits
   ([Quality](#quality-what-is-measured-and-published)).

## What 1.0 does not promise

- **A level of precision.** No precision threshold blocks a release. A report
  can yield wrong objects: the analyst's review is part of the product.
- **The same predictions.** Two releases, or two runs of one release, can
  extract different objects from one report. With the provider's default
  sampling, two runs of one configuration differed by 0.028 F1 on the AnnoCTR
  dev split ([eval/README.md](eval/README.md), *Run-to-run spread*).
- **A qualified shared service.** With `AUTH_MODE=off` (the default) there is no
  authentication and no access control ([SECURITY.md](../SECURITY.md)).
  Authentication is opt-in (ADR-0097); the candidate was used by one analyst,
   and several users working at once are not qualified
   ([#1040](https://github.com/Stixaly/CTIParsor/issues/1040)).
- **Isolation between teams (multi-tenancy), SAML, high availability, an import
  into MISP, GPU.** Not provided
  ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md), *Not covered*;
  ADR-0094, decision 14).
- **An install other than Docker Compose**
  ([ADR-0054](adr/0054-full-docker-installation.md)).
- **Fixes on an older version line, or a support duration**
  ([Maintenance of 1.x](#maintenance-of-1x)).
- **An import into a consumer other than the OpenCTI versions the
  [compatibility table](#opencti-compatibility) qualifies.**
- **What the matrix marks experimental or not supported.**

## Stable surfaces

What a 1.0 user can build on. Anything not listed here can change in a minor
release. [contracts.md](contracts.md) shows how to read the recorded contracts
and how a fork changes them.

### HTTP API

- **Every operation of the OpenAPI schema** the app publishes at
  `/openapi.json` (60 operations on 2026-10-31; interactive at `/docs`), as
  [api.md](api.md) documents it: path, method, parameters, request body,
  response fields and status codes.
- **Routes stay under `/api/`.** There is no `/api/v1`: stability does not
  depend on a URL prefix.
- **The points clients rely on most:**
  - `GET /api/jobs/{id}/bundle` answers 200 with the header
    `X-Bundle-Validation: validated | unverified | unknown`, or 409 with
    `{"detail": {"validation": "invalid", "errors": [...]}}` when Stage 5
    refused the bundle. `POST /api/jobs/{id}/finalize`, and `PATCH
    /api/jobs/{id}` to `completed`, answer the same 409
    ([ADR-0084](adr/0084-a-bundle-stage-5-refuses-is-not-served.md)).
  - 413 when a body exceeds its route's budget (the table in api.md); 503 when
    the queue is full; 400 for a baseline sent while
    `STIX_ENRICHMENT_ENABLED=false`.
  - `GET /api/health`: 200, or 503 when the database does not answer.
  - The job statuses `uploaded`, `queued`, `processing`, `for_review`,
    `reviewing`, `completed` and `failed`, plus `cancelled` (additive,
    #1150/#1203).
  - The layout of the detection export archive:
    `rules/{format}/{corpus}__{slug}.{ext}`, `MANIFEST.json`, `README.txt`.
- **Progress (SSE),** `GET /api/jobs/{id}/progress`: the event names
  `connected`, `queued`, `stage`, `partial_graph`, `bundle_building`,
  `bundle_ready` and `done`. The events
  recorded for the job carry an `id`, and a client that reconnects with
  `Last-Event-ID` resumes after it. `done` carries `status`, and `error` when
  the job failed or the stream timed out.

Not covered:

- the fields inside the `data` of `stage` and `partial_graph` events: they feed
  the progress display and change with the stages;
- the text of error messages (`detail` strings), except the structure of the
  409 body above;
- the web interface: its pages, layout and wording. Its journey is covered by
  the [release blockers](#release-blockers), not its screens.

Evidence today: `contract/openapi.json` records each operation of the schema
by method and path, a path parameter by its position (its name is invisible to
a client): its parameters, request body and responses, field by field, with
their types, whether they are required and the values they allow, and on the
request side the limits, formats and patterns, and whether an object refuses
unknown fields (321 entries on 2026-10-31). FastAPI's own 422, its
validation-error body, is left out: the policy does not cover error details.
`tests/test_contract.py` compares it with the code on every pull request
([Breaking changes and deprecation](#breaking-changes-and-deprecation)).
Its limits: 47 of the 60 operations publish no schema for their success
response and 12 an object without fields, so the fields they return are not
recorded; only `POST /api/baselines/inspect` declares its own. The 409 body
above is not in the schema either: its responses declare no content. The job
statuses and the `X-Bundle-Validation` values are recorded in the schema as
enumerations (the `status` of a job, and the header of `GET /api/jobs/{id}/bundle`),
so a value removed from either is a breaking change. The SSE event names and
the layout of the export archive are recorded in `contract/formats.json` (see
below). Route tests still check the 409 body (`tests/test_jobs_routes.py`,
`tests/test_api_routes.py`, `tests/test_detection_coverage.py`); the contract
does not record it.

`contract/formats.json` holds the strings a client reads, which are not in the
schema:

- **The SSE event names** (`sse event <name>`): `connected`, then the stored
  progress types `queued`, `stage`, `partial_graph` and `done`
  (`api/db.py`, `api/routes/progress.py`), with whether a job stores each one.
  The frontend's listeners must name only these (`tests/test_contract_formats.py`).
- **The detection export ZIP** (`api/routes/coverage.py`): the manifest and
  readme names, the `rules` directory, and the file extension of each format
  (`sigma`, `suricata`, `yara`) and of any other.
- **The accepted input extensions** (`input extension <ext>`,
  `api/routes/upload.py`): each extension POST /api/upload accepts and the MIME
  types its content may sniff as — `main.py`'s `SUPPORTED_EXTENSIONS` mirrors the
  list and `tests/test_stage1_office.py` checks the two agree.

Renaming one of these is a breaking change, and so is any change to its
recorded value; a name added is compatible.

### Command line

- **The container commands** of `docker/entrypoint.sh`: `serve` (the default),
  `worker`, `bootstrap` with `--no-models`, `--no-corpora` and `--strict`,
  `cli <arguments>` and `check`. For example
  `docker compose run --rm worker cli /input/report.pdf` ([docker.md](docker.md),
  *Day-to-day operations*). `bootstrap --strict` exits 1 when a model or a
  corpus is missing.
- **The arguments of the pipeline CLI** (`main.py`, run through `cli`): a file
  or `--input-dir DIR`, `--output`, `--output-dir`, `--disable-stage ID`,
  `--require-stage ID`, `--policy db|none|FILE` and `--no-llm`. The stage ids
  are `1 1f 2 2b 2c 2d 2e 2g 3 3d 3f 3e 3doc 3t 3i 3r 2f 4 4b 4c 5`; `1` and `3r`
  cannot be disabled.
- **Its exit codes:**

  | Code | One file | `--input-dir` |
  |---|---|---|
  | 0 | the bundle was written and Stage 5 did not refuse it (`validated` or `unverified`), or Stage 4 or 5 was disabled with `--disable-stage` | every file gave 0, or the folder holds no supported file |
  | 1 | Stage 5 refused the bundle; the file was not found; a stage named by `--require-stage` did not run; the database cannot be migrated | the folder does not exist; a file gave 1; the database cannot be migrated |
  | 2 | usage error: a wrong argument, an unknown or mandatory stage id, a `STIX_TLP` value that is refused | the same |

- **The bundle names of a batch** (`--input-dir`, `--output-dir`). Every
  file gets `{stem}_bundle.json` in the output folder. A file whose stem
  another file of the batch shares, ignoring case, keeps its extension in
  the name (`report_md`, `report_txt`). A name that another file of the batch
  already takes gets `_2`, `_3`, and so on. A name that does not collide does
  not change. The planned names are printed before the first file runs. A
  bundle that Stage 5 refuses is written as `{stem}_bundle_invalid.json`, and
  the summary prints the path each file wrote, or `aucun fichier écrit`.
  A bundle already in the output folder under a name this batch plans is
  replaced by the run; no other file of the folder is touched. A single file
  with `--output` keeps the path it is given.

- **`make db-upgrade`**, the PostgreSQL major upgrade of
  [upgrading.md](upgrading.md) §7.

Not covered:

- what the CLI prints: its messages are in French and change with the stages;
- `scripts/`: development, measurement and maintenance tools. A script that an
  operator page ([docker.md](docker.md), [upgrading.md](upgrading.md)) tells you
  to run is supported as that page describes it, not as an interface of its
  own;
- `python -m evaluation`, the evaluation harness of
  [ADR-0060](adr/0060-evaluation-protocol.md): a development tool;
- `python -m api.migrate`: a development tool, since every start applies the
  migrations;
- the other `make` targets, and the `dev` and `frontend-dev` services of
  `compose.yaml`;
- importing `pipeline/`, `api/` or `models/` from your own code. There is no
  Python package ([ADR-0085](adr/0085-releases-promote-the-image-main-built.md)).

Evidence today: `contract/cli.json` records the arguments of `main.py` as
`build_parser()` declares them (action, type, const, default, choices, whether
required, the group that makes a file and `--input-dir` exclusive), the stage
ids and which can be disabled, the commands and `bootstrap` options of
`docker/entrypoint.sh`, and `make db-upgrade` (36 entries on 2026-10-31).
`tests/test_cli_exit_codes.py` runs `main()` for each row of the exit-code
table, with the pipeline and the database replaced where a real run would
need them. Two changes read as breaking although they are not, and are
recorded with `make contract ACCEPT_BREAKING=1`: a new alias of an option
renames its entry (`--output` becoming `-o|--output`), and a command whose
`case` label also names an alias (`serve|api)`) is no longer read.

### Configuration

- **Every variable of [`.env.example`](../.env.example)** (141 on 2026-10-31),
  except those listed below: its name, its meaning and the values it accepts.
  An on/off flag reads `1`, `true`, `yes`, `on` and `0`, `false`, `no`, `off`
  ([configuration.md](configuration.md)).
- **A default is the value a fresh install runs with:** the value
  `.env.example` sets, which `setup.sh` copies to `.env`, or, for a line it
  leaves commented out, the value it shows.
- **A default may change in a minor release** when the previous behaviour stays
  available by setting the variable. The CHANGELOG names the change and the
  value that restores the old behaviour. `WORKER_MAX_CONCURRENT` going from 10
  to 1 in the code (pull request #229) is such a change.
- **A value that is refused stays refused:** a `STIX_TLP` outside the TLP
  levels stops the start
  ([ADR-0073](adr/0073-tlp-fail-closed-and-amber-strict-as-opencti-defines-it.md)),
  and an unknown `ATTACK_RELEASE` stops the run
  ([ADR-0087](adr/0087-an-attack-release-is-a-track-a-run-selects.md)).
- **The Compose layout:** the services `app`, `worker`, `postgres` and
  `capture-proxy`; the profiles `bootstrap`, `ollama` and `proxy`; the volumes
  `cti-state`, `cti-cache` and `pg-data-18`, and `ollama-models` for the
  `ollama` profile; the `CTI_*` variables of `.env.example`.

Not covered:

- `SKIP_HEAVY_MODELS` (tests only) and `TTP_RETRIEVAL_EXCLUDE_CITED` (the
  evaluation);
- the default values of calibrated settings: the thresholds and gates of
  configuration.md's *NLP stages* and *Expert tuning*. Their names stay; their
  values follow measurements;
- the default model of a stage or a provider (`ANTHROPIC_MODEL`,
  `CYNER_MODEL`, `GLINER_MODEL`, `TTP_EMBEDDING_MODEL` and the like). A new
  default is announced in the CHANGELOG.

Evidence today: `contract/config.json` records each variable of
`.env.example`, whether its line sets it, and the value it shows: 139
variables, the file's 141 but the two above. A commented variable is a line
`# NAME=value`, one space, no blank in the value, so the prose lines that look
like one (the conventions' `KEY=value`, a command line, a heading) are not
read; a test names these three and fails on any other line that looks like a
variable but is not read. It also records the Compose layout: the project name
(`ctiparsor`, which prefixes the name of every volume), each service with its
profiles, and the named volumes with their own `name:` when one is set, the
`dev` profile left out (7 services and 4 volumes on 2026-10-31). A changed
value is reported as a changed default, which the CHANGELOG names: a
calibrated threshold or a default model changes that way, without breaking
the contract. Its limit: only `.env.example` is read, not the code. A
variable the code stops reading, or a default in the code that no longer
matches the value `.env.example` shows, is not caught.

### Persistent data

- **What is kept:** the PostgreSQL database (volume `pg-data-18`: reports,
  review decisions, baselines, bundles, the detection-rule store) and the files
  of `cti-state` (uploads, exported bundles, `db-identity.json`). `cti-cache`
  (models, corpora) is rebuilt by `bootstrap`.
- **The promise:** the image of a release, started on the database and the
  `cti-state` volume of the previous release, migrates them at its first start
  and keeps their content. The schema is versioned in `api/migrations/`
  (14 versions on 2026-11-01). The API, every worker and `bootstrap` apply what
  is pending at start, under a PostgreSQL advisory lock, one transaction per
  version ([ADR-0077](adr/0077-versioned-database-migrations.md)).
- **No downgrade.** An older image refuses a database that a newer one
  migrated. To go back, restore the backup taken before the upgrade
  ([docker.md, Data and backups](docker.md#data-and-backups)).
- **A PostgreSQL major upgrade** needs `make db-upgrade` before the first
  start ([upgrading.md](upgrading.md) §7). The release that brings one says so
  in its notes.
- **The SQL schema is not an interface.** Reading or writing the tables
  directly is not covered. [database-schema.md](database-schema.md) describes
  them for maintenance.

Evidence today: on every push to main, every pull request and every weekly
run, CI migrates a database written by the last release (the highest tag
`vX.Y.Z`) and, on a pull request, one written by the base commit
(`scripts/check_migration_from.py`, ADR-0094 item 2). Each is built by that
release's own code and seeded with four reports and what an analyst grows
beside them: decisions and their journal, bundles with their verdict, ledger
and build record, a STIX baseline, overrides, thresholds, the relationship
policy, a detection rule, and the uploaded sources and exported bundles of
the state volume. Its bundles and ledgers are the release's own Stage 4
reference builds when its tree has them (`v0.1.0` has none: today's are
written). Every column of every table holds a value in at least one seeded
row. Every value and every column's type is compared before and after the
migration, then again once the API has started and read the seed back; each
identity column's sequence must stay above its highest value, and the state
volume's files must not change.

Evidence for a restore, on the same runs: such a seeded database and its
state directory are backed up with the `pg_dump`, `pg_restore` and `tar` flags
of [docker.md](docker.md#data-and-backups) and restored into an empty database
and directory. Every row, column type, sequence, schema object (tables,
columns, constraints, indexes, triggers, functions) and file must come back as
it was, with nothing more, and the API reads the seed back
(`scripts/check_backup_restore.py`, ADR-0094 item 3). The container-image job
runs the documented commands themselves on a Compose stack, and restores it
into a second, empty project (`scripts/docker_smoke.sh --backup-restore`).
Not compared: the ACLs of sequences and functions and the owners of sequences
(the tables' ACLs and owners and the functions' owners are), comments, types
and domains, table options, objects outside the app's schema, and file modes
and owners; the schema this code creates uses none of the first five.

### STIX output

Stable:

- **STIX 2.1**, checked by Stage 5. A bundle Stage 5 refuses is not served.
- **The mapping:** which extracted value becomes which STIX object, as the
  table of [stix-output.md](stix-output.md) states it.
- **The Report's date and type** ([ADR-0120](adr/0120-report-published-is-the-source-date.md)):
  a new Report carries `published` (the same usable source date or build time
  as IoC Indicators' `valid_from`) and `report_types: ["threat-report"]`.
  Enrichment preserves both fields on a re-issued baseline Report. Both travel
  as standard Report fields in the STIX bundle and in the direct OpenCTI GraphQL
  request, which omits the custom `x_source_published` provenance.

  pycti derives a Report's OpenCTI standard id from its title (after trimming
  and lowercasing) and `published`, so two different documents with the same
  title and the same source date share one. Measured on 7.260930.0 by bundle
  import (the second bundle's objects joined the first Report, which took the
  second title) and by the direct export (two jobs exported by
  `POST /api/jobs/{id}/export/opencti` became one Report)
  ([ADR-0120](adr/0120-report-published-is-the-source-date.md)). The
  title comes from the job's file name (an upload's name, or a paste's title)
  and the date is the one the document claims, so whoever supplies the
  document can choose both. CTIParsor accepts
  this risk and does not add a collision guard.
- **The custom properties CTIParsor writes**, with their names, types and
  meaning (values as stix-output.md lists them):

  | Property | On |
  |---|---|
  | `x_evidence_label`, `x_evidence_text` | relationships |
  | `x_inference_rule`, `x_inferred_from` | relationships added by graph completion (Stages 4b, 4c) |
  | `x_policy_rule`, `x_pin_evidence` | relationships added by a relationship-policy rule |
  | `x_temporal_assertions` | dated relationships ([ADR-0063](adr/0063-relationship-dates-keep-what-the-source-said.md)) |
  | `x_source_published`, `x_synthesis_stats`, `x_opencti_files` | the Report CTIParsor builds |
  | `x_ctiparsor_enrichment` | a baseline Report re-issued by enrichment ([ADR-0090](adr/0090-enriching-an-existing-stix-bundle.md)) |
  | `x_cvss_v3_score`, `x_cvss_v3_vector` | vulnerabilities |

- **The identity rules** ([ADR-0066](adr/0066-stix-ids-are-opencti-standard-ids.md)):
  a domain object, an indicator or a marking gets OpenCTI's standard id (as
  pycti's `generate_id` computes it); an observable gets the id STIX 2.1
  derives from its ID-contributing properties; an incident is identified by its
  name alone; relationships and the Report get a random UUIDv4. Apart from
  relationships and the Report, the same object gets the same id from one
  release to the next.
- **Markings and authorship:** the job's TLP (default `STIX_TLP`, AMBER) and
  optional PAP on every object CTIParsor builds, and one authoring identity in
  `created_by_ref`. An enriched bundle keeps the baseline's objects as
  received, with their markings (ADR-0090).

Varies, and is not a breaking change:

- which objects and relationships a report yields, and their `confidence`;
- generated text: the Markdown `description`s
  ([ADR-0093](adr/0093-context-in-stix-descriptions.md)), the summaries a
  language model writes, the sentences quoted as evidence;
- the ids of relationships and of the Report, `created` and `modified`, the
  order of the objects;
- the names and descriptions of ATT&CK objects, as the selected ATT&CK release
  states them.

Evidence today: `contract/stix.json` is read from the seven Stage 4 reference
bundles (`tests/fixtures/stage4_reference/expected/`, which
`tests/test_stage4_reference.py` keeps equal to the code): each custom
property found there with its JSON types, and the id of each object known by
a name, a value, a key, a pattern, hashes or a definition (not a
relationship), named by scenario, type and that property; a random id (the
Report's) is recorded as `random` (87 ids, 7 of them random, and 13
properties on 2026-11-12). The `offline` scenario holds techniques no Stage 3
entry lists, as the offline profile exports them. The `opencti_enriched`
scenario enriches the OpenCTI baseline of `tests/fixtures/baselines/`
(ADR-0090): its Report is re-issued with `x_ctiparsor_enrichment`, which is
recorded. The objects it keeps from the baseline are not recorded: a baseline
object is kept as received, so its id is the upstream's, not one CTIParsor
computes. A changed id is a breaking change: an identity rule
changed. An id that becomes random, or stops being random, is a changed id.
An object a scenario no longer yields is not a breaking change.

## Breaking changes and deprecation

In 1.x, the version number says what changed:

| Version | For |
|---|---|
| Major | a breaking change to a stable surface |
| Minor | new behaviour, a deprecation, a changed default, a database migration |
| Patch | fixes only, without a database migration |

A database migration goes into a minor version, as before 1.0
([releasing.md](releasing.md#versioning)).

**A breaking change** needs a major version:

- removing or renaming a route, a response field, a CLI argument, an
  environment variable or a STIX custom property;
- changing the type or the meaning of any of them, or of a CLI exit code;
- making an optional request field or argument required;
- removing a value from a documented list: a job status, an
  `X-Bundle-Validation` value, an SSE event name;
- lowering a size limit that api.md documents;
- a migration that loses data;
- changing an identity rule of the STIX output.

**Not a breaking change:**

- a change in what the models predict. It shows in the release's measurement
  ([Quality](#quality-what-is-measured-and-published));
- a new response field, a new optional request field, a new route;
- a new variable whose default keeps the previous behaviour;
- a new STIX custom property;
- a new SSE event, a new stage id, a new reason in the mapping ledger
  (`GET /api/jobs/{id}/bundle/ledger`);
- a fix that makes a surface behave as its documentation says, listed under
  *Fixed* in the CHANGELOG.

A client ignores the fields and events it does not know.

**How a change is caught.** `scripts/contract.py` reads each stable surface
from the code and compares it with `contract/` (ADR-0094 item 1). It classes
each difference as `breaking` (a removal or a rename, a type a request no
longer accepts or a response may now return, a field made required, a value
removed from a list, a request limit, format or pattern that appears or
changes, a changed STIX id), `default` (a changed default) or
`compatible` (an addition, a relaxation, a deprecation flag).
`tests/test_contract.py` runs `python scripts/contract.py check` on every pull
request and fails on any difference, a compatible one included, so the
reference always equals the code. `make contract` records a change; it
refuses a breaking one unless `ACCEPT_BREAKING=1`, which needs a major version
and a CHANGELOG entry. Recording a change does not approve it: the version
number and the CHANGELOG do.

**A deprecation:**

1. is announced in the CHANGELOG under `### Deprecated` (Keep a Changelog, the
   format the CHANGELOG follows), and on the page that documents the surface,
   with what replaces it;
2. marks a deprecated route `deprecated` in the OpenAPI schema;
3. makes a deprecated variable that is still set print a warning in the start
   log of the API and of each worker, naming its replacement. No variable is
   deprecated on 2026-10-31 and no such check exists yet: the first
   deprecation adds it;
4. keeps the surface working until the next major version, and at least
   through one minor release after the one that announces it. The removal is
   listed under `### Removed` in that major version.

Stored data is never deprecated: a migration keeps it, or it is a
[release blocker](#release-blockers).

## Capability matrix

- **Supported:** covered by the promises above. A defect in it can block a
  release.
- **Experimental:** works, without commitment. It can change, or go, in a minor
  release.
- **Not supported:** not provided, or provided without any check.

The [1.0 qualification dossier](releases/1.0-qualification.md) records the
release evidence; the [detailed table](#capabilities-implemented-qualified-limits)
distinguishes it from later runs against `main`.

| Capability | Status | Limits | Evidence |
|---|---|---|---|
| Install with Docker Compose | supported | the only supported install (ADR-0054): a release's archive and its image pinned by digest ([README](../README.md#quick-start)), or a build from a release tag; Linux x86-64 or WSL2 (the image is `linux/amd64` only); Docker Engine 24+, Compose v2.24+; CPU only; about 4.4 GB of RAM per report in flight ([docker.md](docker.md)) | CI builds the image and runs `scripts/docker_smoke.sh` (job `container-image`). [The full release recipe](releases/1.0-qualification.md#install-upgrade-restore-and-opencti) installed 0.8.0, upgraded to the 1.0 candidate, and restored into an empty project on WSL2. `scripts/check_clean_install.sh` runs this as a [release step](releasing.md#cutting-a-release): on 2026-12-31 it installed 1.2.1, upgraded to the 1.2.2 candidate (`fb20b0c`, api `sha256:a5100898…`, worker `sha256:7403eef3…`) and restored into an empty project on WSL2, every step passed |
| Host install (venv, systemd) | not supported | [upgrading.md](upgrading.md) §3 keeps it only to move an old install | — |
| Upgrade from the previous release | supported | the steps of [upgrading.md](upgrading.md#from-one-release-to-the-next): a backup, the new release beside the old one, `pull`, `up -d`, `bootstrap`; the schema migrated at the first start; no downgrade (restore the backup); a PostgreSQL major needs `make db-upgrade` | CI migrates a database written by the last release tag, and on a pull request one written by the base commit: every value and column type of every table compared after the migration and after the API's first start, identity sequences checked, the seed read back through the API, the state volume's files unchanged (`scripts/check_migration_from.py`, ADR-0094 item 2). The documented steps: 0.8.0 upgraded to the 1.0 candidate on 2026-11-14, with a report on the candidate afterwards ([qualification](releases/1.0-qualification.md#install-upgrade-restore-and-opencti), `scripts/check_clean_install.sh`); 1.0.0 upgraded to the 1.1.0 candidate on 2026-12-21, schema 22 to 33, 1.1.0 upgraded to the 1.2.0 candidate on 2026-12-30, schema 33 to 44, 1.2.0 to the 1.2.1 candidate the same day, and 1.2.1 to the 1.2.2 candidate on 2026-12-31, schema unchanged both times, each time with report A's stored bundle unchanged and a report on the candidate afterwards (`scripts/check_clean_install.sh`) |
| Backup and restore | supported | the commands of [docker.md](docker.md#data-and-backups): `app` and `worker` stopped during the backup; a restore into an empty project, with the same `CTI_DB_USER` and `CTI_DB_NAME`, on the release that took the backup or a newer one; `cti-cache` and `.env` are not in it | CI runs the documented commands on a Compose stack and restores it into a second, empty project, every table and file compared (`scripts/docker_smoke.sh --backup-restore`, job `container-image`); and restores a seeded database and its state directory with the same flags, every row, sequence, schema object and file compared, the seed read back through the API (`scripts/check_backup_restore.py`, job `fast-tests`, ADR-0094 item 3). The documented commands from an install of 0.2.0: its backup restored with 0.2.0 into an empty project after the upgrade, the report and its bundle's sha256 back, on 2026-11-01 (`scripts/check_clean_install.sh`, item 9) |
| Import a file: PDF, DOCX, HTML, TXT, Markdown; PPTX, XLSX and CSV on `main` since #1025 | supported | 50 MB; a scanned PDF page goes to OCR (experimental, below); PPTX reads one block per slide with the speaker notes; XLSX reads one `Feuille!Cellule = valeur` line per cell (formulas never evaluated, VBA macros refused); CSV reads numbered rows; an OOXML container is capped at 512 MB decompressed (ADR-0113) | `tests/test_upload_route.py`, `tests/test_upload_office.py`, `tests/test_stage1.py`, `tests/test_stage1_office.py`, `tests/test_stage1_pdf_paths.py`, `tests/test_pdf_table_cells.py`, `tests/test_fuzz_targets.py` |
| Import pasted text | supported | 20 to 2,000,000 characters | `tests/test_ingest_routes.py` |
| Capture a URL | supported | headless Chromium, JavaScript off by default; public addresses only, through `capture-proxy`; absent from an image built with `CTI_INSTALL_CAPTURE=false` | `tests/test_web_capture.py` (URL policy); `docker_smoke.sh` checks that Chromium starts sandboxed. No live capture in CI |
| IoC extraction | supported | defanged values are refanged; a value the report names without accusing it (a non-routable address, one of the 10,000 most popular domains) ships without an Indicator ([stix-output.md](stix-output.md)) | `tests/test_stage2.py`; [1.0 candidate measured on eight in-house gold reports](releases/1.0-qualification.md#the-qualified-configuration-measured) (ADR-0094 items 5 and 6) |
| Named entities (malware, threat actors, tools, campaigns, places, sectors) | supported, except campaigns: not supported | English models; low precision on AnnoCTR test ([Quality](#quality-what-is-measured-and-published)). Campaigns measure F1 0.000 on the 12 gold campaigns of the in-house set — the name is extracted but never typed `campaign`, so no campaign entity ships ([campaign-fp-936.md](eval/campaign-fp-936.md), #936/#1175; figures under [Quality](#quality-what-is-measured-and-published)) | `tests/test_stage2b_gazetteer.py`, `tests/test_stage2d_cyner.py`, `tests/test_stage2e_gliner.py`; AnnoCTR measurements in [eval/](eval/README.md) |
| ATT&CK techniques | supported | ATT&CK 19.2 by default, 20.0 selectable (`ATTACK_RELEASE`); without an LLM, Stage 2c's detector replaces the selection ([configuration.md](configuration.md)) | `tests/test_ttp_select.py`, `tests/test_ttp_retrieval.py`; F1 0.690 on AnnoCTR test ([baseline-2026-10.md](eval/baseline-2026-10.md)) |
| Relationships | supported | needs an LLM (Stage 3) | `tests/test_stage3d_verify.py`, `tests/test_relationships_api.py`; [1.0 candidate measured on eight in-house gold reports](releases/1.0-qualification.md#the-qualified-configuration-measured) (ADR-0094 items 5 and 6) |
| Review and finalize | supported | with `AUTH_MODE=off` (the default), no authentication; with authentication on, the role of each operation (`api/auth/permissions.py`), and an analyst deletes only the reports they imported | `tests/test_jobs_routes.py`, `tests/test_entities_api.py`, `tests/test_relationships_api.py`, `tests/test_decisions.py`, `tests/test_held_for_review.py`, `tests/test_bundle_builds.py`. The browser journey (`scripts/check_browser_e2e.sh`, job `browser-e2e`, ADR-0094 item 4): in Chromium against the built interface, the API, its worker and PostgreSQL, offline, a report imported, its progress followed from the run's events, the page reloaded, rows accepted, rejected and retyped, the review completed and the bundle downloaded and checked; the same with the keyboard alone; an enrichment and its ledger, a failed report and its reason, a refused bundle (409); axe on each page (TESTING.md) |
| STIX 2.1 export | supported | a bundle Stage 5 refuses is not served (409); `unverified` when the JSON schemas are missing | `tests/test_stage5.py`, `tests/test_stage4_reference.py` (seven reference scenarios), `tests/test_stix_ids.py` |
| Enrich an existing STIX 2.1 bundle ([ADR-0090](adr/0090-enriching-an-existing-stix-bundle.md)) | supported, on by default | STIX 2.1 only (2.0 is refused with 400); 20 MB; `STIX_ENRICHMENT_ENABLED=false` turns it off; OpenCTI- and MISP-shaped baselines checked on repository fixtures, not on live exports | `tests/test_baseline_*.py`; round trip and ablation on 7 real reports, 2026-10-25: 0 duplicate rows, 175 of 179 removed entries recovered ([TESTING.md](../TESTING.md)) |
| Detection rules quoted in a report (YARA, Sigma, Suricata, Snort) | supported | a rule ships only if the parser OpenCTI uses accepts it; without that parser it ships `unverified` | `tests/test_yara_check.py`, `tests/test_pattern_check.py` |
| Detection coverage from rule corpora (Sigma, Suricata, YARA): matrix, proposals, ZIP export | supported | corpora downloaded by `bootstrap` from third-party repositories, each under its own licence; no Snort corpus | `tests/test_detection_coverage.py`, `tests/test_sigma_adapter.py`, `tests/test_suricata_yara_adapters.py` |
| Import into OpenCTI | supported for the [qualified version](#opencti-compatibility), 7.261224.0 since 2026-12-28, with `main`'s image; the 1.2.0 and 1.2.1 candidate images (`cc65127`, `sha256:610f47c7…`; `3aa3c51`, `sha256:7133ea76…`) each passed 98 of 98 expectations against it on 2026-12-30, and the 1.2.2 candidate image (`fb20b0c`, `sha256:a5100898…`) on 2026-12-31; the 1.1.0 candidate image (`5ce8d9e`, `sha256:ae333094…`) passed 87 of 87 expectations against 7.261215.0, the version qualified before, on 2026-12-21, one WARN (APT29 as two types) | 7.260930.0 was qualified with the 1.0.0 candidate image (2026-11-14 to 2026-11-15) and is no longer the qualified version; no run of the 1.0.0 image against 7.261210.0, 7.261215.0 or 7.261224.0 is recorded, nor of the 1.1.0 image against 7.261224.0. Other versions can be probed without being qualified. OpenCTI drops the bundle's `x_` properties and the Report's `original_document` reference. Report `published` and `report_types` are sent as native fields; their round trip after re-finalizing a report is pending verification. An import at a higher confidence rewrites the object it reaches by its standard id: an analyst's malware of the same name gets CTIParsor's author, confidence and description, and loses its `first_seen`. OpenCTI merges an object into another that holds its name as an alias; the check fails on such a merge. One name can be held by two types (APT29 as the analyst's Intrusion-Set and CTIParsor's Threat Actor): reported as a WARN ([TESTING.md](../TESTING.md) lists what OpenCTI changes) | `scripts/check_opencti_candidate.sh` passed on [the 1.0 candidate](releases/1.0-qualification.md#install-upgrade-restore-and-opencti) against OpenCTI 7.260930.0, with 83 of 83 expectations and one WARN. The compatibility table records later runs on `main` separately |
| Push to a TAXII 2.1 server (#1023, [ADR-0137](adr/0137-taxii-21-push-client.md)) | experimental | push-only via environment variables (`TAXII_*`, [configuration.md](configuration.md#taxii-21-push-client-1023)); requires `bundle_validation == "validated"`; fail-closed `TAXII_MAX_TLP=GREEN` checked on job and STIX bundle markings; HTTPS required outside `TAXII_DEV_ALLOWLIST` (loopback-only) and private RFC 1918/ULA hosts restricted to `TAXII_ALLOWED_HOSTS` over HTTPS; TAXII 2.1 server, pull/polling, and channels (#701) are out of scope | `tests/test_taxii_client.py`, `tests/test_taxii_api_and_cli.py`, `fuzz/fuzz_taxii_response.py` (against local in-process mock and ephemeral TLS servers). Live qualification executed on 2026-12-22 ([ADR-0145](adr/0145-taxii-interop-qualification.md), `tests/test_issue_1044.py`, stack of `docker/opencti-test/compose.yaml`): medallion `ocddev/cti-taxii-server:latest@sha256:d87ce4798631a2d94cc8b604b48889bb937ede245cfb151db84a0718f1843fc8` — push, read-back, idempotent re-push and `modified` all pass; OpenCTI `7.261215.0` (`opencti/platform@sha256:83ffb14f5485c903c60868ad531d3360789627f86b833a6613fe2abd74a51279`) — TAXII push on an ingestion collection, status `complete` with 0 failures. Repeated on 2026-12-27 on `main` (`cefd60fe`), same servers, all pass. Run on 2026-12-29 with the published image of `a4b98d96`, same servers: 52 objects sent and read back, identical push, new version, lost answer, refusals. **Limit:** a bundle rebuilt after a review gives its relationships and its Report new ids, so a server that knows objects only by their id keeps the former ones too |
| Webhooks (#684, [webhooks.md](webhooks.md)) | experimental | off while an administrator registers none; at least once, no order; ids and a status, never the report | `tests/test_issue_684.py`, against a local receiver; not run against a SOAR product |
| Import into MISP | not supported in 1.0; a target after it (ADR-0094, decision 14) | no connector and no import test. A MISP-shaped STIX 2.1 bundle is accepted as a baseline (row above) | — |
| LLM: `LLM_PROVIDER=vllm` with a local server of `mistral-5-nano` | supported; the qualified LLM configuration since 2026-12-29 ([ADR-0159](adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)) | the settings of [configuration.md](configuration.md#qualified-for-10). Answers are sampled (temperature 0.6): two runs with different seeds differ | [measurement of 2026-12-29](eval/mistral-5-nano-2026-12.md) |
| LLM: vLLM serving `Inferact/Qwen3.8-27B-NVFP4` | supported; the qualified LLM configuration of 1.0 and 1.1 ([ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)) | `VLLM_ENABLE_THINKING=false`, `LLM_TIMEOUT=600`, `VISION_PROVIDER=vllm` for figures. Its server was decommissioned in December 2026: later code was not measured with it | [the 1.0 candidate](releases/1.0-qualification.md#the-qualified-configuration-measured) |
| LLM: `anthropic`, the default `LLM_PROVIDER` | supported; not qualified ([ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md), decision 2) | `ANTHROPIC_MODEL` defaults to `claude-sonnet-5-5`; calls to Anthropic's API are billed. No seed reaches it, so two runs can differ. The external provider can run only on CLEAR or GREEN reports; unmarked reports take the shipped `STIX_TLP=amber` unless configured otherwise ([configuration.md](configuration.md#egress-policy-tlp)) | fake-client tests: `tests/test_stage3_calls.py`, `tests/test_stage3_providers.py`. No recorded qualification run |
| LLM: `gemini`, `mistral`, `lmstudio`, `ollama`, or vLLM with another model | experimental | wired; not qualified | the request code, with a fake client: `tests/test_stage3_calls.py`, `tests/test_stage3_providers.py`, `tests/test_local_llm_providers.py` |
| Figure reading (Stage 1f) | supported, on by default | PDF upload or URL capture's PDF archive, at most 40 figures per report by default (`FIGURES_MAX_READ`). Under `auto`, figures go to the text provider if it has a figure reader (`gemini` and `lmstudio` have none), its model passes the image probe (`VISION_ASSUME_CAPABLE` skips the probe), TLP allows it and Stage 3 is enabled. `VISION_PROVIDER=none` turns it off | `tests/test_stage1f_figures.py`, `tests/test_vlm.py`, `tests/test_orchestrator.py`. The qualified configuration was measured with figures on, and `auto` followed the configured text provider (vLLM) to read 3 of 3 figures in one URL capture ([qualification](releases/1.0-qualification.md#figure-reading-with-the-default-provider)) |
| Air-gapped install ([ADR-0054](adr/0054-full-docker-installation.md)) | experimental | no commitment in 1.0 | CI checks only that the bundle's images come back from `docker save` and `docker load` (`scripts/check_offline_images.sh`) |
| Reports in French | experimental | English named-entity models; no French report in either gold set | One French scanned PDF passed through the [1.0 real-use workflow](releases/1.0-qualification.md#real-use-on-five-reports); extraction accuracy was not measured |
| OCR of fully scanned PDFs | experimental | Tesseract, `OCR_LANG` default `auto` (the languages of each page's script); no fully scanned report in the in-house set | `tests/test_stage1_pdf_paths.py` (routing); `tests/test_ingestion_structure.py` (one real OCR run, skipped without Tesseract and Poppler) |
| Simultaneous multi-analyst use | not qualified in real use | authentication and access control are opt-in: `AUTH_MODE=local`, `oidc` or `both` (ADR-0097), off by default; one team sees all reports | The [1.0 real-use run](releases/1.0-qualification.md#real-use-on-five-reports) used one analyst. Two analysts and a reader, as test accounts on a synthetic report, passed on 2026-12-17 on product commit `7de4ef2f`, after 1.0.0 ([multi-analyst qualification](releases/multi-analyst-qualification.md)) |
| GPU | not supported | the image carries torch's CPU build | — |
| A Python package, `pipeline/` as a library | not supported | no sdist, wheel or PyPI package (ADR-0085) | — |

## Capabilities: implemented, qualified, limits

This table separates three things for each capability: what the code does,
what evidence shows it works, and what is still open. It was checked on
2026-11-13 against the code at commit 97a0bfa, the base of the branch that adds
it.

- **Implemented:** the code does it, and the tests named in the row exercise
  it. **no** means the capability is not in the code.
- **Qualified:** a run on a stack, a measurement, or a CI job shows it under the
  configuration the row names. A run that turns the capability off does not
  qualify it: a run with `VISION_PROVIDER=none` says nothing about figures. A
  run is cited with its date. **no** means no such evidence exists yet.
  **partly** means some of the claim is shown and the rest is not.
- **Limits** and **Open issue** say what is not covered and which issue holds
  the missing work.

Implemented is not qualified. The [capability matrix](#capability-matrix) keeps
each promise with its status and its limits. One of its rows says *supported*
for a capability this table marks *no* for qualified: the `anthropic` provider,
which [ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md) keeps
supported and not qualified. The evidence of the 1.0 candidate is on
[1.0-qualification.md](releases/1.0-qualification.md); its last section lists
what it did not cover.

| Capability | Implemented | Qualified | Limits | Open issue |
|---|---|---|---|---|
| Local accounts, roles, sessions and API tokens (`AUTH_MODE=local`) | **yes**, opt-in: `api/auth/`; the role of each route is in `api/auth/permissions.py` (reader, analyst, admin) | **partly** (2026-11-13): CI tests (`tests/test_auth_routes.py`, `tests/test_auth_permissions.py`, `tests/test_auth_store.py`), and the browser journey `scripts/check_browser_e2e.sh --auth local`, 3 of 3 passed, on one database with a reader, an analyst and an admin account: a reader read-only, a decision seen by the reader after a refresh, an expired session, a revoked token. On the 1.0 candidate (2026-11-15), the real-use run used an analyst session and an analyst token, with an admin and a reader account created ([qualification](releases/1.0-qualification.md#real-use-on-five-reports)); the reader account was not used to try a decision. No run with several analysts working at once is recorded | Off by default (`AUTH_MODE=off`). Every user sees every report; isolation between teams is after 1.0 ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md)) | #707 |
| Sign-in with OIDC (`AUTH_MODE=oidc` or `both`) | **yes**: code flow with PKCE, the role taken from the groups claim (`api/auth/oidc.py`) | **partly** (2026-11-13): `tests/test_auth_oidc.py` (a fake provider on an httpx mock transport), and the browser journey `scripts/check_browser_e2e.sh --auth oidc`, 4 of 4 passed, against a test provider (navikt/mock-oauth2-server 2.1.10, `docker/oidc-test`) over http on localhost: sign-in, the role from the groups claim, a person with no mapped group refused, sign-out, an expired session. No production identity provider and no https issuer is recorded ([deployment.md](deployment.md#sign-in-with-an-identity-provider-oidc)) | The API refuses to start without the `OIDC_*` settings. No SAML ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md)) | #707 |
| Audit trail | **yes**: one record per state-changing request and per admin change, naming the user or none (`api/audit.py`, migration v0020) | **partly**: `tests/test_audit.py`, and the backup check of the audit table (`scripts/check_backup_restore.py`, CI). No recorded run reads the records of a session with several users | A record names no user when nobody signed in | #707 |
| TLP egress policy ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md)) | **yes**: `pipeline/egress.py`, checked before Stage 3 (with 3d, 3e, 3f, 3doc and 4c), before Stage 1f and before the consensus provider | **partly**: the [model journey of 2026-11-09](releases/1.0-model-journey.md#runs) ran with `STIX_TLP=amber` and a local vLLM, and its provider calls passed. No hosted provider has run on an AMBER report, which the policy refuses by design. `tests/test_egress.py` | AMBER, AMBER+STRICT and RED go to a local provider only. A host not in `LLM_LOCAL_HOSTS` is external, with no DNS lookup ([configuration.md](configuration.md#egress-policy-tlp)) | — |
| Metrics, alert rules and queue status (`GET /metrics`, `GET /api/queue/status`, `docs/monitoring/ctiparsor.rules.yml`) | **yes** (ADR-0097 item 18): `METRICS_TOKEN` for a scraper outside loopback; `tests/test_metrics_endpoint.py` | **partly**: on the 1.0 candidate, the [failure recipe of 2026-11-14](releases/1.0-qualification.md#failure-recipe-and-model-journey): five of five cases passed, every check of each; `CtiparsorDatabaseDown` was held 60 s, then cleared; the disk case ran on a dedicated 4 GiB test filesystem (9 of 9 checks). Earlier: the [failure recipe run of 2026-11-13](releases/1.0-failure-recipe.md#run-of-2026-11-13-on-3c4fd6c-ops-qualification-710) on 3c4fd6c: five of five cases passed, the disk case on a dedicated 4 GiB test filesystem (`CtiparsorDiskNearlyFull` held for 10 minutes and cleared). The 2026-11-09 run on 5aa3e32 had `CtiparsorDiskNearlyFull` not checked, on a host with free disk | Five alerts are not raised by the recipe's cases, which [the recipe lists](releases/1.0-failure-recipe.md#what-the-recipe-does-not-cover). The disk alert was checked on a test filesystem, not on a production state disk | #710 |
| Scheduled backups (`BACKUP_TARGET`, `BACKUP_TIME`, `BACKUP_KEEP`, ADR-0097 item 19) | **yes**: `tests/test_scheduled_backup.py`. The backup refuses to run without `BACKUP_TARGET` | **partly**: on the 1.0 candidate (2026-11-14), the restore drill of the [failure recipe](releases/1.0-qualification.md#failure-recipe-and-model-journey) passed 5 of 5 checks in 16.8 s. Earlier, the restore drill restored a 26 MB dump on 5aa3e32 (the restore line took 6.7 s; the case 16.0 s) ([run of 2026-11-09](releases/1.0-failure-recipe.md#run-of-2026-11-09-on-5aa3e32)). No run of the schedule is recorded | `BACKUP_TARGET` is a host directory. Copying it off the host is the operator's job ([docker.md](docker.md#data-and-backups)) | #710 |
| Bounds: job list, requeue loop, uploads on a full disk (ADR-0097 item 20) | **yes**: `api/routes/jobs.py`, `api/queue_loop.py`, `api/disk_space.py`; `tests/test_jobs_pagination.py`, `tests/test_job_attempts.py`, `tests/test_disk_space_507.py` | **partly**: on the 1.0 candidate, the worker-killed case of the [failure recipe](releases/1.0-qualification.md#failure-recipe-and-model-journey) passed 7 of 7 checks (2026-11-14); the disk-nearly-full case passed 9 of 9. Earlier, the worker-killed case of the [2026-11-13 run](releases/1.0-failure-recipe.md#run-of-2026-11-13-on-3c4fd6c-ops-qualification-710) showed a job claimed a second time after its worker died. The [load profile of 2026-11-13](releases/1.0-failure-recipe.md#load-profile): 10 reports, burst and 7 s interval, one worker, and a burst with two workers; all ended with no failure, queue wait p95 139 to 254 s | The load is ten reports, with no LLM (Stage 3 skipped). The upload limit is ten per minute (per address then, per signed-in user since #697), so no longer queue was built. No SLA is set | #710 |
| Response models (`api/response_models/`, ADR-0097 item 22) | **yes**: `tests/test_response_models_g1.py` to `g4`; `tests/test_contract.py` compares the schema with the code on every pull request | **yes**: CI. The [readiness record](releases/1.0-readiness.md) (gate `contract`) lists the response fields recorded: 11 of the 78 operations have none, as of 2026-11-09 | The schema does not record the fields of every operation | #656, #657 |
| Figure reading, Stage 1f, following the text provider (`VISION_PROVIDER=auto`) | **yes**: `pipeline/stage1f_figures.py`, `pipeline/vlm.py`, `pipeline/orchestrator.py`. PDF uploads and URL captures with a PDF archive, at most 40 figures by default (`FIGURES_MAX_READ`) | **partly** (2026-11-15): on the 1.0 candidate with `VISION_PROVIDER` unset (`auto`), vLLM passed the image probe, and one URL capture read 3 of 3 figures ([qualification](releases/1.0-qualification.md#figure-reading-with-the-default-provider)). The runs of 2026-11-09 set `VISION_PROVIDER=none`. Tests: `tests/test_stage1f_figures.py`, `tests/test_vlm.py` | With the shipped `STIX_TLP=amber`, the default external `anthropic` provider is refused for unmarked reports. The separate vLLM measurement used `VISION_PROVIDER=vllm`. The `auto` run covered one report with figures and did not exercise a model without image input (the tests cover the skip) | #709 |
| Vision providers named in `VISION_PROVIDER` (`anthropic`, `ollama`, `mistral`, `vllm`) | **yes**: `pipeline/vlm.py` | **partly**: `vllm` was used in the measurement and in the real use of the 1.0 candidate ([qualification](releases/1.0-qualification.md#the-qualified-configuration-measured)). The other providers have fake-client tests only (`tests/test_vlm.py`) | `mistral` needs `VISION_MODEL`, since no vision model name was verified ([.env.example](../.env.example)). Figures go to the provider named here, which can differ from the text's | #709 |
| Default LLM provider, `anthropic` (`LLM_PROVIDER=anthropic`, `ANTHROPIC_MODEL=claude-sonnet-5-5`) | **yes**: `pipeline/stage3_llm.py`; `tests/test_stage3_calls.py` and `tests/test_stage3_providers.py` with a fake client | **no**: no recorded Anthropic qualification run. Under [ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md), `scripts/measure_default_provider.py` passed gate `default_provider_measured` with [vLLM on the 1.0 candidate](releases/1.0-qualification.md#the-qualified-configuration-measured) | The external provider can run only on CLEAR or GREEN reports. Unmarked reports take the shipped `STIX_TLP=amber` unless configured otherwise. No seed reaches it, so two runs can differ | #709 |
| `LLM_PROVIDER=vllm` with a local server of `mistral-5-nano` | **yes**: `pipeline/stage3_llm.py`, `pipeline/vlm.py` | **yes** (2026-12-29): the configuration of [ADR-0159](adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md), [measured](eval/mistral-5-nano-2026-12.md) on AnnoCTR test (34 documents, one run) and on the 8 in-house reports with figures on (two runs). No report failed. One run of the tutorial's report ([example](tutorial/example-llm.md)) | One server on the local network. No release candidate was run with it yet, nor the model journey and the real use that the former model had. CyNER was on in the measured runs. An answer can reach the output ceiling | #944 |
| vLLM serving `Inferact/Qwen3.8-27B-NVFP4` | **yes**: `pipeline/stage3_llm.py`, `pipeline/vlm.py` | **yes** for 1.0 (2026-11-14 to 2026-11-15): the configuration of [ADR-0100](adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md) was [measured on the 1.0 candidate](releases/1.0-qualification.md#the-qualified-configuration-measured) with figures on (AnnoCTR test, 34 documents, and the 8 in-house reports, two runs each, spread 0), run through the [model journey](releases/1.0-qualification.md#failure-recipe-and-model-journey) (a PDF and a URL), and [used on five real reports](releases/1.0-qualification.md#real-use-on-five-reports). Earlier runs, figures off: the [in-house measurement of 2026-11-09](eval/inhouse-bundle-2026-11.md) and the [model journey of 2026-11-09](releases/1.0-model-journey.md#runs) | Its server was decommissioned in December 2026. `VLLM_ENABLE_THINKING=false`. The measurement inherited `CVE_ENRICHMENT=1`, `LLM_PARALLELISM=1`, `VISION_CONCURRENCY=1` and `VISION_ASSUME_CAPABLE=1`, outside ADR-0100's table. `WORKER_JOB_TIMEOUT=3600` is part of the configuration: a PDF with 21 figures exceeded the default 1800 s | #709 |
| Other LLM providers: `gemini`, `mistral`, `lmstudio`, `ollama`, vLLM with another model | **yes**, wired: `pipeline/stage3_llm.py`, `pipeline/vlm.py` | **no**: no recorded run. Fake-client tests: `tests/test_local_llm_providers.py`, `tests/test_stage3_providers.py` | Experimental: can change or go in a minor release ([ROADMAP](../ROADMAP.md#after-10)) | — |
| Named entities: malware, threat actors, tools, campaigns, places, sectors (Stages 2b, 2d, 2e) | **yes**: `pipeline/stage2b_gazetteer.py`, `pipeline/stage2d_cyner.py`, `pipeline/stage2e_gliner.py` | **partly**: the in-house runs of 2026-11-09 were made before Stage 2e was repaired. Its stage records in the [model journey of the same day](releases/1.0-model-journey.md#runs) show 0 rows, and [ADR-0098](adr/0098-stage-2e-asks-its-model.md) repaired it on 2026-11-11. The in-house entity figures do not describe the repaired stage. AnnoCTR test, malware precision and recall 0.194 and 0.873 ([2026-10-19](eval/ner-malware-2026-10.md)) | English models only. Precision is low on AnnoCTR (threat actors 0.259, malware 0.194). CyNER is off by default ([ADR-0099](adr/0099-cyner-off-by-default.md)) | — |
| ATT&CK techniques (Stages 2c, 3f) | **yes**: `pipeline/stage2c_ttp_semantic.py`, `pipeline/stage3f_ttp_select.py` | **yes**: AnnoCTR test, parent level, F1 0.690 ([2026-10-11](eval/baseline-2026-10.md)); in-house, F1 0.617 ([2026-11-09](eval/inhouse-bundle-2026-11.md)) | The candidate corpus covers Enterprise, Mobile and ICS since issue #979; before it, Enterprise only, so none of the 21 Mobile techniques of the in-house gold could be retrieved. Retrieval only, no LLM (2026-11-24): 14 of the 21 are now among the candidates, and Enterprise goes from 235 to 231 of 261 (`TTP_RETRIEVAL_DOMAINS=auto`); the selection's F1 is not re-measured. A selection answer can be cut at the output-token ceiling (1 of 16 in the PDF run of 2026-11-09). ATT&CK 19.2 by default, 20.0 with `ATTACK_RELEASE` | — |
| IoC extraction | **yes**: `pipeline/stage2_extraction.py`; defanged values are refanged | **partly**: 1.0 candidate, precision 0.390, recall 0.667, F1 0.492 on eight [in-house bundles](releases/1.0-qualification.md#the-qualified-configuration-measured) (2026-11-15) | AnnoCTR does not annotate IoCs. A value the report names without accusing it ships without an Indicator ([stix-output.md](stix-output.md)) | — |
| Relationships (Stages 3, 3d, 3doc, 4b) | **yes**: `pipeline/stage3_llm.py`, `pipeline/stage3d_verify.py`, `pipeline/stage4b_graph_completion.py` | **partly**: 1.0 candidate, precision 0.057, recall 0.400, F1 0.100 on eight [in-house bundles](releases/1.0-qualification.md#the-qualified-configuration-measured) (2026-11-15) | Needs an LLM (Stage 3). No precision threshold blocks a release | — |
| Import of PDF, DOCX, PPTX, XLSX, CSV, HTML, TXT, Markdown and pasted text | **yes**: Stage 1, `pipeline/stage1_ingestion.py`; 50 MB per file, 20 to 2,000,000 characters pasted; PPTX/XLSX/CSV since #1025 (ADR-0113), not yet measured on a gold set | **partly**: the 8 in-house reports are read from their source files, and a PDF went through the whole pipeline on [2026-11-09](releases/1.0-model-journey.md#runs). CI tests: `tests/test_stage1.py`, `tests/test_stage1_office.py`, `tests/test_upload_route.py`, `tests/test_upload_office.py`, `tests/test_ingest_routes.py`. Five real reports (a French scanned PDF, a non-English text PDF, two long text PDFs and a URL) went through the pipeline, review and finalize on the 1.0 candidate on 2026-11-15, each ending `for_review` in 12 to 41 minutes ([qualification](releases/1.0-qualification.md#real-use-on-five-reports), [real use](releases/1.0-real-use.md)) | Scanned pages go to OCR (below) | #711 |
| Capture of a URL | **yes**: headless Chromium through `capture-proxy`, public addresses only; `tests/test_web_capture.py` | **partly**: a captured URL went through the [model journey of 2026-11-09](releases/1.0-model-journey.md#runs): the archive was served and one request blocked. No live capture runs in CI | JavaScript off by default. Absent from an image built with `CTI_INSTALL_CAPTURE=false` | — |
| OCR of scanned PDFs (experimental) | **yes**: Tesseract, in `pipeline/stage1_ingestion.py`; `OCR_LANG` defaults to `auto` | **partly**: no fully scanned report in the in-house set. One French scanned PDF went through the real-use run of the 1.0 candidate (2026-11-15, `OCR_LANG=eng+fra+ukr+pol+rus`, [qualification](releases/1.0-qualification.md#real-use-on-five-reports)); its accuracy was not measured. The OCR test runs only where Tesseract and Poppler are installed (`tests/test_ingestion_structure.py`) | Experimental ([ROADMAP](../ROADMAP.md#after-10)) | — |
| OCR in the most spoken languages, by script (`OCR_LANG=auto`) | **yes**: the image installs the Tesseract data for 23 languages and OSD (`Dockerfile`); each scanned page is read in the languages of the script that OSD finds ([configuration.md](configuration.md#ocr)) | **no**: no scanned report was read with `OCR_LANG=auto` in a recorded run (the French one of the row above named its languages); the pages measured are rendered test pages (English, French, Russian, Chinese, Arabic). Tests: `tests/test_stage1_ocr_languages.py` | A page whose script OSD does not find, or finds with low confidence, is read in the Latin set. A language without installed data is left out with a warning | — |
| Reports in languages other than English (experimental) | **partly**: ingestion can read non-English text; the language is detected locally at each analysis, recorded in the stage report (`language`, or `mixed` or `unknown`) and a warning on the review page says that the extraction is qualified for English only, without stopping it (#685); the named-entity models are English (spaCy `en_core_web_lg`, else `en_core_web_sm`) | **no**: the [1.0 real-use run](releases/1.0-qualification.md#real-use-on-five-reports) covered a French scanned PDF and a non-English text PDF but did not score their extraction accuracy | Experimental; no French report in either gold set | — |
| Review and finalize, web interface and API | **yes**: the review routes of `api/routes/` and the review page (`frontend/src/pages/Review.tsx`). [#738](https://github.com/Stixaly/CTIParsor/pull/738) reconciles failed writes with server decisions ([#706](https://github.com/Stixaly/CTIParsor/issues/706), closed); [#755](https://github.com/Stixaly/CTIParsor/pull/755) and [#842](https://github.com/Stixaly/CTIParsor/pull/842) cover read-only opening | **partly**: CI browser journey with `AUTH_MODE=off` ([readiness](releases/1.0-readiness.md#the-record)); the local-account browser journey checked read-only review. In the [five-report run](releases/1.0-qualification.md#real-use-on-five-reports) on 2026-11-15, the analyst's decisions survived reload and each report finalized after its last change | Readers can open review without changing the report's status; review writes require an analyst or admin. One analyst used the release candidate in real use | [#1040](https://github.com/Stixaly/CTIParsor/issues/1040) |
| Command line (`main.py`, the `cli` command of the image) | **yes**: `main.py`, `docker/entrypoint.sh` | **yes**: CI, the [`contract/cli.json`](../contract/cli.json) snapshot and `tests/test_cli_exit_codes.py` on every pull request (job `fast-tests`) | Its messages are in French and are not a stable output. Two outputs of a batch can collide (#722) | #722 |
| Enrichment of an existing STIX 2.1 bundle (ADR-0090, `STIX_ENRICHMENT_ENABLED`) | **yes**: `pipeline/baseline_stix.py`, on by default | **yes**: 7 real reports on 2026-10-25: 179 of 601 candidate entries removed, 175 recovered, 0 duplicate rows on the ablation ([TESTING.md](../TESTING.md)) | STIX 2.1 only (2.0 is refused). OpenCTI- and MISP-shaped baselines are checked on repository fixtures, not on live exports | #708 |
| STIX 2.1 export and identity rules (Stage 5) | **yes**: `pipeline/stage5_validation.py` | **yes**: seven reference bundles in CI (`tests/test_stage4_reference.py`, [`contract/stix.json`](../contract/stix.json)); the two bundles of the [model journey of 2026-11-09](releases/1.0-model-journey.md#runs) validated | `unverified` when the JSON schemas are missing. The contract records `x_ctiparsor_enrichment` by its JSON type (`object`), from the `opencti_enriched` scenario; the keys inside it, and the ids of the objects an enriched bundle keeps from its baseline, are not recorded ([contracts.md](contracts.md)) | #657 |
| Import into OpenCTI 7.261224.0 | **yes**: `scripts/opencti_import_bundle.py`, `scripts/check_opencti_candidate.sh` | **yes**: on main at 0e61175 by digest, 98 of 98 expectations, on 2026-12-28 ([OpenCTI compatibility](#opencti-compatibility)). On 7.261215.0, the version qualified before, on main at 3228e8f: 87 of 87 expectations and one WARN (APT29 under two types), on 2026-12-19; the same result on 7.261210.0, on main at 029dbe2 (2026-12-15). On 7.260930.0, the version qualified for 1.0: on the 1.0 candidate by digest, 83 of 83 expectations and one WARN (APT29 under two types), and the five real-use bundles imported into throwaway instances: 4,492 objects sent, 4,492 found, 0 refused, 0 added by the second import, 148 checks passed and 2 failed, a defect of the check script since fixed (2026-11-14 and 2026-11-15, [qualification](releases/1.0-qualification.md#install-upgrade-restore-and-opencti)). Earlier: 83 of 83 and one WARN on 2026-11-01 at 4df5cbd ([readiness](releases/1.0-readiness.md), gate `opencti`) | Other OpenCTI versions are not tested. OpenCTI drops the bundle's `x_` properties | #708 |
| TAXII 2.1 client push (`POST /api/jobs/{job_id}/push/taxii`, `main.py --push-taxii`) | **yes** ([ADR-0137](adr/0137-taxii-21-push-client.md)): `api/taxii_client.py`, `api/routes/export.py`, `main.py`, `fuzz/fuzz_taxii_response.py` | **partly** (2026-12-22): unit/API/CLI tests (`tests/test_taxii_client.py`, `tests/test_taxii_api_and_cli.py`) plus live interop on 2026-12-22 ([ADR-0145](adr/0145-taxii-interop-qualification.md), `tests/test_issue_1044.py`): medallion `ocddev/cti-taxii-server@sha256:d87ce479…843fc8` (push + read-back comparison + no duplicate on identical re-push + `modified` replaces, all pass) and OpenCTI `7.261215.0` `opencti/platform@sha256:83ffb14f…51279` TAXII 2.1 endpoint (push on an ingestion collection, status polls to `complete`, 0 failures, indicator verified via GraphQL). Repeated on 2026-12-27 on `main` (`cefd60fe`), all pass. Not yet repeated on a release image | Push-only via `TAXII_*` env vars (no `export_destinations`/`export_jobs` ledger); requires `bundle_validation == "validated"`; fail-closed `TAXII_MAX_TLP=GREEN`; TAXII 2.1 server, pull/polling, and channels (#701) are out of scope | #701 (server/pull); repeat the live run on a release candidate |
| Import into MISP | **no**: no connector | **no**: no import test | A target after 1.0 (ADR-0094, decision 14). A MISP-shaped STIX 2.1 bundle is accepted as an enrichment baseline | — |
| Install with Docker Compose | **yes**: `compose.yaml`, `setup.sh` | **partly**: on 2026-11-14, a clean install of 0.8.0 as the README writes it, upgraded to the 1.0 candidate, with a restore into an empty project; every step passed, on WSL2 ([qualification](releases/1.0-qualification.md#install-upgrade-restore-and-opencti)). Not run on a blank machine or on arm64 | Linux x86-64 or WSL2, CPU only. The only supported install | #711 |
| Upgrade from the previous release | **yes**: versioned migrations in `api/migrations/` ([ADR-0077](adr/0077-versioned-database-migrations.md)) | **yes**: CI, `scripts/check_migration_from.py`, on every push; 0.8.0 upgraded to the 1.0 candidate on 2026-11-14 as docs/upgrading.md writes it (123 s), with a report on the candidate afterwards ([qualification](releases/1.0-qualification.md#install-upgrade-restore-and-opencti)). Earlier: 0.2.0 upgraded on 2026-11-01 ([readiness](releases/1.0-readiness.md), gate `upgrade`) | No downgrade. A PostgreSQL major needs `make db-upgrade` | #711 |
| Backup and restore | **yes**: the commands of [docker.md](docker.md#data-and-backups); `scripts/check_backup_restore.py` | **yes**: CI restores a seeded database with the documented flags; on the 1.0 candidate (2026-11-14), the backup of the 0.8.0 install restored into an empty project in 6.5 s with the report as it was backed up, and the restore drill passed 5 of 5 checks ([qualification](releases/1.0-qualification.md#install-upgrade-restore-and-opencti)). Earlier: 0.2.0's backup restored on 2026-11-01 ([readiness](releases/1.0-readiness.md), gate `restore`), and the restore drill of 2026-11-09 on 5aa3e32 ([failure recipe](releases/1.0-failure-recipe.md#run-of-2026-11-09-on-5aa3e32)) | Not across PostgreSQL majors. `cti-cache` and `.env` are not in the backup. A backup taken while `app` or `worker` run is not covered | #711 |
| Air-gapped install (experimental; `scripts/package_offline_docker.sh`, `setup.sh --offline`) | **yes**: `scripts/package_offline_docker.sh`, `setup.sh --offline` | **partly**: CI checks that the bundle's images come back from `docker save` and `docker load` (`scripts/check_offline_images.sh`). No install on an air-gapped host is recorded | No commitment in 1.0 | — |
| Queue, worker status and safe defaults (`WORKER_MAX_CONCURRENT=1`, ADR-0094 item 7) | **yes**: the `worker_heartbeats` table and `GET /api/queue/status` ([#229](https://github.com/Stixaly/CTIParsor/pull/229), [#243](https://github.com/Stixaly/CTIParsor/pull/243)) | **yes**: CI, `tests/test_queue_status_api.py` and `tests/test_job_queue.py`; the worker-killed case of the [failure recipe](releases/1.0-qualification.md#failure-recipe-and-model-journey) on the 1.0 candidate (2026-11-14, 7 of 7 checks), and the [2026-11-13 run](releases/1.0-failure-recipe.md#run-of-2026-11-13-on-3c4fd6c-ops-qualification-710); the two-worker burst of 2026-11-13 had two reports processing at once (peak processing 2) | A crashed worker is listed as it was until its lease expires (180 s). A worker older than the heartbeat table is listed only while it holds a report | #710 |
| Detection rules quoted in a report (YARA, Sigma, Suricata, Snort) | **yes**: `pipeline/detection/` | **partly**: CI tests (`tests/test_yara_check.py`, `tests/test_pattern_check.py`). No run on a candidate | A rule ships `unverified` when its parser is missing | — |
| Detection coverage from rule corpora (matrix, proposals, ZIP export) | **yes**: `pipeline/detection/`, `tests/test_detection_coverage.py` | **partly**: CI tests. The store of 85,639 rules in 12 corpora was built and sized on 2026-11-08 ([readiness](releases/1.0-readiness.md)) | No Snort corpus. The corpora come from third-party repositories, each under its own licence | — |
| Shared service for one team: several analysts on one install (ADR-0097) | **yes**, opt-in: `api/auth/`, `api/audit.py`, `pipeline/egress.py`, and the rows for accounts, OIDC, audit, egress, metrics and backups above | **partly** (2026-12-17): on product commit `7de4ef2f`, after 1.0.0, two analysts and a reader worked at once on a synthetic report, as test accounts, in the API tests and the browser journey ([multi-analyst qualification](releases/multi-analyst-qualification.md)). **no** real use by several people is recorded: the [1.0 real-use run](releases/1.0-qualification.md#real-use-on-five-reports) used one analyst on five reports (2026-11-15) | Authentication off by default. One host, one database, no failover. Every user sees every report | [#1040](https://github.com/Stixaly/CTIParsor/issues/1040) |
| Isolation between teams (multi-tenancy), SAML | **no** | **no** | Not supported in 1.0. After 1.0, and not scheduled ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md), *Not covered*; [ROADMAP](../ROADMAP.md#after-10)) | — |
| GPU, host install, a Python package | **no** | **no** | Not supported in 1.0 ([support policy](#capability-matrix)) | — |

## OpenCTI compatibility

The import of the exported STIX 2.1 bundle into OpenCTI is qualified per
OpenCTI version, not once for all: each row below is one run of
`scripts/check_opencti_candidate.sh` (TESTING.md, *OpenCTI import (A4)*)
against the published image of a commit. The rows come from the weekly
[OpenCTI qualification workflow](../.github/workflows/opencti-qualification.yml)
(scope `qualified`: the version `docker/opencti-test/compose.yaml` pins by
digest; scope `latest <tag>`: the latest published `opencti/platform` tag) —
its `compat-row.md` artifact, pasted here by the maintainer — or from a
documented local run. Which version is qualified, and when the previous one
stops being: [releasing.md](releasing.md#opencti-qualification).

The [1.0.0 candidate run](releases/1.0-qualification.md#install-upgrade-restore-and-opencti)
passed on OpenCTI 7.260930.0, the qualified version until 2026-12-15. The December
rows below record later runs on `main`; they do not establish compatibility of
the 1.0.0 image with 7.261210.0, 7.261215.0 or 7.261224.0.

| Date (UTC) | Scope | OpenCTI (platform image = digest) | CTIParsor image (commit) | Result | Run |
|---|---|---|---|---|---|
| 2026-12-14 | qualified | 7.260930.0 (`opencti/platform:7.260930.0@sha256:f0b54e06dea96560d8c8da6f5f8739d90e1d964ff7be0b0265bd039815c241d2` = `opencti/platform@sha256:f0b54e06dea96560d8c8da6f5f8739d90e1d964ff7be0b0265bd039815c241d2`) | `ghcr.io/stixaly/ctiparsor@sha256:f09f8d6ede7507962210f13611d30cbe3291c9d831ab7cb0deb791cd3841c250` (`5a7954a`) | PASS, 87 of 87 expectations, 1 WARN | local run 2026-12-14, `output/opencti-qualification/local-20261214` |
| 2026-12-15 | qualified | 7.261210.0 (`opencti/platform:7.261210.0@sha256:8a7d36147592ce22a6c4e517aa5cfdde409bcafc44d349b9c64c8e9b79e232c5` = `opencti/platform@sha256:8a7d36147592ce22a6c4e517aa5cfdde409bcafc44d349b9c64c8e9b79e232c5`) | `ghcr.io/stixaly/ctiparsor@sha256:e8e733c8c6e25a685114c59578e66da76f7bb237f2751f3937f7d7508b8759a4` (`029dbe2`) | PASS, 87 of 87 expectations, 1 WARN | local run 2026-12-15, `output/opencti-qualification/local-20261215` |
| 2026-12-19 | qualified | 7.261215.0 (`opencti/platform:7.261215.0@sha256:83ffb14f5485c903c60868ad531d3360789627f86b833a6613fe2abd74a51279` = `opencti/platform@sha256:83ffb14f5485c903c60868ad531d3360789627f86b833a6613fe2abd74a51279`) | `ghcr.io/stixaly/ctiparsor@sha256:6bd4507d32bb27fcfaeceb708bf530a9c868f974ca45d4a9008e095e42f2bd9c` (`3228e8f`) | PASS, 87 of 87 expectations, 1 WARN | local run 2026-12-19, `output/opencti-qualification/local-20261220` |
| 2026-12-28 | `qualified` | `7.261224.0` (`opencti/platform:7.261224.0@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1` = `opencti/platform@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1`) | `ghcr.io/stixaly/ctiparsor@sha256:2f2792e9eb102f77ef41cfbad75a27079888616d82210252488e1ca8311b1e45` (`0e61175`) | PASS, 98 of 98 expectations | local run 2026-12-28, `output/opencti-qualification/local-20261228` |
| 2026-12-30 | `qualified` | `7.261224.0` (`opencti/platform:7.261224.0@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1` = `opencti/platform@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1`) | `ghcr.io/stixaly/ctiparsor@sha256:610f47c7b7867c7eb99a17b835446715bbf6a0b20c33edd938a0319662d39858` (`cc65127`, the 1.2.0 candidate) | PASS, 98 of 98 expectations | local run 2026-12-30, report on [#1871](https://github.com/Stixaly/CTIParsor/pull/1871) |
| 2026-12-30 | `qualified` | `7.261224.0` (`opencti/platform:7.261224.0@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1` = `opencti/platform@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1`) | `ghcr.io/stixaly/ctiparsor@sha256:7133ea76dca5a2c130da9f8b76e9a94d8e7c6c0047042ad6553ed6610ec388ba` (`3aa3c51`, the 1.2.1 candidate) | PASS, 98 of 98 expectations | local run 2026-12-30, report on [#1888](https://github.com/Stixaly/CTIParsor/pull/1888) |
| 2026-12-31 | `qualified` | `7.261224.0` (`opencti/platform:7.261224.0@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1` = `opencti/platform@sha256:e362ddfff2b0d24fa4b7a699627f2b07ffca54d5937f9d151fa537e395a15dd1`) | `ghcr.io/stixaly/ctiparsor@sha256:a5100898e4bb286c4bf2d374a87c59197984b320bb98148ca03bf1e43651d28b` (`fb20b0c`, the 1.2.2 candidate) | PASS, 98 of 98 expectations | local run 2026-12-31, report on [#1899](https://github.com/Stixaly/CTIParsor/pull/1899) |

## Quality: what is measured and published

**Each release publishes:**

- the extraction measured on the bundle the release exports, per layer (IoCs,
  entities, techniques, relationships) and per document;
- the denominators: the reports scored, the gold items per layer, and each
  report or layer not scored, with the reason;
- the configuration: commit, image digest, LLM provider and model, sampling
  (`LLM_TEMPERATURE`, `LLM_SEED`), ATT&CK release;
- the comparison with the previous release, on the same data and the same
  configuration. A regression is explained in the release notes.

No precision threshold blocks a release. The measurement is published as it
comes out.

**The data.** Two gold sets ([ADR-0060](adr/0060-evaluation-protocol.md),
[eval/README.md](eval/README.md)):

- AnnoCTR, public: 120 reports with the cyber layer (70 train, 16 dev,
  34 test), read as clean text. It annotates techniques and named entities.
  The test split is read once per decision.
- The in-house set: reports read from their original file. On 2026-11-07,
  8 reports are in `data/eval/inhouse/` (git-ignored), all `status: gold`,
  each with the 4 layers declared: 249 IoCs, 258 entities, 282 techniques,
  320 relations, 36 negative cases, plus 15 `observables`
  ([inhouse-set.md](eval/inhouse-set.md)). On 2026-10-31 there were 9, all
  `pre-annotation`. The ninth, the negative case on example domains, was
  removed by the maintainer on 2026-11-07: no report now measures a text
  filled with examples that are not IoCs.

**How the in-house gold was made.** ChatGPT (GPT-6) annotated; Claude reread
each report against its source file and completed the missing layers; the
maintainer arbitrated 40 disputed points. The undisputed elements were not
reread one by one by a person. It is AI-assisted annotation arbitrated by one
maintainer, not a human-reviewed one. ATT&CK Mobile techniques are included
(21). The in-house figures were measured before issue #979, when the candidate
retrieval of Stage 2c covered Enterprise only: technique recall on this set is
lower for that reason.

**What the in-house annotation covers.** Every layer of `LAYERS` in
`evaluation/inhouse.py` (`iocs`, `entities`, `techniques`, `relations`), on
every report, each declared in the `layers` field of its `gold.json`. Negative
cases are annotated as [annotation-guide.md](eval/annotation-guide.md) §6 asks,
and scored wherever a report has them. The limits, published with every
figure: 8 reports, AI-assisted annotation arbitrated by one maintainer, a
pilot. Eight reports do not detect a small difference between two releases,
so the results are given per document as well as in aggregate.

**1.0.0 measurement.** The [qualification dossier](releases/1.0-qualification.md#the-qualified-configuration-measured)
records the figures-on measurement on `ee7847f`, including per-layer scores,
the repeat-run spread and the comparison with 0.6.0. That comparison is an
exception to the rule above: 0.6.0 was the previous published measurement, not
the previous release (0.8.0), and it read no figures, so the differences do not
separate the figures' share from the code's.

**Earlier figures-off baseline.** The exported bundle was measured on the
in-house set on 2026-11-09
([inhouse-bundle-2026-11.md](eval/inhouse-bundle-2026-11.md)): 0.6.0 and the
pre-release development build (`fe0b0f3`), vLLM serving `Inferact/Qwen3.8-27B-NVFP4`,
`LLM_TEMPERATURE=0 LLM_SEED=13`, Stages 3d, 3f and the document-level relations
on for both, figures off. The two builds exported the same bundles, so every
figure is the same for both:

| Measure, in-house set, exported bundle (8 reports) | Precision / recall / F1 | Gold |
|---|---|---|
| IoCs | 0.492 / 0.630 / 0.553 | 249 |
| Entities: threat actors | 0.274 / 0.870 / 0.417 | 23 |
| Entities: malware | 0.231 / 0.923 / 0.370 | 104 |
| Entities: tools | 0.663 / 0.529 / 0.589 | 119 |
| Entities: campaigns | 0.000 / 0.000 / 0.000 | 12 |
| Techniques | 0.598 / 0.638 / 0.617 | 229 |
| Relations | 0.063 / 0.428 / 0.110 | 320 |

The page gives the counts, the 17 of 36 negative cases violated, and each
report. Not measured there: figure reading (`VISION_PROVIDER=none` in both
runs), the `anthropic` provider (not qualified, ADR-0100), and the
commits after `fe0b0f3`.

The AnnoCTR figures below describe Stages 1 to 3, not the bundle: the AnnoCTR
runner turns off Stages 1f, 4 and 5 (`evaluation/__main__.py`). They are at the
commit their page names, with the same vLLM server:

| Measure, AnnoCTR test split | Value | Date | Page |
|---|---|---|---|
| Techniques, parent level: precision / recall / F1 | 0.679 / 0.702 / 0.690 (34 reports, 332 gold parents) | 2026-10-11 | [baseline-2026-10.md](eval/baseline-2026-10.md) |
| Malware: precision / recall | 0.194 / 0.873 | 2026-10-19 | [ner-malware-2026-10.md](eval/ner-malware-2026-10.md) (baseline run) |
| Threat actors: precision / recall | 0.259 / 0.967 | 2026-10-19 | same |
| Locations: precision / recall | 0.505 / 0.545 | 2026-10-19 | same |

AnnoCTR does not annotate IoCs or relationships; those layers are measured on
the in-house set.

The in-house score of Stages 1 to 3 (`inhouse-score` without `--from bundle`)
counts only the entity types the report's gold contains
(`evaluation/inhouse.py`). The bundle score counts them all: a report with no
malware in its gold still has its exported malware counted as false positives.

## Release blockers

Any one of these, while open, blocks a release, 1.0 and every one after it:

1. **Data loss:** an upgrade, a restore or a normal operation loses a report,
   a baseline or a bundle.
2. **A lost review decision:** an analyst's accept or reject does not reach the
   stored rows or the next bundle.
3. **An invalid export presented as validated:** a bundle Stage 5 refused is
   served, or reported as `validated`.
4. **An unusable essential journey:** import, review or export cannot be
   completed.

Other defects are fixed in the order the maintainer chooses. They do not hold
a release.

For 1.0.0, the frozen candidate was used on five reports outside the evaluation
corpora, through export and OpenCTI import. The
[real-use record](releases/1.0-qualification.md#real-use-on-five-reports)
records the incident and its classification as non-blocking. The
[readiness record](releases/1.0-readiness.md#the-record) gives the release decision.

## Maintenance of 1.x

- **Only the latest minor version gets fixes.** A fix lands on `main` and ships
  in the next release. An earlier 1.x is not patched.
- **No double maintenance.** No fix is backported to an older minor version,
  to 0.x, or, once 2.0 exists, to 1.x.
- **No support duration** is promised.
- **To get a fix, upgrade to the latest release.** The data promise is checked
  for the step from the previous release. An older install goes through the
  same migration history, but only that last step is checked.
- **Security:** [SECURITY.md](../SECURITY.md#supported-versions) supports the
  latest release only, and says how a vulnerability is handled.

## How to report a problem

- **A vulnerability:** privately, as
  [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) describes. Never in
  a public issue.
- **Anything else:** a [GitHub issue](https://github.com/Stixaly/CTIParsor/issues).
  Give:
  - the version: the image tag or digest, or `info.version` in
    `/openapi.json`;
  - what you ran, what you expected and what happened;
  - the job's stage report, or the bundle, if the report itself can be shared;
  - whether it hits one of the [release blockers](#release-blockers).
