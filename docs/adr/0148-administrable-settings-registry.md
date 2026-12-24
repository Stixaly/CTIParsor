# ADR-0148: administrable settings — a closed registry, revisions, and the revision a job is submitted under

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #1447)
**Date:** 2026-12-23
**Deciders:** maintainer
**Relates to:** ADR-0053 (PostgreSQL only), ADR-0077 (expand-then-contract migrations), ADR-0086 (bundle build
record), ADR-0090 (STIX enrichment), ADR-0112 (local LLM diagnostics), #690 (rerun overrides), #1246 (numeric
bounds of the environment)

## Context

The administration screens (`/settings`, `/install`) need one configuration shared by the API and the workers.
Until now every LLM knob is read from the environment of the process that reads it, once, at import or at each
call. An administrator who wants a different temperature has to edit `.env` and restart everything, and a running
analysis cannot be told apart from one started before the change. A rerun can override a handful of knobs (#690),
but only for its own run, and only through the validation of `api/run_config_overrides.py`.

This ADR fixes the first slice: which settings can be changed from the screens, how a change is stored, and how a
job keeps the values it was submitted with. Writing a revision from the screens is #1448; the connectivity checks
are #1442 to #1445; the provider and model choice is #1450.

## Decision

### 1. A closed registry (`api/admin_settings.py`, `REGISTRY`)

A closed tuple of `SettingSpec` (key, kind `int|float|bool`, default, unit, group, providers, description). The
first slice holds ten settings, all LLM sampling, limits, budgets and output switches:

`LLM_TEMPERATURE`, `LLM_SEED`, `LLM_TIMEOUT`, `LLM_PARALLELISM`, `LLM_MAX_OUTPUT_TOKENS`, `LLM_MAX_PROMPT_LENGTH`,
`LLM_DOC_MAX_PROMPT_LENGTH`, `LLM_MAX_RESPONSE_LENGTH`, `LLM_JSON_SCHEMA`, `VLLM_ENABLE_THINKING`.

- **Bounds are never copied.** A numeric setting's range is `pipeline.env_flags.ENV_NUMBER_BOUNDS` (#1246): the
  same table the code applies when it reads the variable and the rerun validation applies to a request.
- **Defaults are the ones the code reads.** `LLM_TEMPERATURE` and `LLM_SEED` default to `None`: unset, they are
  not sent. A test reads every `env_*` reader and `os.getenv` of the source and compares its default with the
  registry's.
- **The import refuses a registry that breaks its rules:** a key must be an `env` entry of `contract/config.json`
  (`contract_env_names()`), must not match the credential, address, path, command and role words of
  `api/run_config_overrides.py`, and must not match `AUTH`, `AUTHENTICATION`, `TLP`, `PAP`, `HOSTS`, `SECURITY`,
  `EGRESS`. A numeric key needs an `ENV_NUMBER_BOUNDS` entry whose `integer` flag matches the kind.
- **Excluded on purpose:** secrets, authentication, network and hosts, paths and files, the markings (TLP, PAP),
  security ceilings, the provider and model names (added by ADR-0152, #1450), and the vision settings (#1452).

### 2. Revisions are complete and append-only (PostgreSQL, migration v0035)

`admin_setting_revisions(revision IDENTITY, values_json, author_id, reason, created_at)` holds one row per
revision. A revision is the COMPLETE set of overrides; `{}` is a revision that means the deployment's own values.
A trigger refuses every `UPDATE` and `DELETE`. The active revision is the highest number.

- **No revision** means the deployment's values, read from the environment exactly as before. Nothing changes for
  a deployment that never writes one.
- **Writing** (`store_revision`) validates the whole set first and writes nothing on refusal. The validation
  answers per field (`SettingsRejected.errors`). The write runs in one transaction under the advisory lock
  `(1447, 1)` and checks that the active revision is the one the writer read (`SettingsConflict` otherwise), so
  two writers on the same revision cannot both succeed.
- **Values** are stored as canonical text (`"200"`, `"0.3"`, `"true"`), the form the environment uses.

### 3. A job takes the revision active at its submission

`jobs.settings_revision` and `jobs.settings_json` are written in the job's own `INSERT`, in the same transaction, by
`start_job` (upload, ingest) and by `rerun` (the child takes the revision active when the rerun is asked for, not
the parent's). Both are NULL when no revision exists. A later change never reaches a job that already exists.

### 4. The worker applies the job's values to its own environment only

`apply_job_settings(job_id)` reads the job's row, validates the values again, and sets `os.environ` of the isolated
worker subprocess. The parent process is never touched. The subprocess is started on `api.job_process.run_job`, which
applies the job's settings and then the rerun's overrides (`apply_run_overrides`, moved to
`api/run_config_overrides.py`) **before** it imports `api.worker` and calls its `_subprocess_entry`. The order
matters: `api.worker` imports `pipeline.stage3_llm`, which reads `LLM_TIMEOUT` and the four length ceilings into
constants at import. `api/job_process.py` imports neither `api.worker` nor any `pipeline.stage*` module at its
top level. An error found by `run_job` is kept and raised by `_run_pipeline`, as the job's failure: the constants are
frozen by then, so a second try that passed would record a revision the run did not use. `run_job` logs the
error type only, never its text.
A rerun's `run_config_overrides` win over the revision in both places. A corrupt row (not JSON, not an
object, out of range, a key the registry does not know, or a revision and values that are not both set) raises
`SettingsRejected` before any variable is set; the job fails. A resumed job reads the same row, so it gets the
same revision and the same Stage 3 fingerprint (`stage3_settings` records `sampling`, which holds the temperature).

### 5. Recording and the read-only route

`build_run_config` and `build_record` record `settings_revision` when the process applied one; the key is absent
otherwise. `GET /api/settings/llm` (administrators) returns the active revision and, for each setting, the value a
new analysis would use, its source (`revision`, `deployment` or `default`), the value of the deployment alone, its
bounds, its unit, and `applies: "next_analysis"`. The write (preview and save) is in [ADR-0149](0149-settings-preview-and-write.md).

## Consequences

- **Constants read at import.** `pipeline.stage3_llm` reads `LLM_TIMEOUT`, `LLM_MAX_PROMPT_LENGTH`,
  `LLM_DOC_MAX_PROMPT_LENGTH`, `LLM_MAX_RESPONSE_LENGTH` and `LLM_MAX_OUTPUT_TOKENS` into module constants at
  import. A worker that imported the pipeline before applying its settings would keep the deployment's values:
  this is why the subprocess is started on `api.job_process.run_job` (section 4). Until #1447 this was not done,
  and the rerun overrides of #690 on these five names had no effect; they now act, and the revision's values
  reach these constants too. Tests start fresh interpreters to check this: the constants equal the revision,
  a rerun override wins over it, a corrupt row leaves the defaults and does not log its value, and without a
  revision the defaults apply. The settings read at call time (`LLM_TEMPERATURE`, `LLM_SEED`, `LLM_JSON_SCHEMA`,
  `VLLM_ENABLE_THINKING`) take the revision value in the same way.
- **`LLM_RETRY_MAX_DELAY` follows `LLM_TIMEOUT`.** Amended by #1451 (2026-12-23): this record first left it out of the
  registry, because the contract had no `env` entry for it. `.env.example` now names it, and it is the eleventh
  setting. Its default is computed (`SettingSpec.scales_with`), so a revision that changes `LLM_TIMEOUT` changes it too.
- **A revision cannot unset a variable.** Leaving a setting out of a revision gives the deployment's value, so a
  temperature fixed in `.env` can be replaced, not removed.
- **Bundles.** A run's bundle is unchanged when no revision exists. A revision changes what a run sends to the
  model, hence what it extracts; it is not a BUNDLE_AFFECTING change by itself, since the bundle records the
  values in the run configuration.
- **Finalize** (`build_record` in the API process) records no `settings_revision`: the API process applies none.
  The rebuilt bundle keeps the environment of the process that serves it, as before.

## Alternatives considered

- **Environment overrides per job** (rejected): the subprocess inherits the parent's environment at spawn; passing a
  whole environment would also pass secrets. The registry sends only its ten names.
- **Storing only the revision number, and reading the values from the revisions table at apply** (rejected): the
  job would then depend on a second read at each start, and a row written by anything else could not be
  checked against what was submitted. The job keeps its own values (`settings_json`), validated again at apply.
- **Editing revisions in place** (rejected): a revision that changes after a job read it makes the job's record
  wrong; the append-only trigger makes that impossible.
