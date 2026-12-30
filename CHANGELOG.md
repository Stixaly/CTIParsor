# Changelog

All notable changes to CTIParsor are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/). Versions follow
[Semantic Versioning](https://semver.org/) from 0.1.0;
a change adds its entry in `changelog.d/`, and `scripts/release.py prepare`
turns those and `[Unreleased]` into the release's section
([docs/releasing.md](docs/releasing.md)). Within a section, entries group by
theme.

## [Unreleased]

## [1.2.2] - 2026-12-30

**Read this before upgrading: a default changes.** The HTTPS proxy is now published on `127.0.0.1` only. If you enabled
the proxy by hand and open it from other machines, add `CTI_TLS_BIND=0.0.0.0`, or one address of the host, to `.env`
before you start this version. An installation made with `setup.sh --https` already has this line. A changed default
normally goes into a minor version (`docs/support-policy.md`); this one ships in a patch version, as an exception, so
that every 1.2 installation receives these fixes now.

CTIParsor 1.2.2 is a maintenance release of 1.2.1, and every 1.2 installation should take it. It holds safer defaults
for the Docker stack, provider keys in files, and a check of the downloaded NLP models. The LLM and its prompts, the
versions of the NLP models, the exported bundle and the API do not change.

**Upgrade notes.** There is no database migration. Follow
[docs/upgrading.md](docs/upgrading.md#from-one-release-to-the-next), which lists the three changed defaults of
`compose.yaml`, and take the digests of the two images, `CTI_IMAGE` and `CTI_WORKER_IMAGE`, from these notes.
Ollama no longer runs as root: its model volume is handed over at the first start, and an override that mounts another
model directory must be adapted. A Grafana of yours that read `http://app:9090` must use `http://prometheus:9090`.
An installation still on 1.1.0 reads the upgrade notes of 1.2.0 first.

### Changes

- **The Docker stack publishes and shares less by default.** The HTTPS proxy is
  published on `127.0.0.1` until `CTI_TLS_BIND` names another address: an install that
  enabled the proxy by hand and is used from other machines must add
  `CTI_TLS_BIND=0.0.0.0` to `.env` (`setup.sh --https` already writes it). Ollama runs
  as uid 1001 instead of root, and keeps its existing model volume. Prometheus answers
  to Grafana only, at `http://prometheus:9090`.
- **Provider keys can be given as files.** A file named after its variable in
  `.secrets/env/` replaces the value of `.env`, which `docker inspect` shows. An
  existing `.env` keeps working ("Keys in files" in `docs/docker.md`).
- **The default NLP models are pinned.** The bootstrap downloads them at a fixed
  revision and checks the SHA-256 of each file (`requirements/nlp-models.toml`).

## [1.2.1] - 2026-12-30

CTIParsor 1.2.1 is a maintenance release of 1.2.0, and every 1.2.0 installation should take it. It holds three fixes:
the redaction of error messages, the Content-Security-Policy of the web UI, and the time a long report takes.
The model, the prompts, the exported bundle and the API do not change.

**Upgrade notes.** There is no database migration and no new setting. Follow
[docs/upgrading.md](docs/upgrading.md#from-one-release-to-the-next) and take the digests of the two images,
`CTI_IMAGE` and `CTI_WORKER_IMAGE`, from these notes. An installation still on 1.1.0 reads the upgrade notes of
1.2.0 first.

### Fixes

- **Three bounds are tightened.** An error message is redacted the same way everywhere, also where it is cut to its
  length. Every page of the web UI carries its Content-Security-Policy. The pass that reads alias lists
  ("X (aka Y)") reads a long report once, whatever the number of lists.

## [1.2.0] - 2026-12-30

CTIParsor 1.2.0 gathers everything merged on `main` since 1.1.0 (245 pull requests). `contract/` at v1.1.0 and
at this release differ by 568 entries: 566 classed `compatible` by `scripts/contract.py`, 2 `default`, none
`breaking`; one change of object id is not seen by that comparison, see the upgrade notes. Highlights: an administrator
can preview, test, save, compare and restore the LLM settings from the Settings page (ADR-0149, ADR-0150, ADR-0152);
the qualified model is now Mistral 5 Nano on a local server (ADR-0159); exports can be signed (#692); a drop folder
can create reports (#693); webhooks announce a change of status (#684); urgent reports go first in the queue (#683);
a known group ships as an `intrusion-set`, and one report can give several campaigns (ADR-0142); an object that
comes from a review row is exported with a `confidence` (ADR-0144); a vague `related-to` waits for review (ADR-0146); an OpenCTI export can target a
draft workspace (ADR-0143) and has a PAP ceiling (#677); a third export keeps only what an analyst accepted; the
Report names its publisher, address and reliability (#978); hardened images and stricter defaults; and more than a
hundred fixes in the review page, the queue, the extraction and the exports.

**Upgrade notes.** Stop the workers and back up first: migrations v0034 to v0044 run at the first start, and 1.1.0 then refuses to start
on the database. Follow [docs/upgrading.md](docs/upgrading.md#from-one-release-to-the-next) and take the digests of
the two images, `CTI_IMAGE` and `CTI_WORKER_IMAGE`, from these notes.

**The service images are now built on your machine.** PostgreSQL, nginx, Ollama, Prometheus and Grafana get
package fixes that way, and `docker compose pull` does not fetch them: run `bash scripts/rebuild_service_images.sh`
before `docker compose up -d`. It builds an optional service only when `COMPOSE_PROFILES` in `.env` names its profile.
It needs the network; an air-gap install takes the images from its bundle.

**A group that ATT&CK knows changes type and id** (ADR-0142): it was a `threat-actor`, it is an `intrusion-set`.
A consumer that stored the former id sees a new object. OpenCTI files it with ATT&CK's own group, and does not
delete the `threat-actor` of an earlier import. A group ATT&CK does not know keeps its type and id.

**Two defaults change the exported bundle.** GLiNER also looks for infrastructure, but a `.env` made by 1.1.0
sets the former value and keeps it: write `GLINER_ENTITY_TYPES=identity,location,infrastructure` there to get the new
behaviour. The object properties drawn from a sentence (`malware_types`, `tool_types`,
`indicator_types`, `primary_motivation` and the others of ADR-0139) are no longer written, because their precision
is not published: bring one back with `OBJECT_PROPERTY_<NAME>=true`.

**A PAP:RED report no longer leaves for OpenCTI by default** (#677). The destinations already registered get the
ceiling AMBER. To let such reports through, delete the destination and register it again with `max_pap` RED.

**An undecided generic `related-to` goes back to review**, also when an earlier report is rebuilt (ADR-0146).

**Stricter settings.** An OIDC account, and its API tokens, must have signed in during the last 24 hours
(`OIDC_ROLE_MAX_AGE_HOURS`). A new password or role ends the sessions or tokens granted before.
`TAXII_TLS_VERIFY=false` needs `TAXII_CERT_SHA256` or `TAXII_ALLOW_INSECURE_TLS=1`. A name in `LLM_LOCAL_HOSTS` must
resolve to a private address. An air-gap install needs a proof of its bundle: `OFFLINE_BUNDLE_DIGEST`,
`OFFLINE_ALLOWED_SIGNERS`, or `OFFLINE_ALLOW_UNVERIFIED=1` to go without. The `proxy`
profile limits the request rate.

**Your LLM settings are kept.** The model qualified for 1.1.0 is no longer the qualified one; the settings of the
new one are in [docs/configuration.md](docs/configuration.md#qualified-for-10).

**Stored bundles are marked stale**; a finalize rebuilds them. If you build your own images from a checkout that held
nested `.env` files or `.secrets` directories, rebuild them and renew what those files contained.

**Measurement.** The in-house gold set (the 8 reports measured for 1.1.0), scored from the exported bundle against the
same annotation: 1.1.0, then 1.2.0 with seeds 13 and 14 (precision / recall / F1). IoCs 0.502 / 0.639 / 0.562, then
0.516 / 0.727 / 0.603 twice. ATT&CK techniques 0.914 / 0.557 / 0.692, then 0.861 / 0.630 / 0.727 and 0.837 / 0.672 /
0.745. Stated relationships 0.229 / 0.429 / 0.298, then 0.377 / 0.336 / 0.355 and 0.368 / 0.362 / 0.365. Threat actors
F1 0.408, then 0.447 and 0.412; malware 0.367, then 0.350 and 0.341; tools 0.576, then 0.590 and 0.549; campaigns 0,
then 0.133 and 0.118. What gets worse: fewer right relationships are found (148 of 345, then 116 and 125; the false ones
go from 499 to 192 and 215), techniques lose precision, and three malware names out of four are still not in the
annotation. The runs do not separate the release from the model: 1.1.0 ran Qwen4 35B-A3B, 1.2.0 Mistral 5 Nano.
[The measurement](docs/eval/release-1.2.0.md) gives each report, six newer files, the settings and the limits.

**Known limits.** Rebuilding a bundle gives new ids to its relationships and to its Report. OpenCTI 7.261215.0 added no
relationship when it received the rebuilt bundle, but added a second Report when the source has no publication date;
a server that knows an object only by its id keeps both copies (#1848). The check of relationships changed after the
measurement above (#1835): an ended use is now past, no longer denied, but on 376 right relationships of annotated
reports, judged by this check alone, 202 are kept as if true where 221 were (p = 0.04). The published images carry no spaCy model, as 1.1.0 did not.

- **A use that is over is no longer taken for a denial (#1835).** When a report says that a
  group stopped using a tool, or has since replaced it, the relationship ships as true and
  past, where the check of relationships marked it as denied. "May have" and "possibly" now
  give `hypothetical`, no longer `probable`. `past` is also kept when the quote places it in
  time in French ("autrefois", "jusqu'en 2022", "n'utilise plus").
- **Offline contextualized IoC feedback evaluation harness (#702).** Added
  `evaluation/ioc_contextual_feedback_eval.py`,
  `scripts/eval_ioc_contextual_feedback.py`,
  `docs/eval/ioc-contextual-feedback-702.md`, and `tests/test_issue_702.py`
  using Python stdlib only with zero network or LLM calls. Models strict
  separation across `sighting`, `analyst_judgment`, and `global_decision`
  layers, verifies deduplication, opposing-context preservation, role and
  multi-context authorization gates, expiration distinct from Indicator
  `valid_until` (#698), non-destructive reversals, ADR-0090 baseline
  immutability, and input-order invariance, while keeping automatic pipeline
  feedback disabled (`auto_pipeline_feedback_enabled=False`) and marking live
  impact metrics `not_measured`.
- **Offline multi-report CTI dossier evaluation harness (#1426).** Added the
  standalone pure-stdlib `evaluation/multi_report_dossier_eval.py` module,
  executable CLI (`scripts/eval_multi_report_dossier.py`), evaluation document
  (`docs/eval/multi-report-dossier-1426.md`), and tests
  (`tests/test_issue_1426.py`). Evaluates read-only grouping of independent,
  copied, translated, and contradictory reports across `naive_count`,
  `documentary_dedup`, and `claim_origin_grouping` modes while keeping distinct
  `event_date` and `publication_date`, per-source polarity, TLP markings, and
  lineage classes (`documented_lineage`, `probable_repost`,
  `independent_observation`, `unknown_origin`). Verifies common-name
  non-merging, zero copy/translation inflation, zero unknown-origin
  confirmations, zero co-presence relations, contradiction preservation, zero
  orphaned evidence after report removal, live TLP access/export re-checks, and
  ADR-0090 baseline immutability. No live pipeline code or defaults changed.
- **Economic LLM verification modes and unverified-claim accounting (#668).**
  Added `pipeline/verification_budget.py` (with `full` retained as the default,
  opt-in `deterministic_sample` and `impact_priority` selection modes, strict
  non-promotion of unverified claims, and explicit export dispositions), the
  synthetic offline comparison harness in `evaluation/verification_budget_eval.py`,
  the CLI script `scripts/eval_verification_budget.py`, and the offline report
  `docs/eval/economic-verification-668.md`. Stage 3 and Stage 3d runtime wiring
  are unchanged until real-LLM bundle comparisons are measured.
- **Bounded, isolated, and invalidatable LLM response cache library (#669).**
  Added `pipeline/llm_cache.py`, `scripts/inspect_llm_cache.py`, and
  `docs/eval/llm-cache-669.md` with canonical 11-field SHA-256 keys, TTL and
  byte/entry LRU quotas, targeted purge, opt-out and eval bypass, rejection of
  truncated or error responses, graceful storage error fallback, strict
  separation from resume checkpoints, and distinct cache hit, checkpoint
  restore, and live call counters. Not yet wired into `pipeline/stage3_llm.py`
  or `pipeline/orchestrator.py`.
- **GLiNER per-label calibration harness (#671).** Added the pure-stdlib
  `evaluation/gliner_calibration.py` module, CLI runner
  (`scripts/eval_gliner_calibration.py`), offline synthetic report
  (`docs/eval/gliner-calibration-671.md`), and unit tests
  (`tests/test_issue_671.py`). Mirrors `pipeline/stage2e_gliner.py` settings
  read-only (`identity,location,infrastructure` default alongside the 1.1.0
  `identity,location` reference), enforces strict one-prediction-one-mention
  matching and cross-window overlap deduplication (#1711), isolates legacy char
  vs token windowing (#1245/#1341) and `gliner_only` vs `stix_bundle` fusion
  scopes, reports before/after PR curves with explicit `no_defensible_threshold`
  handoffs to #672, and enforces ADR-0060 split discipline (refusing to fit on
  `internal`). No real GLiNER/LLM runs were executed and no pipeline defaults
  changed.
- **Indicator suppression reason evaluation harness (#673).** Added the
  standalone pure-stdlib `evaluation/indicator_suppression_reason_eval.py`
  evaluator, executable CLI (`scripts/eval_indicator_suppression_reason.py`),
  offline report documentation (`docs/eval/indicator-suppression-reason-673.md`),
  and unit/CLI tests (`tests/test_issue_673.py`). Defines seven structured
  suppression reason codes (`benign_allowlisted`, `non_representable_pattern`,
  `non_benign_suppressed`, `uncertain_role`, `technical_filter`,
  `human_refusal`, `missing_historical_provenance`), prevents non-benign and
  non-representable suppressions from claiming global benignity, flags legacy
  `no_ioc_type:*` conflations under `no_indicator="benign"`, separates
  diverging-role citations (#1400) without leaking chronology or #698 validity
  duration, checks reconstruction stability, volatile-timestamp invariance, and
  ADR-0090 baseline immutability, and audits OpenCTI `x_*` property retention
  without assuming custom fields survive import. Runs deterministically offline
  (`live_opencti_executed=false`, `real_llm_executed=false`) with no changes to
  pipeline defaults.
- **Reviewed enrichment proposals for legitimate observables (#674).** Adds
  `pipeline/benign_candidates.py` and `scripts/propose_legitimate_observables.py`
  to turn analyst refusal logs into review-only, versioned proposals with
  provenance, `never_listed` protection, multi-report corroboration, unified
  diffs, and in-memory non-regression checks, without modifying
  `pipeline/data/legitimate_observables.json` or auto-applying changes.
- **The scanner exception for diskcache is gone (#677).** It was due to expire on 2027-01-04. Version 5.6.4 is not in
  the advisory PYSEC-2026-2447. The package is still in no lock and not in the image.
- **An OpenCTI destination has a PAP ceiling (#677).** A report whose PAP is above `max_pap` is refused, for the preview,
  the direct export and the draft. Before, a PAP:RED report left without a word. The destinations already registered get
  AMBER (migration 40, applied at the next start): to let PAP:RED reports through, delete the destination and register it
  again with `max_pap` RED. The PAP is still not checked by the TAXII push.
- **Office and input format qualification harness (#678).** Added the
  standalone pure-stdlib `evaluation/office_format_qualification.py` harness,
  executable CLI (`scripts/qualify_office_formats.py`), offline documentation
  (`docs/eval/office-format-qualification-678.md`), and unit/CLI tests
  (`tests/test_issue_678.py`). Adds a weighted prioritization rubric across
  `xlsx`, `pptx`, `eml`, and `image` (recommending `xlsx` first among live
  ADR-0113 parsers and `eml` first among unimplemented formats), read-only AST
  verification of `pipeline/stage1_ingestion.py` guard constants, deterministic
  in-memory fidelity and hostile-input checks (zip bomb, path traversal, VBA
  macro refusal, XML entity blocking, nested archive depth-1 refusal, corrupt
  headers, timeout budget, non-recursive email attachments, and PNG pixel-bomb
  guards), structured loss accounting, CLI/API/UI parity matrix, and offline
  dependency inventory. No live pipeline code or defaults changed.
- **Multilingual OCR qualification model and offline harness (#679).** Added
  `pipeline/ocr_qualification.py`, `scripts/qualify_multilingual_ocr.py`,
  `docs/eval/multilingual-ocr-679.md`, and `tests/test_issue_679.py` to provide
  offline CER, WER, IoC recall, and Tesseract pack-footprint scoring,
  deterministic resolution diagnostics (missing engine, partial/complete missing
  packs, mixed-script warnings, and gated auto language fallback), and synthetic
  offline fixture provenance without modifying `OCR_LANG_DEFAULT` or running
  real scanned PDF benchmarks.
- **An urgent report can go first in the queue (#683).** A waiting report has a priority, low, normal or high, that an
  analyst sets on its dashboard card or with `PUT /api/jobs/{id}/priority`. A level is a head start of
  `QUEUE_PRIORITY_HEAD_START_MIN` minutes (240), so a flow of urgent reports never holds the others back for longer. A
  report that has started is not stopped. The change is in the audit log, and `GET /api/queue/status` and `/metrics`
  give the waits by priority. Migration v0041.
- **Webhooks: another tool hears when a report changes status (#684).** An administrator registers an address with
  `POST /api/webhooks`. Each change of status is written in the database with the change itself, so a restart loses no
  event, and the workers send it, signed, until the receiver answers. The message holds the ids of the event and of the
  report, the status and the time, and nothing of the report. A receiver on a private network has to be named in
  `WEBHOOK_PRIVATE_HOSTS`. Nothing is sent while no webhook is registered. The module of the first version, which
  nothing called, is gone. Migration v0042.
- **The language of a report is detected at each analysis (#685).** The detector existed and nothing called it. Stage 1 now
  records the language, or `mixed` or `unknown`, with its confidence, the method and the passages in another language
  (as offsets of the text). The review page shows a warning when the report is outside the qualified English, or when
  5 % of its letters or more are in another language. The analysis always runs, also when the detector fails, and
  nothing leaves the machine.
- **Offline language detection and extraction-scope warnings (#685).** Added
  `pipeline/language.py`, `evaluation/language_bench.py`,
  `scripts/benchmark_language_detection.py`, and
  `docs/eval/language-detection-685.md` to detect global and per-segment
  languages with exact source offsets, flag short or poor-OCR passages, emit
  English-only scope warnings without refusing reports or mutating text, and
  benchmark built-in backends offline while leaving STIX 2.1 bundles unchanged.
- **Service benchmark (#686).** `scripts/service_bench.py run` times job claim, finalize, bundle delivery
  and bundle rebuild on a synthetic dataset, in a scratch PostgreSQL schema that it drops afterwards, and
  `compare` judges two results of the same machine and dataset. It makes no LLM or network call, and it never
  reads `DATABASE_URL`: it needs `CTIPARSOR_BENCH_DATABASE_URL`.
- **A second rerun of a report is refused while the first is active (#690).** Two quick
  requests no longer create two identical reruns; the second answers 409.
- **An export can be signed (#692).** With a signing key configured (`EXPORT_SIGNING_KEY_FILE`), the review page offers a
  signed download: a ZIP with the STIX bundle and its Ed25519 signature, which a recipient checks with
  `scripts/verify_export_signature.py`. Without a key, nothing changes.
- **Standalone Ed25519 export signing and key lifecycle (#692).** Adds
  `pipeline/export_signing.py`, the independent CLI
  `scripts/verify_export_signature.py`, and the specification in
  `docs/eval/export-signing-692.md` for domain-separated signing of exact raw
  export bytes bound to `key_id` and `consumer_id`, with explicit key
  provisioning, encrypted private-key backups, rotation, revocation, and secret
  hygiene guards. Keys are never created implicitly, and existing API, UI, and
  export contracts are unchanged.
- **A drop folder can create reports (#693).** `python -m api.inbox`, or `compose.inbox.yaml` with Docker, imports the
  files deposited in a directory. It is off by default. A service stopped at any point neither loses a file nor
  creates a report twice.
- **Atomic drop-folder inbox and quarantine contract (#693).** Added
  `pipeline/inbox_drop.py`, `scripts/inbox_drop_worker.py`, and
  `docs/eval/inbox-drop-693.md` defining atomic-rename and `.ready` marker
  deposit protocols, multi-worker `os.replace` claiming, `fcntl.flock` SHA-256
  deduplication, crash recovery before and after enqueue, strict `.tlp` sidecar
  validation, symlink/hostile-file quarantine, and disk-full deferral.
- **Offline Indicator validity vs. revocation evaluation harness (#698).**
  Added standalone pure-stdlib evaluation module
  `evaluation/indicator_validity_revocation_eval.py`, CLI runner
  `scripts/eval_indicator_validity_revocation.py`, report
  `docs/eval/indicator-validity-revocation-698.md`, and regression tests
  `tests/test_issue_698.py` to test `off`, `baseline_preserve`, and
  `explicit_fixed_duration_by_kind` policies while verifying that expiration
  never implies revocation, TLP markings never determine duration, baseline
  temporality stays verbatim, IoC and rule indicators are reported separately,
  and no live OpenCTI behavior or default duration is claimed.
- **Read-only multi-worker model inventory and lifecycle guard (#699).** Added
  a standalone pure-stdlib module (`pipeline/worker_model_inventory.py`) and
  inspection CLI (`scripts/inspect_worker_models.py`) to report per-worker
  configured, cached, and loaded models across fresh, stale, and restarted
  workers with shared cache accounting, disk quota status, unknown-version
  warnings, and sensitive metadata stripping, separated from an admin-gated
  lifecycle guard for `reload`, `pull`, and `evict` that applies only to new
  runs without changing `api/worker.py` or HTTP routes.
- **Qualified evaluation summary policy, validator, and CLI (#700).** Adds
  `evaluation/qualified_summary.py` (stdlib-only schema `qualified-eval-summary/1`,
  ADR-0060 tier separation, explicit mock/simulated LLM rejection, secret and
  private-data leak scanner, report-link check, ATT&CK script AnnoCTR guard,
  freshness badge evaluator, and Markdown renderer),
  `scripts/publish_eval_summary.py`, documentation in
  `docs/eval/qualified-summary.md`, and tests in `tests/test_issue_700.py`.
- **Read-only TAXII 2.1 conformance prototype and study (#701).** Added the pure-stdlib
  in-memory read-only TAXII 2.1 server model and deployment assessment in
  `pipeline/taxii_readonly.py`, the CLI conformance and `api/taxii_client.py`
  interoperability checker in `scripts/check_taxii_conformance.py`, and the
  architecture study in `docs/eval/taxii-readonly-701.md`. No HTTP API routes,
  contracts, or existing push-client behavior (`#1023`) were changed.
- **An OpenCTI export checks the marking written in the bundle (#713).** Only the marking of the report was
  read. A report without one, finalized as AMBER and exported after `STIX_TLP` became GREEN, was accepted by
  a destination limited to GREEN. The export now takes the more restrictive of the two, as the TAXII push does,
  and refuses a bundle whose marking is unknown.
- **`scripts/probe_vlm_figures.py` follows the TLP rule (#713).** It sent pages of a report to a hosted model
  whatever the marking. It now takes `--tlp`, refuses when the marking (AMBER by default) forbids the provider,
  and follows no redirect.
- **A cached embedding model is loaded without a request to Hugging Face (#713).** Stage 2c contacted the hub at
  each load. A model that is not in the cache is still downloaded.
- **Grafana no longer contacts grafana.com on its own (#713).** It checked for updates, loaded a news feed, and
  downloaded plugins the dashboard does not use at each start. `compose.yaml` turns the three off.
- **Each outbound network flow is described (#713),** in `docs/network-egress.md`: who starts it, what is sent
  and to whom, the TLP rule, and what a refusal or an outage does.
- **SECURITY.md lists the OpenCTI export and the TAXII push among the outbound calls (#713).**
  Each has its trigger, its setting and its TLP rule, as do the corpora downloaded as a
  tarball.
- **Offline portable STIX 2.1 §2.9 ID profile evaluation harness (#931).** Added
  `evaluation/portable_stix_id_profile_eval.py`,
  `scripts/eval_portable_stix_id_profile.py`,
  `docs/eval/portable-stix-id-profile-931.md`, and `tests/test_issue_931.py`
  using Python stdlib only with zero network or LLM calls. Inspects
  `pipeline/stix_ids.py` read-only via AST, compares `opencti` against
  candidate `portable_uuidv5` and `portable_uuidv4` profiles, provides a
  standalone STIX 2.1 §2.9 bundle verifier (SCO-namespace misuse, cross-type
  UUID suffix sharing, format/version validity, duplicates, and validator
  `{103}` warnings), verifies determinism across re-exports, and checks
  ADR-0090 baseline ID preservation verbatim. Default `opencti` behavior
  remains unchanged.
- **A second annotation of three in-house reports, made by an AI, is compared with
  the first (#933).** They agree on most IoCs (F1 0.933) and on fewer
  relationships (F1 0.639). It is a provisional measure: the second person that
  the issue asks for is still missing. Version 3 of the annotation guide holds the
  rulings that came out of it, and those of November that it did not contain.
- **The in-house gold can say who is targeted and what the report advises (#933).** Two optional lists beside the layers:
  the organisations with their part (targeted, author, vendor, source), and the advice to defenders, aimed at a named
  threat or general. `python -m evaluation.gold_fields` checks, counts and compares them. Twelve reports have them, read by
  AI models only. No score changes.
- **The in-house gold can carry more fields, all optional (#933).** The role of an indicator or of a named entity, dates,
  the status of a relation, the sentence that gives a type, and a relation stated through "the group" or "it".
  `python -m evaluation.gold_fields` checks them, says what is left to annotate and compares two annotators. A field that
  nobody annotated has no score, never zero.
- **How to rebuild the in-house set on another machine (#933):** the fingerprint of each source, what may not be shared,
  and a check of the files.
- **`inhouse-score --from bundle` gives a score to each optional field (#933)**, under `fields`: the four words of the status
  of a relationship, its dates, and whether an IoC becomes an Indicator as its role says. Beside it, what the
  usual value alone would get. A field that nobody annotated, or that the bundle does not hold, has a null score and the reason.
- **A gold that an AI prepared is no longer called `human` by `python -m evaluation agreement` (#933)**, once it says
  `"prepared_by": "ai"`: its side reads `ai-assisted`.
- **The in-house evaluation set moves to version 3: 14 files, 10 events (#933).** Two reports in French, a scan, an
  industrial attack and a cloud report join it, under the four rules of version 3 of the guide. Scores on the set of
  2026-11-07 do not compare with scores on this one. The reports on the attacks of October 2026 in France are no longer grouped with the
  attack of December 2025 in Poland.
- **The in-house gold says how well a quote supports its ATT&CK technique (#933).** New optional field `level`: supported,
  ambiguous with the other technique, or listed only in the table of the report. The 426 techniques of the 12 distinct reports have
  it, and eleven ids were corrected. The published scores do not move at two decimals. Read by AI models only.
- **The in-house gold keeps the role and the date of an indicator at each place that cites it (#933).** New optional field
  `places`, written for the 69 indicators cited several times. On 66 passages drawn at random, the gold misses about one
  relationship in five. The guide has new cases: tool or malware, alias or second program, partial negation in French. No
  score moves. Read by AI models only.
- **The study of the relationship score holds with another model (#934).** On two runs of Mistral 5 Nano, no estimator
  is shown to sort the relationships better than the shipped score. For most of them, the sign of the difference changes
  from one run to the other. The annotation holds one relationship of the 41 scored below 80. The scores and the defaults do not change.
  What does sort them is the agreement of two different models: 60 and 63 % of the stated relationships that both found
  are in the annotation, against 24 and 14 % of those that only one found.
- **No estimator is shown to sort the relationships better than the shipped score (#934).**
  `python -m evaluation.selective_export_934` compares the score with Platt, isotonic and logistic fits on events they
  never saw, and simulates export, review and rejection. Read by two AI models, 80 % of the relationships scored 90 or
  more are right, 63 % from 80 to 89, and nearly none below. With the shipped score, an aim of 90 % exports 4
  relationships of 346, 2 of them right. The scores and the defaults do not change.
  `docs/eval/selective-export-934.md` gives the reliability, the intervals and the number of reports each promise would
  take.
- **The fallback to the parent technique stays off, now with the reason (#935).** It gains 0.108 of exact F1 on
  AnnoCTR, which annotates no sub-technique, and loses 0.065 on the bundles of the in-house set, where it removes
  21 right sub-techniques for one right parent.
- **The candidates of the technique selection stay as they are (#981).** A sentence that tells a technique from its
  neighbours, fewer candidates with their whole definition, and an ideal order were measured on three draws: none
  gives a gain that can be shown.
- **Two measurement tools:** `evaluation.llm_replay_proxy` gives both sides of a comparison the same answers of the
  model, and `evaluation.ttp_select_variants` compares the exact ATT&CK ids over several draws.
- **Both ATT&CK scores are in the README, side by side (#935).** F1 at the parent and at the exact id: 0.690 and 0.415
  on AnnoCTR test, 0.714 and 0.629 on the in-house set, with another model.
- **Two corrections for false malware names, checked on other reports (#936).** `campaign_fp_936 --annoctr-run`
  applies them, unchanged, to an AnnoCTR dev run. The CyNER threshold brings nothing there and is not adopted.
  Dropping the malware that only spaCy proposes removes 25 false names and no right one; it is not switched on yet.
- **Offline Sigma synthesis evaluation harness (#938).** Added a pure-stdlib,
  read-only evaluation module (`evaluation/sigma_synthesis_eval.py`), CLI
  (`scripts/eval_sigma_synthesis.py`), documentation
  (`docs/eval/sigma-synthesis-938.md`), and tests (`tests/test_issue_938.py`)
  to audit `synthesize_sigma` call sites, validate Sigma draft governance and
  OpenCTI import-safety checks against synthetic scenarios, and compare wiring
  behind an explicit analyst opt-in against retiring the unused module. No
  production pipeline, API, database, or UI behavior changed.
- **The stage report says when two-pass relations did not ask about every pair (#940).** Beyond `TWO_PASS_PAIR_CAP`
  pairs of names in one passage, the rest was dropped without a word. The report page now shows how many pairs were
  asked about, out of how many, and in how many passages.
- **Présentation du dépôt (#942)** : badges dynamiques CI (main) et dernière release dans le README, capture d'accueil en tête de page, section « Measured limits » vers `docs/eval/`, et image d'aperçu social 1280×640 versionnée (`docs/social-preview.png`). La description, les topics et l'aperçu social côté réglages GitHub restent des actions mainteneur (payload préparé dans `_coord/vague4/admin-actions-942.md`).
- **Another local model can be measured before it is qualified (#944).** `scripts/measure_default_provider.py --candidate
  MODEL` runs it twice on the in-house set, never on AnnoCTR test, and records its thinking, temperature and limits. The
  measurement of the qualified model now also refuses a `VISION_MODEL` that would have the figures read by another model.
- **The qualified LLM configuration is now a local server of `mistral-5-nano` (#944, ADR-0159).** It replaces
  `Inferact/Qwen3.8-27B-NVFP4`, whose server is gone. The settings to copy are in `docs/configuration.md` and on the
  Installation page: thinking on, temperature 0.6, longer answers, four calls at a time. An installation that uses
  another model keeps its settings.
- **The tutorial has an expected bundle with an LLM (#944).** It comes from one run of this configuration on the sample
  report.
- **`scripts/measure_default_provider.py` measures this configuration (#944).** The second run of each set takes another
  seed, its runs are named after the model, and the summary records the seeds and the limits.
- **The two runs of a candidate model no longer share their seed (#944).** Above temperature 0, a server that is given the
  same seed gives the same answers again, and the spread between the two runs said nothing. The summary gives both seeds.
- **A guided first run in ten minutes, with a sample report and its expected bundle (#944).**
  `docs/tutorial/first-report.md` walks from a machine with only Docker to an
  exported STIX 2.1 bundle, using a redistributable CISA advisory
  (`docs/tutorial/sample-report.txt`, a U.S. Government work under CC0-1.0) and the
  frozen no-LLM bundle (`docs/tutorial/expected-bundle.no-llm.json`);
  `tests/test_tutorial_944.py` re-runs the sample report without an LLM in CI and
  fails if the bundle's object counts drift.
- **The review-effort report says what the analyst did, and in what order (#946).** It gives the corrections by type, the cards
  decided one by one or only in bulk, and the entities added with or without a passage of the report. The number of cards read
  is declared as not measurable. Accepting or rejecting a card is no longer counted a second time as an edit.
- **First review sessions with a person, before and after (#946).** One reviewer went through three reports, from the shortest to the
  longest in 4.8, 7.2 and 18.4 minutes of active time. The review removes most of the wrong names. It adds nothing that is missing, leaves nearly
  all the wrong techniques that were accepted automatically, and accepts most of the relationships the page holds back.
  The results page gives the figures per report, what is left and the limits.
- **The review effort command also scores an exported bundle (#946).** `python -m evaluation review-effort --bundle
  FILE --doc ID` compares it with the annotation of the report: indicators, entities, techniques, relationships. An
  export made before the review and one made after it give the quality on both sides. A report loaded under the name
  `source.pdf` is no longer scored against an unrelated annotation. The rules of the first trial with a person are fixed
  beforehand.
- **Mesure initiale de l'effort de revue (#946).** Nouvelle commande
  `python -m evaluation review-effort --db <url>` : un tableau par rapport (durée de
  revue active/pauses, actions accept/refus/reset, part décidée en lot, ajouts
  manuels, précision/rappel du bundle après revue contre le gold) lu en lecture
  seule dans le journal des décisions (`review_decisions`), sans migration.
  Doc `docs/eval/review-effort.md`, tests `tests/test_review_effort_946.py`.
  Tranche 1.2 seulement : le pilote avant/après revue (1.3) reste à faire.
- **Backlog conventions documented in CONTRIBUTING.md and ROADMAP.md (#948).** `CONTRIBUTING.md` now defines
  the labels set at triage — `P0`–`P3` (urgency, not the order of work; every `P0`/`P1` carries a milestone or
  says why it does not), the nine `area:*`, `needs-adr`, `needs-eval`, `blocked` — the French-language convention
  for new issues, the exceptions that publish outside any milestone (#1156, #932, #672) and the reservation of
  `v1-required` / `v1-quality-review` to the closed 1.0 tickets. `ROADMAP.md` links each planned version to its
  GitHub milestone (1.2, 1.3, 1.4, 1.5, 2.0, Plus tard) and names the Projects board columns (À trier, Prêt,
  En cours, En revue, Fait). Creating the board and any missing labels on GitHub is listed in the pull request
  description, not done from the repository.
- **A named entity whose type was checked keeps its proof (#949).** Only the entities held for review had their quote. The
  ones Stage 3t keeps now have it too: in the mapping ledger, under `type_checks`, on the stored row, and on the review
  card ("Type checked"). The quote survives a rebuild. It is cleared when an analyst changes the name or the type.
- **The sentences that the type check gives can be read again (#949).** `python -m evaluation entity-type-citation
  --quotes FILE` writes them to a local file; the published report never holds them. `docs/eval/type-citations-949.md`
  says how many of them really give the type.
- **The type check is measured on one name in four uses (#949).** `python -m evaluation.type_context_949` uses an everyday
  word as that word, a legitimate tool, a malware and a cited vendor, in 24 short texts. No word, vendor or legitimate
  tool leaves as a malware (36 claims of 36). A malware claimed as a tool is corrected in 4 cases of 6. The check stays
  off by default. The figures are in `docs/eval/type-citations-949.md`.
- **Offline external KB entity-linking evaluation harness (#950).** Adds
  `evaluation/external_kb_linking_eval.py`, `scripts/eval_external_kb_linking.py`,
  `docs/eval/external-kb-linking-950.md`, and `tests/test_issue_950.py` to
  benchmark extending MITRE ATT&CK alias linking with pinned, license- and
  SHA-256-verified Malpedia and MISP-galaxy entries offline. The harness enforces
  fail-closed manifest checks, routes cross-KB type conflicts and shared
  ambiguous aliases to review with zero silent wrong merges, preserves merged
  `external_references`, and checks order invariance without modifying live
  pipeline or API behavior.
- **Measured: resolved references change the verification very little (#951).** On the eight in-house reports, one more relationship
  waits for review instead of being lost, and the number of right ones in sentences with a reference does not move.
- **A reference such as "the group" is also read in French (#951).** With `COREF_RESOLUTION` on, "ce groupe", "le
  maliciel" and "il" are resolved, and "the group", when the model leaves it out between two possible names, is kept as
  ambiguous. An empty "it" ("it is reported that") no longer sends a relationship to review. The option stays off by
  default: a test on 68 annotated relationships shows no gain.
- **The verification of relationships knows who "the group" is (#951).** With `COREF_RESOLUTION` on, the Stage 3d prompt
  lists the resolved expressions that mean an end of the relationships it checks; without any, the prompt does not
  change. A relationship whose quote relies on an expression that can mean two entities waits for review, with the
  reason "quote does not say which entity it refers to". `COREF_RESOLUTION` stays off by default.
- **Subject vs. cited mention evaluation harness (#952).** Added the standalone
  pure-stdlib `evaluation/subject_vs_cited_eval.py` harness, executable CLI
  (`scripts/eval_subject_vs_cited.py`), offline evaluation note
  (`docs/eval/subject-vs-cited-952.md`), and unit/CLI tests
  (`tests/test_issue_952.py`). Evaluates deterministic 3-way entity role
  classification (`report_subject`, `secondary_actor`, `cited_mention`) using
  mention frequency, section dispersion, title/summary presence, asserted
  relation participation, bilingual (English and French) local-clause cues, and
  optional `#965` section-type tags with an explicit with-vs-without ablation.
  Compares `baseline_flat_rank`, `keep_with_role_metadata`, and
  `omit_cited_from_bundle` conventions for bundle precision/recall, entity
  coverage, spurious co-mention and graph-completion relation elimination, and
  Stage 4 multi-actor guard false triggers while remaining strictly isolated
  from `#971` chunk filtering. No real LLM calls were executed and no live
  pipeline code or defaults changed.
- **A link is marked as past only when its quote gives a time (#954).** The model gave `x_assertion_epoch=past` to any
  verb in the past tense, and the description then said "the report places it in the past". The mark now needs a year
  or a word such as "previously" in the quoted sentence; without one, the link ships as current. On five archived runs
  this removes 105 wrong marks and 9 right ones, out of 270 compared; 128 wrong ones stay, because the year in the
  sentence is often that of something else.
- **A relationship is "past" when the report says that it was over (#954).** The prompts of the extraction and of the
  verification now define the word: an earlier campaign, a former member, a tool since replaced. A verb in the past
  tense, or the date of the activity that the report describes, is not enough.
- **The status of a claim is checked from the sentence to the import (#954).** A test follows
  seven links, denied, doubtful, past, attributed to a third party or plain, through the
  verification, the review API and two rebuilds. `docs/eval/assertion-status-readback-2026-12.md`
  says what OpenCTI 7.261215.0 keeps of them (the description, not the `x_assertion_*`
  properties), and records a limit: a true sentence that says nothing of the link is accepted
  when the model calls the link verified.
- **The status of a claim has a first measure of its accuracy (#954).** `python -m evaluation.assertion_accuracy`
  compares the statuses of an exported bundle with the annotated ones. On five archived runs, 37 of the 270 claims
  shipped as "past" are annotated so: the model takes the past tense for the past. The behaviour does not change yet.
- **A relationship the report does not plainly affirm says so in its description (#954).**
  A `Claim:` line tells when the report denies the link, gives it as probable or as a
  hypothesis, places it in the past or attributes it to a third party. OpenCTI drops the
  `x_assertion_*` properties at import, so a denied link read there as an affirmed one. The
  review card also shows the past and the third party.
- **The effect of the JSON schema on the model's answers is measured, and it stays on (#955, ADR-0153).** On a local
  server, 8 in-house reports and the 16 of AnnoCTR dev, every extraction answer is valid with `LLM_JSON_SCHEMA` on,
  against 79 to 85 % without it. The relationships and the time per report do not change measurably, the
  techniques move by 0.016 of F1 at most, and tools score 0.02 to 0.05 lower. Hosted providers were not measured. No default changes.
  `python -m evaluation.llm_schema_955` has the commands of the comparison: `run` (`--annoctr dev` for AnnoCTR),
  `report` and `repairs`.
- **Few-shot example selector, control arms, and leakage guard (#956).** Added
  `pipeline/fewshot_selector.py` (pure stdlib) with TF-IDF proximity selection,
  seeded random and entity-type overlap controls, explicit annotation-guidelines
  and hybrid arms across `k` in `(1, 2, 4)`, closest-last ordering, multi-report
  diversity capping, prompt-token displacement accounting that never truncates
  instructions, and a fail-closed ADR-0060 SHA-256 document-leakage guard, plus
  the offline synthetic evaluation script `scripts/eval_fewshot_selection.py`.
  No runtime default changed and `pipeline/stage3_llm.py` is untouched.
- **Offline non-relation temporal evaluation harness (#957).** Added
  `evaluation/temporal_non_relation_eval.py`,
  `scripts/eval_temporal_non_relations.py`,
  `docs/eval/temporal-non-relations-957.md`, and `tests/test_issue_957.py`
  using Python stdlib only with zero network or LLM calls. Covers object-level
  `first_seen` / `last_seen` bounds, ADR-0061-guarded report-stated sightings
  (rejecting implied mentions and processing-time wrappers), vulnerability
  `disclosure_date` / `patch_date` / `exploited_in_wild_date` dates, strict
  ADR-0063 EDTF precision preservation without padding, English and French
  date phrasing, relative anchoring, negation suppression, publication-date
  separation, inverted-bound anomaly detection, and 3-dimension end-to-end
  scoring beyond `evaluation/annoctr_time.py`. Live pipeline behavior remains
  unchanged.
- **The role of an observable, the commands and the properties of the objects have a first measure (#958, #974, #975).**
  `python -m evaluation.annotated_fields` runs each rule alone against the optional annotations of the in-house
  reports. The annotations are provisional, decided by an AI and read by a person on a sample. No default changes: no
  property reaches the precision of 0.80 that ADR-0139 asks for, and 3 commands out of 46 are found.
- **The review card says why an observable has no Indicator (#958).** The role the report gives
  it (a victim, a reference, a seized host...) or the benign list it is on, with the passage,
  as recorded in the last bundle. It was shown on the Graph page only.
- **The path from an observable to its Indicator is measured on archived runs (#958).**
  `python -m evaluation.ioc_promotion_958 RUN` counts the expected IoCs with an Indicator, without one or
  missing, the benign observables promoted, and the links to a named object, each with its denominator.
  `docs/eval/ioc-promotion-958.md` gives the figures of three runs. The bundle does not change.
- **Stage 3f has its bench (#960).** `python -m evaluation.ttp_barrier_bench` gives the ATT&CK check true and
  false techniques on the same passages and counts what it keeps, by kind of error. First table on the in-house
  set: the selector stops more than 90 % of the near techniques, and refuses about one true pair in four.
  On version 3 of the annotation, with another model, it is about one in five.
- **The checks of a relationship are measured together, and a failed call is no longer counted as a refusal (#960).**
  `python -m evaluation.verifier_arms_960` compares no check, each check alone and the checks one after the other, on
  the same candidates, with the calls and the time. The candidates can also be the relationships of a run that readers
  judged. In `verifier-bench`, an answer that is missing or unreadable is shown as an error, and a relationship
  that Stage 3d marks denied or hypothetical no longer counts as kept.
  First figures in `docs/eval/relation-checks-960.md`: on judged relationships no check, alone or with
  the others, is shown to raise the precision.
  The check 3b of the bench now finds an address that the report writes "evil[.]com", as the product does.
  The bench also sent the prompts of long reports cut at 32,000 characters, without the question; it no longer does.
- **A bench changes one thing in a sentence and looks at what Stage 3d makes of it (#960).**
  `python -m evaluation.assertion_changes_960` changes the date, the certainty, the source or the group that a sentence
  names, and leaves the relationship as it is. Stage 3d sees denials, sources and "the latter", but it takes a use that is
  over for a denial. Figures in `docs/eval/relation-checks-960.md`.
  A test now follows a relationship that rests on "the group" from the text to the rebuilt bundle (#951, #1332).
- **Where the other name is, when a quote holds only one (#960).** `python -m evaluation.proof_forms_960 --distance` counts
  how many sentences back the missing name was last written. The whole sentence of the quote and the three before it hold
  it in 113 cases out of 260. Figures in `docs/eval/relation-checks-960.md`.
- **What it takes to prove a relationship whose quote lacks a name (#960).** Two AI models marked the shortest proof of 205
  relationships. The quoted sentence and the three before it hold all of it for about one in three. Figures in
  `docs/eval/relation-checks-960.md`.
- **What the proof of a relationship looks like is counted (#960).** `python -m evaluation.proof_forms_960` sorts the
  annotated quotes by the names they hold: 260 of 383 do not hold both. `negative_cases --llm auto` asked a real
  model about the negative cases of #670: the gain of `STIX_VERIFY_HOLD_NON_STATEMENT`, simulated before, is not found.
- **Standalone offline NLI second-opinion evaluation harness (#961).**
  Added `evaluation/nli_second_opinion_eval.py`,
  `scripts/eval_nli_second_opinion.py`, and
  `docs/eval/nli-second-opinion-961.md` using Python stdlib only. Compares
  `stage3d_self_verify_only`, `stage3e_full_second_llm`,
  `nli_second_opinion_all`, and `nli_second_opinion_selective` on a
  deterministic 24-case synthetic claim-passage benchmark
  (`real_model_executed=False`) covering correlated false positives, direction
  reversals, negations, neutral passages, multi-entity ambiguity, fail-closed
  `model_unavailable_abstain` handling, and rare supported claims. No pipeline
  stage or default verification behavior is changed.
- **The consistency report of a bundle is stored with it, and counted (#963).** `/metrics` gives the number of findings per
  rule (`ctiparsor_bundle_lint_findings`), without any name from a report. A bundle stored before this version gets its report
  when someone asks for it, and is counted once it is rebuilt.
- **Document structure and section-aware chunking evaluation harness (#965).**
  Added the standalone pure-stdlib `evaluation/doc_structure_section_eval.py`
  harness, executable CLI (`scripts/eval_doc_structure_section.py`), offline
  documentation (`docs/eval/doc-structure-section-965.md`), and unit/CLI tests
  (`tests/test_issue_965.py`). Detects Markdown ATX/setext, HTML `<h1>`-`<h6>`,
  numbered, uppercase, and simulated PDF font-size headings into nested heading
  paths, classifies sections into an eight-type bilingual EN/FR taxonomy,
  compares continuous fixed-size chunking (`max_chars=3000`, `overlap=400`)
  against section-aware table-preserving chunking with `#971` reference-skip
  savings and `#958`/`#952` downstream signal counts, and scaffolds an offline
  `pdfplumber` vs Docling layout-reader comparison with air-gap and dependency
  notes. No real LLM calls or live PDF readers were executed, and no live
  pipeline code or defaults changed.
- Every occurrence of a name found by CyNER or GLiNER is now recorded, not only those the model tagged.
  An occurrence written like the ordinary word of the same letters is left out. When the sentence a
  model quoted for a name does not contain that name, the review card says so. `STIX_MENTIONS=false`
  leaves the positions (`x_ctiparsor_mentions`) out of the bundle; they stay in it by default (#966).
- An object that ships under another name than the report writes (Cozy Bear, shipped as APT29) now
  carries the positions of the name in the report. Two rows of one name no longer give a position twice (#966).
- **Chunk signal filter evaluation harness (#971).** Added a standalone,
  pure-stdlib evaluation module (`evaluation/chunk_signal_filter.py`), CLI
  runner (`scripts/eval_chunk_signal_filter.py`), offline synthetic benchmark
  note (`docs/eval/chunk-signal-filter-971.md`), and unit tests
  (`tests/test_issue_971.py`) comparing five `chunk_has_signals` selection
  variants (`baseline_length_first`, `signals_before_length`, `domain_triggers`,
  `section_aware_965`, and `threat_activity_scorer`). Computes dropped-chunk
  share, extra LLM calls versus baseline, document-scoped exclusive loss for
  gold entities, relations, and techniques, and a full visible
  `discarded_ledger` for downstream work (#1148, #1381). No real LLM calls
  were executed and no live pipeline code or defaults were changed.
- **The context of an observable is checked up to the rebuilt bundle (#974, #958, #975).** A test follows a value given in
  two tables through the deduplication, the storage and a rebuild: both rows stay, each under its own header. The pages on
  roles, commands and properties now say what is measured, what is not, and what stays off for that reason.
- **A mutex or a command line found in a table keeps the header of the table and its whole row (#974).** The same value in
  two tables keeps both. Only with `EXTRACT_HOST_ARTIFACTS`, still off by default.
- **More mutex names are read (#974):** after "mutex value" or "with the name", under the quoted key `"Mutex"` of a
  configuration, and at the end of a line that closes with a no-break space. A longer key such as `'Use a mutex'` no
  longer gives a false name.
- **A property of a STIX object is written by default only when its precision was measured (#975, ADR-0139 amended).** None
  has a published measure yet, so new bundles carry no `malware_types`, `primary_motivation`, `tool_types`,
  `indicator_types` or other governed property. `is_family` stays `true`, because STIX requires it.
  `OBJECT_PROPERTY_<NAME>=true` brings one back, with its citation.
- **A technique that ships without a tactic says why (#976).** The mapping ledger, the graph and the consistency check
  (new rule L09) give the reason: no ATT&CK id, an id that the loaded release does not hold, or a release that gives no tactic.
- **A malware, group, tool or campaign is no longer also an `infrastructure` of the same name (#977).** GLiNER gives
  the `infrastructure` label to names the other stages already type. Two objects shipped under one name, and the
  relationships that cite it were dropped as `ambiguous_name`. The name now keeps its other type (ADR-0092); an
  infrastructure the analyst adds or accepts stays.
- **Intrusion-set, infrastructure and multiple campaigns per report (#977, ADR-0142).** A group recognized by the
  ATT&CK gazetteer (id `G…`) now ships as `intrusion-set`; an unknown group stays `threat-actor`. **Breaking change
  on the object id** (ADR-0066: threat-actor hashes `{name, opencti_type}`, intrusion-set hashes the name) — recorded
  in `BUNDLE_AFFECTING`; in enrich mode the received type is kept but the merge still meets the object (same `actor`
  family, ADR-0090). `infrastructure` is produced when GLiNER is asked for it (new default
  `GLINER_ENTITY_TYPES=identity,location,infrastructure`) and keeps `consists-of` / `beacons-to` / `exfiltrates-to`
  typed; without an infrastructure object those verbs fall back to `communicates-with` toward the observable, never
  `related-to` when STIX allows it. A report can now yield several `campaign`s: the LLM answers a list with the
  naming sentence, chunks merge by normalized name (no more vote), and Stage 4 stamps one Campaign per name.
  Relationships downgraded to `related-to` are counted per (source type, verb, target type) and published in
  `x_synthesis_stats.related_to_downgrades` (#963). `docs/stix-output.md` now says, per type, whether it is produced
  automatically, under condition, or entered by the analyst.
- **The Report names where the document comes from: its publisher, its address and the reliability the analyst gives it (#978).** A URL capture stores the address the page was read from, and the publisher only when the page declares it (`og:site_name`). The review page has a Source panel to set the three values; saving makes the stored bundle outdated until the report is finalized. The Report carries them as an external reference and `x_opencti_reliability` (OpenCTI's labels, A to F). A re-run keeps its parent's source. A report without a source gives the same bundle as before.
- **Wide screenshots, stamped scans and pages with only menus are no longer misjudged (#983).** A figure is
  dropped for its shape above a ratio of 12 instead of 6. A scanned page is read by OCR even when the scanner
  stamped a line in its margin. A captured page that rendered only the menus of its site is refused, with a
  message that says so. `docs/eval/ingestion-losses-983.md` counts what Stage 1 leaves out, by cause: the
  largest loss is one evidence sentence in three read with text of another cell or column in it.
- **One wrong relationship and its right neighbour for ten causes of error (#1022).** `python -m
  evaluation.relation_causes_1022` puts 20 invented passages before the checks of a relationship, alone and together,
  and says by cause what each one keeps and drops.
- **The in-house score counts victims and detection rules apart (#1022).** The
  annotation holds one of these links, and the score took the others as errors. From a
  bundle, `inhouse-score` adds `relations.covered`, without them, and the number set
  aside. It is now the main score of the relationships. `relations.stated` does not
  change, and `inhouse-compare` compares both and shows the number set aside.
- **`inhouse-compare` gives a paired 95 % interval with each difference (#1022).** The differences published on
  2026-12-13 now have theirs: the F1 gain of the relations is shown against the qualified run, and is not shown
  between version 1.1.0 and `main`. The 190 wrong relations of `main` are classified by cause; the first cause
  is a name resolved to the wrong entity (73).
- **Every relationship of a run read in its report (#1022).** Two AI models read the 346 relationships of an in-house run.
  Of the 222 that the annotation does not hold, 131 are right for a reader, mostly victims, detection rules and other
  spellings of a name. The precision a reader sees is 0.70, where the published measure gives 0.36. The page
  `docs/eval/relation-readings-1022.md` gives the agreement, the verdicts by class and the limits.
  `python -m evaluation.relation_readings_1022` computes the figures again. No score and no default changes.
- **Why the shipped relationships are wrong, on four runs and two models (#1022).** For two AI models that read the reports,
  66 to 73 % of them are right, where the annotation alone says 32 to 39 %. Two causes hold 61 to 73 % of the errors in every
  run: the wrong type of a name, and a name that is no entity. About one transitive link in five is right.
  `python -m evaluation.relation_readings_1022 --run` applies the readings to any in-house run. Nothing changes in the
  product.
- **Standalone EML, Slack, and Teams messaging ingestion module (#1024).**
  Added `pipeline/messaging_ingest.py`, `scripts/inspect_messaging_ingest.py`,
  and `docs/eval/messaging-ingestion-1024.md` using Python stdlib only. Supports
  `.eml`, Slack channel JSON exports, and Microsoft Teams JSON/HTML exports with
  in-memory attachment quarantine (depth, count, single-file, and total byte
  caps, SHA-256 digests, and path-traversal/NUL/drive-letter filename
  sanitization), ADR-0063 `x_source_published` UTC ISO-8601 date anchors, and
  provenance-only author isolation. Outlook `.msg` files are explicitly rejected
  with guidance to convert to `.eml` or use an optional external parser. Stage 1
  `SUPPORTED_EXTENSIONS` and API wiring remain unchanged.
- **An XLSX formula that reads outside its workbook no longer adds its cached value to the report (#1025).**
  Web, RTD, DLL, SQL and DDE formulas and references to another workbook are left out,
  and the read is marked incomplete. Other formulas are read as before.
- **The TAXII 2.1 push keeps its status: tested with medallion and OpenCTI, still experimental (#1044).** ADR-0145 is
  accepted. The live tests were repeated on 2026-12-27 and pass. The worker of the OpenCTI test stack can now open enough
  files to go on after a few hundred runs. The README names the push and links to what was tested.
- **The TAXII 2.1 push was run from a published image (#1044).** The image of `main` sent a validated bundle of 52
  objects to medallion and to OpenCTI: every object was read back, an identical push added nothing, and a lost answer
  did not make it send twice. The push stays experimental. A bundle rebuilt after a review gives its relationships and
  its Report new ids, so a server that knows objects only by their id keeps the former ones too.
- **TAXII 2.1 push client qualified live against medallion and OpenCTI (#1044, ADR-0145).** The test stack
  `docker/opencti-test/compose.yaml` now also runs the OASIS reference TAXII 2.1 server medallion
  (`ocddev/cti-taxii-server`, pinned by digest), and `tests/test_issue_1044.py` pushes a test bundle to it
  (read-back comparison, idempotent re-push, `modified` version) and to the TAXII 2.1 endpoint of the OpenCTI
  of the same compose (ingestion collection, status polled to `complete`); both passed on 2026-12-22 against
  medallion `sha256:d87ce479…843fc8` and OpenCTI 7.261215.0 `sha256:83ffb14f…51279`, and skip cleanly where
  docker or the stack is absent. The client also gains read-back helpers (`get_objects`, `get_status`) used to
  verify a push against a real server. The push itself stays experimental and env-configured (`TAXII_*`); the
  route `POST /api/jobs/{job_id}/push/taxii` is unchanged. `docs/support-policy.md` records the dated result.
- **Hypothetical relationship confidence evaluation harness (#1047).** Added the
  standalone pure-stdlib `evaluation/hypothetical_confidence_eval.py` harness,
  executable CLI (`scripts/eval_hypothetical_confidence.py`), offline
  documentation (`docs/eval/hypothetical-confidence-1047.md`), and unit/CLI
  tests (`tests/test_issue_1047.py`). Compares `status_quo`,
  `cap_hypothetical_60`, `cap_hypothetical_50`,
  `cap_hypothetical_and_third_party_65`, and `review_flag_only_no_cap` while
  keeping assertion modality, polarity, Admiralty/STIX source reliability,
  calibration error, and review routing orthogonal. Checks `#1406`
  temporal-merge preservation, compares legacy v1 and `#1407`
  `v2-polarity-1407` scoring side by side, verifies denied markers, ADR-0063
  unpadded past dates, ADR-0093 `Claim:` description prefixes, and rebuild
  persistence of analyst decisions, reports ADR-0154 YARA rule-title slice
  sensitivity and fixed-review-volume error costs, and documents the ATT&CK
  technique assertion-status feasibility matrix separate from `#1409`. No real
  LLM calls were executed and no production defaults changed.
- **The documentation says what rebuilds a bundle (#1063, ADR-0086).** Changing an entity or a relationship makes the stored
  bundle outdated; only a finalize rebuilds it. The review page sends one after the last change, and a script sends its own.
- **The OpenCTI preview no longer announces a join the import does not make
  (#1142).** OpenCTI finds "Café" when asked for "CAFE", but its import creates a
  second object. Such an object is now `new`, with a `reason` that says the name
  exists with other accents or letter forms. `scripts/check_opencti_preview.py` compares the
  preview with a real import on a throwaway OpenCTI, for the four states.
- **Offline CVSS/OpenCTI, KEV, and EPSS vulnerability evaluation harness (#1143).**
  Added `evaluation/vuln_cvss_kev_epss_eval.py`,
  `scripts/eval_vuln_cvss_kev_epss.py`, `docs/eval/vuln-cvss-kev-epss-1143.md`,
  and `tests/test_issue_1143.py` using Python stdlib only with zero network
  calls. Inspects `pipeline/stage4_stix_mapping.py` read-only via AST,
  verifies legacy `x_cvss_v3_*` compatibility alongside OpenCTI-compatible
  `x_opencti_cvss_*` properties, models dated offline CISA KEV and FIRST EPSS
  snapshots with strict tri-state semantics (`absent_from_kev`,
  `source_not_loaded`, `score_zero`, `stale_snapshot`), enforces
  `origin="external_enrichment"` provenance separation, and excludes GHSA-only
  advisories (#1401) from CVE fabrication and feed lookups. Live pipeline
  behavior remains unchanged.
- **An `indicates` relationship built from an IoC association carries the sentence, the table row or the title that
  links the two (#1144, ADR-0151).** A new step without a model call, 3i, looks for these words, adds the link a row or
  a title gives when it names one threat, and holds for review an association nothing in the report links. On the
  recorded 1.1 measurement, 31 of the 53 links are right, against 39 of 183 before. A report analysed before keeps its
  associations: analyse it again to apply the rule.
- **A report whose relationships are all held for review is stored (#1144).** The job failed while saving its rows when
  the analysis left relationships to review and none to ship.
- **OpenCTI export can target a draft workspace instead of the knowledge base (#1146, ADR-0143).** `POST /api/jobs/{id}/export/opencti` accepts `mode: "draft"`: CTIParsor creates (or reuses, by name) a draft workspace `ctiparsor-export-<sha256[:16]>` on the destination and sends every mutation with the `opencti-draft-id` header, so nothing enters the base until the draft is validated in OpenCTI. The export history keeps the draft id, name and UI link (`result.draft`), and the review page shows the chosen mode plus the draft link. A destination older than OpenCTI 6.6.0 (no draft workspaces) gets an explicit 409 refusal — never a silent push to the base. Validating or deleting the draft stays in OpenCTI.
- **Stage-3 LLM truncation evaluation harness (#1148).** Added a standalone,
  pure-stdlib evaluation module (`evaluation/stage3_truncation_eval.py`), CLI
  runner (`scripts/eval_stage3_truncation.py`), offline synthetic benchmark
  note (`docs/eval/stage3-truncation-1148.md`), and unit tests
  (`tests/test_issue_1148.py`). Separates `provider_at_ceiling` cut-offs into
  `response_too_long` and `looping_response` while keeping upstream `#971`
  skipped chunks distinct, compares three single-level timeout-bounded recovery
  strategies (`baseline_no_retry`, `single_retry_higher_ceiling`, and
  `split_chunk_half`), and emits ADR-0110-compatible residual stage-report
  records. No real LLM calls were executed and no live pipeline code or
  defaults were changed.
- **Every exported SDO now carries a `confidence` (ADR-0144, #1149).** Actors,
  malware, tools, locations, identities and the other SDOs built from a review
  row are stamped at export time from the row (review decision, source, mention
  count; bounded 0-100, never a measured probability). OpenCTI only applies an
  import's changes when the applied confidence meets the stored object's, so a
  less sure bundle can no longer rename or re-alias an object an analyst curated
  at a higher confidence — measured live on OpenCTI 7.261215.0, where an SDO
  imported without `confidence` by an admin did exactly that. Objects kept from a
  baseline in enrich mode ship as received, their `confidence` untouched
  (ADR-0090).
- **A generic `related-to` that nobody decided waits for review instead of shipping (#1153, ADR-0146).** On the
  recorded 1.1 measurement, 9 of the 202 such relationships were right. They are kept with their quote and the
  reason: the model named no relationship, wrote a verb STIX does not have, or a verb STIX does not list for these two
  types. Choosing a precise verb on the card accepts the relationship in the same gesture. A `related-to` accepted by
  an analyst, set by a relationship rule or received in the analyst's own bundle still ships. Rebuilding the bundle of
  an earlier report applies the rule to it too: its undecided `related-to` go back to review.
- **Add AST-based `pipeline/` to `api/` coupling audit harness (#1154).**
  Added `evaluation/pipeline_api_coupling_audit.py` and the CLI runner
  `scripts/audit_pipeline_api_coupling.py` to classify all `pipeline/` to
  `api/` imports into refactoring lots, distinguish module-level,
  function-local, and `TYPE_CHECKING` scopes, detect cross-boundary cycles and
  reverse `api.logging_config` imports, and enforce a monotonic baseline
  ratchet. Recorded the baseline measurement in
  `docs/eval/pipeline-api-coupling-1154.md` (52 files, 72 raw edges, 71 unique
  canonical edges).
- **Public benchmark scoring and converter harness (#1156).** Added a clean-room, standard-library-only evaluation harness (`evaluation/public_benchmark.py`, `scripts/eval_public_benchmark.py`) with SHA-256 dataset pinning, side-by-side per-report mean F1 (with seeded 95% bootstrap CIs) and pooled micro-F1, exact-ID TRAM2 SoK and pinned-version AZERG converters, paired pipeline-vs-single-call comparisons, and a non-paired external reference matrix; verified only on offline synthetic fixtures with no live LLM calls or bundled datasets.
- **`SECURITY.md` describes the current memory limit of a URL capture (#1201).**
- **A compressed web page can no longer exhaust the memory of a URL capture (#1201).** A response is
  now received and decompressed piece by piece, and dropped as soon as it passes
  `CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES`. Before, Playwright decompressed it whole before the limit
  could apply: a 1.5 MB gzip took its process to 3 GB. Pages served with gzip or deflate are now
  captured with or without a `Content-Length`; Brotli and Zstandard, which the capture does not ask
  for, are refused. `CTIPARSOR_CAPTURE_PROXY` must be an `http://` proxy, as the one of compose is,
  or an `https://` one.
- **The API documentation says when finalize answers 409 (#1205).** Only `?sync=1` does; the
  default, asynchronous rebuild answers 202, even if the rebuilt bundle is then refused.
- **An administrator can lift a sign-in lock without changing the password
  (#1216).** The Access page has an "Unlock sign-in" button for local users, and
  the API has `POST /api/admin/users/{user_id}/unlock`. The password, the
  sessions and the tokens stay as they are. The action goes to the audit trail.
- **Air-gap install: restoring a volume can no longer pull an image (#1217).** It runs with no
  network, and stops if the bundle's alpine image is missing. CI restores a volume this way.
- **The offline corpora scripts use the digest-pinned alpine image (#1217).**
- **The output ceiling of the technique selection was measured again and stays at 4,096 tokens (#1219).** On 261
  passages of the AnnoCTR train reports, the longest answer of `qwen4-35b-a3b` takes 856 tokens and none is cut. The
  ceiling is not lowered: another model wrote genuine answers of up to 4,011 tokens.
- **Deleting a report keeps an old-style bundle file that may be another report's (#1219).**
  A file named without a job id is removed only when it holds exactly that report's stored
  bundle; otherwise it stays in the output directory and the log names it.
- **OCR_MAX_PAGES also caps the scanned pages of a PDF that mixes text and scans (#1225).**
  Pages beyond the cap keep their text layer, and the read is marked incomplete.
- **The stage report says two things it only counted** (#1241, #1610): the techniques the model
  proposed under an id ATT&CK does not hold (Stage 3f), and the campaign names kept because
  one of their words is in the report (Stage 3). "Run details", on the review page, now has the
  notes of the stages that ran, not only those of the stages that did not.
- **An example or draft before an LLM's real answer is no longer read as the answer (#1242).**
  This now also holds for claim verification and long-distance relations, unless the example
  answers more claims than the answer does. When two answers contradict each other on a claim,
  technique verification keeps the technique and relationship verification holds the relationship.
- **Stage 2e says when it could not measure how much of the text GLiNER read (#1245).**
  Without a tokenizer, the stage note now says chunks may be cut at 384 tokens.
- **More numeric settings are read with their range (#1246).** `STIX_VERIFY_MIN_RELS`, `STIX_VERIFY_BATCH_SIZE`,
  `TTP_VERIFY_MIN`, `TTP_CANDIDATES_PER_PASSAGE`, `TTP_CANDIDATES_PER_CHUNK`, `TTP_DEFINITION_CHARS`,
  `TTP_HINT_CHARS`, `TTP_SELECT_MIN_QUOTE_WORDS` and `TTP_SELECT_MAX_OUTPUT_TOKENS` were applied out of range
  without a word when set in `.env`, although a rerun refused the same value. Such a value now gives a warning
  and the default. Two zeros had an effect and no longer do: `TTP_CANDIDATES_PER_CHUNK=0` (no cap) is now 40, and
  `TTP_SELECT_MIN_QUOTE_WORDS=0` (no minimum) is now 3.
- **The split preview now counts rejected entities (#1251).** As the server
  does, it announces that the moved links will go to a rejected entity, or
  refuses a value held by one of another type. A holder of the chosen type now
  wins over one of another type.
- **Every review action stays reachable on screens narrower than 1400 px
  (#1276).** Graph, Coverage, Related reports, Relancer, Comparer, the
  summaries, the Navigator layer, Detection rules and Revalidate are now in a
  "More actions" menu instead of disappearing.
- **The review UI never offers a stale bundle for download again (#1360).** On opening `/review/{id}`, the bundle's
  freshness is now confirmed with `GET /bundle/status` (`bundle_stale`, not just revision equality) before the
  "Bundle current" banner, Download, Export to OpenCTI or "Reviewed only" appear; while unconfirmed the page shows
  "Checking bundle…", on error "Bundle status unknown", and neither the click nor the `F` key downloads. The same
  fail-closed check now guards the Dashboard and Graph download buttons, and the OpenCTI export dialog (secrev).
- **A bundle older than the review is no longer presented or sent as current (#1360).** The Review page
  asks the server when it opens and says "Bundle outdated"; a download asks for a confirmation; the
  OpenCTI and TAXII exports answer 409 until the job is finalized again. A bundle stored without its
  review revision counts as outdated.
- **The score of a relationship does not decide its review (#1364, ADR-0154).** Nine stricter rules were replayed on the
  8 in-house reports: by score, by missing quote, by the way the relationship was produced. A threshold on the
  score lowers the quality of the bundle, and the other rules are not proven, so no default changes. The percentage on a relationship's card now says what it
  is: a score, not the chance that the link is right.
  `python -m evaluation.relation_review_1364` runs the comparison on any recorded run.
- **Recall regression diagnostics (#1365).** Added the standalone pure-stdlib
  `evaluation/recall_regression_diag.py` diagnostics module, CLI runner
  (`scripts/diag_recall_regression.py`), offline synthetic fixture documentation
  (`docs/eval/recall-regression-1365.md`), and unit tests
  (`tests/test_issue_1365.py`). Separates historical cross-model comparisons
  (`model_changed=True`) from controlled constant-model runs
  (`model_changed=False`), preserves one-to-one primary-vs-alias matching and
  URL path casing, tracks first-drop stage attribution across all ten stages,
  and breaks down tool misses (`#1383`, `#1378`, `#1384`) and IoC misses/audits
  (`#1390`, `#1391`, `#1392`, `#1006`/`#1033`, `#1196`/`#1278`,
  `#1226`/`#1304`) with explicit denominators. Synthetic offline fixtures only
  (`real_llm_executed=False`); no pipeline defaults changed.
- **Campaign F1 funnel diagnostics (#1366).** Added the standalone
  pure-stdlib `evaluation/campaign_f1_diag.py` harness, executable CLI
  (`scripts/diag_campaign_f1.py`), offline report documentation
  (`docs/eval/campaign-f1-diagnostics-1366.md`), and unit/CLI tests
  (`tests/test_issue_1366.py`). Traces expected campaigns across ordered funnel
  stages plus `insufficient_trace`, separates distinct campaign names from
  per-document occurrences, classifies unmatched predictions, distinguishes
  `campaign`, `intrusion-set`, and `threat-actor` types with retyping
  observations, and checks multi-campaign review/rebuild parity across
  same-passage and different-passage cases. Defaults to synthetic offline
  fixtures (`real_llm_executed=false`) under ADR-0060; no live LLM calls were
  executed and no pipeline defaults changed.
- **A file name with spaces is read under a "File name" column heading (#1376).** It was read only in a row that
  starts with "File name". The presentation stability bench now covers this case, and names such as `agent.pdb` that
  are no domain (#1374).
- **A CVE of an impossible year is refused (#1661).** `CVE-0000-1234` or `CVE-9999-9999` no longer gives a
  vulnerability; the Stage 2 report counts it as `impossible_cve_year`. The years kept go from 1999 to the next one.
- **The quote of a very long URL starts with the URL (#1647).** Beyond 300 characters it was taken from its middle.
- **`SPACY_MAX_TEXT_CHARS` is read with its range (#1246).** A value out of range gives a warning and the default.
- **A dotted name is a domain only when its last label is a top-level domain (#1374).**
  `agent.pdb`, `net.webclient` or `win32.ransom.revil` were exported as domains.
  The suffix is now checked against the IANA list, embedded for offline use, plus
  `.onion`, `.bit` and `.bazar`. A name the report writes defanged (`host[.]corp`)
  is kept whatever its suffix. An internal name written plainly
  (`dc01.victim.local`) is no longer extracted. The Stage 2 report counts the
  refused values as `unknown_tld`.
- **Wrapped SHA-256 hashes in tables and labelled sections stay SHA-256 instead of turning into two false MD5s (#1375).**
  Stage 2 now carries Markdown table column headers and section headings across
  every row (including rows split by repeated separators or empty cells),
  corroborates unlabelled 32+32 pairs against unsplit hashes elsewhere in the
  document, and shares that context across chunks via `document_hash_context`
  without widening the 200-character fallback window, so stacked MD5s stay MD5s.
- **Bare filenames are read in any script, and a fragment of a name is no longer exported (#1376).**
  `Матеріали_конференції_pdf.exe` is now extracted. A name with spaces is kept whole
  between quotes, in Markdown code or in a "File name" cell; elsewhere
  `K-Lite Codec Pack.exe` no longer gives the file `Pack.exe`. The Stage 2 report
  counts the refused fragments as `partial_filename`.
- **Shipped-config measurement manifest (#1377).** Added the standalone
  pure-stdlib `evaluation/shipped_config_manifest.py` manifest model and drift
  checker, executable CLI (`scripts/check_shipped_eval_config.py`),
  documentation (`docs/eval/shipped-config-manifest-1377.md`), and unit/CLI
  tests (`tests/test_issue_1377.py`). Defines the canonical shipped default
  profile (CyNER off per ADR-0099, spaCy model absent from the default Docker
  image, GLiNER entity types per ADR-0098, Stage 3t off per ADR-0121, Stage 1f
  vision `auto`, Stage 2f CVE enrichment off, Stage 3doc tracked per #1403, and
  #1410 zero-vs-missing call counts), separates `enabled`, `disabled_by_config`,
  `model_unavailable`, and `skipped` (never a valid ablation), distinguishes
  `release_build`, `executed_image`, and `dev_run` provenance while excluding
  non-real-LLM and mock runs per `docs/eval/qualified-summary.md`, computes a
  deterministic reusable `reference_manifest_id` for #1365, #1366, #1424, and
  #1435, and tracks synthetic-only handoff scope for #1707, #1708, and #1710.
  Synthetic offline fixtures only (`real_llm_executed=false`); no pipeline
  defaults changed.
- **Conditional second-pass tool recall harness (#1378).** Added the pure-stdlib
  offline evaluation harness (`evaluation/tool_recall_second_pass_eval.py`) and
  CLI (`scripts/eval_tool_recall_second_pass.py`) to compare baseline, closed
  system-tool, and general second-phase arms on fully-read non-truncated chunks
  while isolating `#971` skips and `#1148` truncations, enforcing exact
  usage-quote and threat-context checks, routing malware-retyped items to
  `#1383` and alias collisions to `#1384`, rejecting observable-only
  justifications, and evaluating explicit abandonment criteria with no live
  pipeline changes.
- **Standalone offline evaluation harness for extended SCO objects (#1379).**
  Added `evaluation/sco_extended_objects_eval.py`, the CLI
  `scripts/eval_sco_extended_objects.py`, synthetic scenario documentation in
  `docs/eval/sco-extended-objects-1379.md`, and tests in `tests/test_issue_1379.py`
  to evaluate phased, default-off context-anchored extraction of
  `email-message`, `x509-certificate`, `software`, and optional `tool_version`
  objects offline. Verifies RFC 2606 sender hygiene, zero
  certificate-thumbprint-as-file-hash leakage, strict `#974` exclusion
  boundaries, link accuracy, and deterministic STIX 2.1 ID stability with no
  live pipeline, API, or frontend changes.
- **Object property infer evaluation harness (#1380).** Added the standalone
  pure-stdlib `evaluation/object_property_infer_eval.py` harness, executable CLI
  (`scripts/eval_object_property_infer.py`), evaluation report
  (`docs/eval/object-property-infer-1380.md`), and unit/CLI tests
  (`tests/test_issue_1380.py`). Compares `lexicon_only`,
  `wire_llm_default_off_mock`, and `retire_dead_parameter` across the five
  governed properties (`threat_actor_types`, `primary_motivation`,
  `sophistication`, `malware_types`, `goals`), tracks full source provenance
  and verbatim spans, separates concordant values from competing conflicts,
  verifies `#1398` analyst rejection/override persistence across rebuilds,
  performs a read-only static AST wiring audit of `object_property_infer`, and
  applies an explicit ADR-0139 decision rubric recommending
  `keep_off_until_annotated_eval` until `#933` annotated gold is measured. No
  real LLM calls were executed and no live pipeline code or defaults changed.
- **The review page shows what the model did not read of a report (#1381).** A bar counts those
  passages by reason (too short, no indicator or known name, no answer, unusable answer), and the
  Text view marks them; Previous / Next or `n` / `Shift+N` walk them. A filter shows the passages read
  with nothing found. A report analysed before says the information was not recorded.
- **The stage report says what Stage 3 did with each passage (#1381).** Its Stage 3 entry holds
  `passages`: for each passage, its position in the report text and whether something was kept from
  the model's answer, nothing was, no answer was asked for, only techniques were, or the call failed,
  with a fixed reason.
  It holds no text of the report, is served by `GET /api/jobs/{id}` in `stages`, and leaves the
  exported bundle unchanged.
- **Entity-type cross-citation evaluation harness (#1383).** Added the
  standalone pure-stdlib `evaluation/entity_type_cross_citation_eval.py`
  harness, executable CLI (`scripts/eval_entity_type_cross_citation.py`),
  offline evaluation report (`docs/eval/entity-type-cross-citation-1383.md`),
  and unit/CLI tests (`tests/test_issue_1383.py`). Compares `disabled_baseline`,
  `single_pass_3t`, `targeted_local_excerpt`, and `targeted_bounded_retry`
  across synthetic scenarios covering tool/malware conflicts (#1365),
  historical vs active mentions (#952), homonyms, contradictory passages,
  fabricated quotes, partial-batch retries, repeated-excerpt invariance,
  human-locked and already-resolved protections, and uncontested entities.
  Enforces word-for-word quote verification, counter-example retention,
  call/token/duration/egress limits, and ADR-0121 adoption gating. No real LLM
  calls were executed and no live pipeline code or defaults changed.
- **Pre-merge alias conflict guard evaluation harness (#1384).** Added the
  standalone `evaluation/alias_conflict_guard_eval.py` harness, executable CLI
  (`scripts/eval_alias_conflict_guard.py`), documentation
  (`docs/eval/alias-conflict-guard-1384.md`), and unit/CLI tests
  (`tests/test_issue_1384.py`). Evaluates `baseline_blind_canonical` against
  `guarded_alias_conflict_check` across 13 deterministic offline scenarios
  covering true ATT&CK alias equivalence, generic and `Empire`/`EMPYRE`-like
  `inspired by` distinctions, French `#1389` `stage2g` comparison signals,
  multi-ID ATT&CK homonyms, contradictory sentences, isolated-marker false
  positives, negated equivalence, local-split vs shared-dictionary review
  scoping, relation endpoint integrity, exact duplicate deduplication,
  ADR-0132 exportability rules, and replay/reversed-order STIX ID stability.
  No live pipeline code, shared gazetteer entries, or LLM calls were modified
  or executed.
- **The bundle evaluation reads IP ranges again (#1385).** Since ranges are written with `ISSUBSET`, the scorer, which
  read only `=`, counted each of them as missing from the bundle.
- **An Indicator of an IP range matches the addresses in the range (#1385).** Its pattern
  now uses `ISSUBSET`, for IPv4 and IPv6; with `=` it matched only an object whose value was
  the range itself. The id of such an Indicator changes with its pattern, and one already in a
  supplied STIX bundle stays beside the new one.
- **An IPv6 range keeps its prefix from the report to the bundle (#1385).**
  `2001:db8:42::/48` gave no entity, and `2001:db8:42::5/48` gave a host the
  report does not name. Each is now one `ipv6-addr`, written as in the report,
  host bits included. A prefix that is not 0 to 128 is refused and listed in the stage
  report (`invalid_prefix_length`). None of the 616 AnnoCTR and in-house texts
  writes an IPv6 range, so the effect on real reports is not measured.
- **Organization role discrimination evaluation harness (#1386).** Added the
  standalone pure-stdlib `evaluation/org_role_discrimination_eval.py` harness,
  executable CLI (`scripts/eval_org_role_discrimination.py`), offline
  evaluation note (`docs/eval/org-role-discrimination-1386.md`), and unit/CLI
  tests (`tests/test_issue_1386.py`). Evaluates deterministic per-passage
  classification across seven organization roles (`explicit_victim`,
  `targeted_attempt`, `compromised`, `report_author`, `hosting_vendor`,
  `cited_reference`, and `anonymous_unnamed_target`) with exact quote, span,
  source, optional `#952` report-role tag, optional `#965` section tag, and TLP
  dissemination markings. Separates `targets` edge emission from organization
  detection to eliminate Cartesian `actor x org` products, blocks fabricated
  identities for anonymous targets and bare sector labels aligned with
  `pipeline/stage2e_gliner.py`, enforces the strictest TLP marking across
  supporting evidence and edges, and verifies human review gating and rebuild
  stability across shuffled passage order against a naive co-occurrence
  baseline. Defaults to ten synthetic bilingual EN/FR offline scenarios
  (`real_llm_executed=False`); no live LLM calls or pipeline defaults changed.
- **Table-row file/hash grouping evaluation harness (#1387).** Added the
  standalone pure-stdlib `evaluation/table_file_hash_eval.py` harness,
  executable CLI (`scripts/eval_table_file_hash.py`), evaluation report
  (`docs/eval/table-file-hash-1387.md`), and unit/CLI tests
  (`tests/test_issue_1387.py`). Evaluates deterministic row-local grouping of
  CSV, XLSX-like, and reliable PDF table rows into STIX 2.1 `file` observables
  with verbatim per-cell provenance, strict hex/length validation, wrapped-cell
  awareness (`#1375`), X.509 certificate thumbprint exclusion (`#1379`),
  duplicate-name non-merge checks, explicit abstention reasons on contradictory
  or unreliable rows, rebuild and row-order stability checks, and Stage 4
  single-pattern Indicator projection counts. Runs offline on bundled synthetic
  fixtures (`real_pipeline_executed=false`) under ADR-0060 without modifying
  pipeline defaults.
- **Add an offline evaluation harness for network-traffic flow proposals (#1388).**
  `evaluation/network_traffic_flow_eval.py` and `scripts/eval_network_traffic_flows.py`
  compare a naive first-host baseline against a flow-aware review-proposal strategy
  on 20 synthetic RFC 5737 / RFC 3849 / RFC 2606 prose and Markdown table scenarios,
  checking zero direction inversions, zero fabricated ports or protocols, explicit
  abstention with isolated-observable preservation, exact spans and quotes, and
  deterministic STIX review-lifecycle integrity without changing runtime extraction
  or Stage 4 mapping.
- **French negation and alias formulations (#1389).** Recognize common French
  denial, passive, and no-evidence phrasing in `pipeline/entity_negation.py`
  while leaving target/agent-qualified, bounded, partial, and inability clauses
  undenied. Add French alias-list extraction with context-aware typing
  (`MALWARE`, `TOOL`, default `THREAT_ACTOR`) and comparison/distinction
  conflict signals (`AliasConflictSignal`, `extract_alias_comparison_signals`)
  in `pipeline/stage2g_alias_list.py` without modifying source text or offsets
  (ADR-0132).
- **Two URLs that differ only by the case of their path both survive extraction (#1390).** Stage 2 lower-cased
  a URL when it removed duplicates in one chunk, so `https://demo.example.com/A` and
  `https://demo.example.com/a` written together left only the first one. Their paths now keep their case, as
  the merge between chunks already did, with or without a scheme. Run a report again to get the missing URL
  and its Indicator; the bundle changes only for reports that wrote such a pair in one chunk.
- **A path written without a scheme is kept beside an e-mail of the same domain (#1391).** An e-mail on a domain
  removed every `domain/path` of that domain in the same chunk, so the path and its `LIKE` Indicator were lost.
  Only the occurrence inside the e-mail is excluded now. Run a report again to get the missing path.
- **A domain written `asp[.]net` is kept, and the technology ASP.NET is still set
  aside (#1392).** The report was refanged before Stage 2, which then read both
  the same way. The original spelling now follows each chunk, and the entity cites
  only the places that wrote it defanged. The same holds for `node[.]js`,
  `socket[.]io` and the other listed names. A name that only a figure writes
  defanged is still set aside.
- **A presentation bench checks that the same report gives the same bundle (#1393).** `python -m evaluation.stability` writes the same content in four layouts (line breaks, chunk limit, repeated page header, table) and reports, stage by stage, where an entity, pattern, relation or citation is lost or added. Three defects it reproduces are marked known (#1390, #1391, #1392): the bench fails when one of them is fixed, so the mark is removed with the fix.
- **Bare ATT&CK ID resolver harness (#1395).** Added the standalone
  pure-stdlib `evaluation/attack_id_resolver_eval.py` resolver and evaluation
  harness, executable CLI (`scripts/eval_attack_id_resolver.py`), offline
  documentation (`docs/eval/attack-id-resolver-1395.md`), and unit/CLI tests
  (`tests/test_issue_1395.py`). Resolves bare ATT&CK group (`G####`) and
  software (`S####`) IDs only inside explicit ATT&CK table headers, label/prose
  contexts, or verified official `attack.mitre.org` URLs against an offline
  local catalog snapshot, separates cited IDs from catalog metadata, records
  explicit abstention reasons (`unknown_id`, `deprecated_id`, `revoked_id`,
  `ambiguous_id`, `no_attack_context`, `embedded_in_token`,
  `index_unavailable`), merges matching named mentions without duplication, flags
  name/ID contradictions without overwriting, emits zero relations from bare IDs
  alone, maps recognized groups to `intrusion-set` and unknown groups to
  `threat-actor` (ADR-0142 / #977), and computes precision, recall, type-error
  rate, and hardware-code false-positive rate with explicit denominators.
  Defaults to synthetic offline fixtures (`real_llm_executed=false`); no live
  LLM calls were executed and no pipeline defaults changed.
- **The passage an analyst selects stays the first mention of the entity in the
  bundle when it ships under its ATT&CK name (#1396).** An alias lost it, and the
  report was searched again. Two entities of one name now each keep their own
  passage.
- **An entity created from a selection keeps the passage the analyst read
  (#1396).** Selecting the second "Orion" of a report cites that one: the passage
  and its sentence become the first mention, also under a normalised name or an
  ATT&CK technique. The API refuses (409) a selection the report does not hold at
  that place, and an entity typed by hand has no citation, as before.
- **The Text view marks the right words after an emoji or another character
  beyond U+FFFF (#1396).** Each one before a mention moved its highlight by one
  character.
- **Add offline remediation extraction evaluation harness (#1399).** Added a
  standalone pure-stdlib evaluator (`evaluation/remediation_extraction_eval.py`),
  CLI (`scripts/eval_remediation_extraction.py`), documentation
  (`docs/eval/remediation-extraction-1399.md`), and tests
  (`tests/test_issue_1399.py`) to trace stage-by-stage `course-of-action` losses
  across quote verification, recommendation status classification, duplicate
  merging, `coa:` prefix resolution, STIX 2.1 `mitigates`/`remediates`
  validation, generic non-fabrication, and ambiguous-target review routing.
- **IoC role transition evaluation harness (#1400).** Added the standalone
  pure-stdlib `evaluation/ioc_role_transition_eval.py` evaluator, executable
  CLI (`scripts/eval_ioc_role_transitions.py`), offline report documentation
  (`docs/eval/ioc-role-transitions-1400.md`), and unit/CLI tests
  (`tests/test_issue_1400.py`). Preserves per-assertion IoC roles with quote,
  span, source, negation, and optional EDTF date/precision (#957), classifies
  assertion pairs as `dated_succession`, `contradiction_unordered`,
  `simple_repetition`, or `negated_assertion` without using paragraph order as
  chronology, compares against the max-rank baseline (`role_for_entity`),
  enforces zero automatic revocation, expiry calculation (#698), or global
  reputation change (#702), and verifies analyst review persistence across
  rebuilds (#673). Defaults to RFC 5737/2606 synthetic offline fixtures
  (`real_llm_executed=false`); no live LLM calls or pipeline defaults changed.
- **Standalone offline evaluation harness for GHSA advisories without CVEs (#1401).**
  Added `evaluation/ghsa_advisory_eval.py`, the CLI
  `scripts/eval_ghsa_advisories.py`, synthetic scenario documentation in
  `docs/eval/ghsa-advisory-eval-1401.md`, and tests in `tests/test_issue_1401.py`
  to measure strict base-20 GHSA syntax validation, exact GitHub advisory URL
  hostname checks, bibliography separation, conservative explicit GHSA/CVE
  linking, `#1143` CVE-enrichment gating, zero fabrication, and deterministic
  STIX 2.1 `vulnerability` candidate IDs offline. No pipeline, API, or frontend
  defaults changed.
- **The review says when a report holds more relationships than the list shows
  (#1402).** The list stops at 5,000, and the panel gives the number loaded and
  the total.
- **A by-type bulk action can no longer exceed the 5 000-line list it was announced on (#1402).**
  When the entity list of a report is truncated (header X-Truncated, more than
  LIST_CAP = 5 000 rows), POST /api/jobs/{id}/entities/bulk and /accept-pending answer
  409 with the server-side total in the detail and write nothing; the refusal is
  recorded in the audit trail. The review page shows "received / total" (e.g.
  5 000 / 5 001) in the type rail and disables the by-type accept/reject buttons
  while the list is incomplete. Reports of at most 5 000 entities are unchanged.
- **A whole-document relation search that got no answer no longer reads as one that found nothing (#1403).**
  The Stage 3doc entry of the stage report was `ran` in every case. It is now
  `failed`, with the cause, when the request failed or the answer was empty or
  unreadable. The review page shows it, `ctiparsor_jobs_with_failed_stages`
  counts it (an alert on that metric may fire on reports it used to miss), and
  the relationships found in each passage are kept. When the model did answer, `outcome` and `proposed` tell
  "none found" from "none kept by the checks". An unexpected error in this pass
  no longer fails the whole report.
- **A worker that dies late no longer pays for the passages twice (#1404).** The answers of the model were deleted from
  the checkpoint as soon as the last passage was read. They now stay until the result is stored, and the last
  passages are saved too, with the counters of the stage report. A worker that lost its report neither writes nor deletes the file of the worker that took
  it over. ADR-0158 says who does what.
- **Opening the review or the graph no longer reads or downloads the whole STIX bundle (#1405).**
  A bundle holds its source file twice in base64. The job, bundle summary and
  ledger routes no longer read it from PostgreSQL, the graph's review view no
  longer asks for it, and the bundle view receives it without the attached
  files, through the new `GET /api/jobs/{id}/bundle?attachments=omit`. The
  downloaded bundle and its ETag are unchanged.
- **A certain claim and a doubtful one are no longer merged into one relationship (#1406, ADR-0156).** "X uses Y"
  and "X may use Y" gave one relationship, with the certainty of the longer quote and the dates of both. The surest
  one now ships with its own dates, and the other waits for review with its quote.
  When the two passages use two names of one threat, the mapping ledger says why the other is left out.
- **A passage that states a relationship and one that denies it are no longer merged into one (#1406,
  ADR-0156).** One was kept, with the dates of both. The statement now ships with its own dates,
  and the denial waits for review with its quote. When the two passages use two names of one threat,
  the bundle carries the statement and the mapping ledger says why the denial is left out.
- **The score of denied relationships is tested from Stage 4 to the verdict (#1407).** The tests
  build the bundle with the real mapping: a statement and a denial together, two
  distinct periods, and a denied relationship that the annotation holds. The
  annotation guide explains `kind_detail`, and the page of the measure gives the
  two runs of the qualified configuration of 1.0 case by case. No score changes.
- **Six negated relation cases of the in-house gold are ruled on (#1407).** Two are
  denials written in the report, four leave the link open; the score names the
  second kind `inconclusive`. No verdict changes on five archived runs.
- **Evaluation: `inhouse-negatives` replays the bundles of a run on the negative cases of the gold, with
  and without the polarity of a relation (#1407).** The score now also reads the modality, the epoch
  and the source that a bundle really carries, and reports them without scoring them.
- **Polarity-aware negative relation scoring (`v2-polarity-1407`, #1407).** `evaluation.bundle.project()` now propagates normalized assertion polarity, status, attribution, and temporal window in a parallel `relation_assertions` list while keeping `relations` backward-compatible. `evaluation.inhouse.score()` and `score_bundle()` preserve legacy `negatives` and `relations` unchanged and emit `negatives_v2` (distinguishing `affirmed_violation`, `properly_denied`, `temporal_split`, `contradictory_same_period`, `unknown_status`, and `absent`), `relations_polarity` (excluding solely denied triples with `delta_vs_legacy`), and the offline replay helper `compare_archived_bundles_v1_v2()`. See `docs/eval/negative-relations-1407.md`.
- **IoC cap-30 overflow batching harness (#1408).** Added the standalone
  pure-stdlib `evaluation/ioc_batch_overflow_eval.py` harness, executable CLI
  (`scripts/eval_ioc_batch_overflow.py`), offline documentation
  (`docs/eval/ioc-batch-overflow-1408.md`), and unit/CLI tests
  (`tests/test_issue_1408.py`). Compares `baseline_cap_30`,
  `layout_evidence_1144`, and `bounded_overflow_batches` across synthetic
  29/30/31/90-observable fixtures, blocks batch-co-occurrence-only links,
  enforces observable role guards and deduplication, bounds calls/tokens/timeout
  with explicit unanswered-batch tracking, keeps `input_cap_30_omitted` strictly
  separate from `#1148` `output_cutoff_1148`, verifies `#1393` permutation
  invariance, and exports `#1410`-compatible `batch_overflow_1408` counters. No
  real LLM calls were executed and no live pipeline code or defaults changed.
- **ATT&CK quote discrimination harness (#1409).** Added the standalone
  pure-stdlib `evaluation/ttp_discrimination_eval.py` harness, executable CLI
  (`scripts/eval_ttp_discrimination.py`), offline documentation
  (`docs/eval/ttp-discrimination-1409.md`), and unit/CLI tests
  (`tests/test_issue_1409.py`). Classifies competing ATT&CK candidate structures
  (`cross_domain`, `sibling_techniques`, `parent_vs_subtechnique`,
  `no_relevant_candidate`), verifies discriminating quote spans with exact
  character offsets, records proposed/presented/omitted candidate traces (#981),
  preserves explicitly cited ATT&CK IDs, keeps STIX `subtechnique-of` emission
  decoupled under #976/#1034, compares `baseline_current`,
  `parent_fallback_1178`, and `quote_discriminating_detail` with explicit
  denominators, and exports #960-compatible verifier-bench cases. Defaults to
  synthetic offline fixtures (`real_llm_executed=false`); no live LLM calls
  were executed and no pipeline defaults changed.
- **Per-usage LLM accounting and 3doc harness (#1410).** Added
  `evaluation/llm_usage_3doc_eval.py`, `scripts/eval_llm_usage_3doc.py`, and
  `docs/eval/llm-usage-3doc-1410.md` to reconcile bounded per-usage call counts
  with overlapping interval wall-time vs cumulative duration math, explicit
  `None`-vs-`0` availability tracking, `#1408`/`#1511` cost isolation,
  `#1435`/`#1458`/`#705` consumer counter exports, and controlled 3-arm `3doc`
  net-contribution evaluation without modifying any pipeline defaults.
- **The names an LLM adds are located with one index of the report, not one each
  (#1411).** On synthetic reports of 50 names, the pipeline builds 3 indexes
  instead of 101; the mentions and their sentences are the same.
  `scripts/bench_mentions.py` measures it.
- **The text reader finds each mention's entity by id, not by scanning the list (#1412).** A long report with many entities no longer re-scans the whole list for every highlight; what is shown and how it is clicked stay the same.
- **URL and domain scan growth benchmark (#1413).** Added `evaluation/url_domain_perf_bench.py`, `scripts/bench_url_domain_scan.py`, `docs/eval/url-domain-perf-1413.md`, and unit tests to compare three pure-Python candidate domain-with-path scan strategies (`baseline_linear_scan`, `interval_bisect_search`, `next_char_guard_before_copy`) across `N` vs `4N` synthetic corpora with timing dispersion, peak `tracemalloc` allocations, strict tuple-level parity, and read-only live checks against `pipeline.stage2_extraction` without modifying Stage 2.
- **The evidence of a URL is a sentence about that URL (#1421).** When a report cites two URLs whose paths differ
  only by their case, the Indicator of each one now cites its own sentence and lists its own mentions. Before, both
  cited the first sentence found, and the role the report gives one URL could be given to the other. Domains, e-mail
  addresses and hashes are still compared whatever their case. Run a report again to get the corrected evidence.
- **Two URLs that differ only by the case of their path get two review decisions in enrich mode (#1422).** With `https://evil.example.com/A` in the analyst's bundle, a report also citing `/a` had that row filed under the same key as `/A` and auto-accepted with origin `baseline_stix`, a decision nobody took for it; `/a` is now `new`, in the stored rows as in the final bundle. A URL now keys as Stage 4 keys its observable: the scheme and the host fold, the path, the query and the fragment are as written (#289). The baseline's `/A` is also no longer counted as present in the report when only `/a` is cited. Run a report again to get the corrected decisions.
- **Manual vs assisted STIX pilot protocol and harness (#1423).** Adds a
  standalone stdlib-only protocol validator and paired comparison evaluator
  (`evaluation/assisted_vs_manual.py`, `scripts/eval_assisted_vs_manual.py`)
  with contamination checks, `AB`/`BA` crossover validation, single-analyst
  bias warnings, active/machine-wait/pause time separation, analyst action
  totals, seeded percentile bootstrap 95% CIs, and a curated synthetic pilot
  fixture explicitly tagged `human_pilot_executed=False`. No real human pilot
  has been executed yet.
- **Stage ablation matrix harness and reporting model (#1424).** Added the
  pure-stdlib `evaluation/ablation_matrix.py` model, validation checks, CLI
  runner (`scripts/run_ablation_matrix.py`), offline synthetic fixture report
  (`docs/eval/stage-ablation-1424.md`), and unit tests (`tests/test_issue_1424.py`).
  Enforces non-disableable invariants, execution-report verification, cache
  compatibility checks, ADR-0060 split separation, and separate tracking for
  `4b_reference_edges` (#666, #1035) and `4b_comention_marking` (#667, #1174,
  ADR-0135) with `#933` missing annotations kept separate from unmarked
  inferences. No real LLM calls were executed and no pipeline defaults changed.
- **Offline external STIX relation evidence verifier (#1425).** Added the
  standalone pure-stdlib `evaluation/external_evidence_verifier.py` verifier
  and evaluation harness, executable CLI
  (`scripts/verify_stix_relation_evidence.py`), offline documentation
  (`docs/eval/external-evidence-verifier-1425.md`), and unit/CLI tests
  (`tests/test_issue_1425.py`). Audits STIX 2.1 relationship evidence without
  database access across `bundle_only`, `bundle_plus_source`, and
  `bundle_plus_normalized_text_with_offset_map` modes; distinguishes exact,
  tolerant, ambiguous, absent, `TLP:RED`-restricted, broken-reference,
  missing-premise, polarity-mismatch, and endpoint-mismatch outcomes; redacts
  `TLP:RED` excerpts fail-closed; separates mechanical checks from analyst
  validation (`mechanical_pass_not_analyst_validation=True`, mechanical
  `supported=0`); and reports deduplicated evidence precision/recall/F1,
  completeness, attribution/source-binding accuracy, and a dual-reader
  agreement scaffold across 11 synthetic portable scenarios. No live pipeline
  code or defaults changed.
- **Sécurité (dépendances)** : bump `es-toolkit` 1.52.0 → 1.54.0 (GHSA-mc5p-3gj7-h877 / CVE-2026-144776, injection dans `compat.template`) et `semver` 6.3.1 → 6.3.2 (GHSA-rfgr-cjwv-66j6, ReDoS) dans `frontend/package-lock.json` ; `npm audit` retombe à 0 vulnérabilité, ce qui débloque le job CI « Dependency audit » pour toutes les PR.
- **Inference settings measured on the 16 AnnoCTR dev reports (#1435).** Passages of 6,000 characters
  raise the precision of the extraction by 0.034 and take 29 % less time than those of 3,000; an
  answer ceiling of 1,024 tokens loses recall; parallel calls change the time only, up to 4. No
  default changes: `docs/eval/llm-inference-settings-dev-2026-12.md` says what is left to confirm.
- **The inference settings comparison can now run (#1435).** `scripts/compare_llm_inference.py` without `--dry-run`
  calls a local server through the application's own Stage 3 extraction and writes a report per variant and per
  document: precision, recall, cut answers, tokens and duration. A redirection of the server is refused, and so is a
  value that the application would not send as written. No default changes.
- **Passages stay at 3,000 characters (#1435).** On the whole pipeline, passages of 6,000 characters
  save 14 to 19 % of the time but bring no gain in quality, and 3 answers were cut on the AnnoCTR dev
  reports against none. `docs/eval/llm-inference-settings-dev-2026-12.md` gives the scores of both sizes.
- **LLM inference comparison harness (#1435).** Added
  `evaluation/llm_inference_bench.py`, `scripts/compare_llm_inference.py`, and
  `docs/eval/llm-inference-comparison.md` to plan and run bounded OFAT
  comparisons of supported inference parameters (`temperature`, `seed`,
  `concurrency`, `max_output_tokens`, `max_chars`) with ADR-0060 split guards,
  ADR-0097 TLP egress checks, secret redaction, isolated per-variant outputs,
  and separated quality, performance, and delta tables without modifying any
  application defaults.
- **Three optional vLLM request settings for the text calls (#1436).** `VLLM_TOP_P`,
  `VLLM_TOP_K` and `VLLM_THINKING_BUDGET_TOKENS` add `top_p`, `top_k` and
  `thinking_token_budget` to the requests sent to vLLM. Unset, the requests do not change.
  The run config records each one that is set as `sent` or `not_sent` with the reason;
  whether the server followed it is not known.
- **Automate HTTPS setup with the built-in Nginx proxy (#1440).**
  `bash setup.sh --https` configures the Compose `proxy` profile and
  `docker/nginx/default.conf` in one step: it validates or generates an
  RSA-4096 certificate with matching SAN, writes `docker/nginx/htpasswd`
  (bcrypt cost 12, or SHA-512-crypt fallback), updates `.env` idempotently
  with `CTI_BIND=127.0.0.1`, `API_ALLOWED_HOSTS`, `FORWARDED_ALLOW_IPS=*`,
  `AUTH_MODE=local` (when unset or `off`), and `COMPOSE_PROFILES=proxy`,
  validates Compose and Nginx configs, and rolls back from `.env.bak.*` on
  failure.
- **The installation diagnostic is judged by the worker that runs the steps (#1442).** With the API and the worker in separate images, the API no longer reports "missing: the openai package" for a worker that has the SDK, and no longer skips the model probe because of it. Each worker publishes its own diagnostic; the API serves the newest one of a running worker and says which worker it is and how fresh it is. Without a running worker, the API probes nothing and says so.
- **The installation diagnostic proposes the model names the local server serves (#1443).** When `VLLM_MODEL`, `OLLAMA_MODEL`, `LMSTUDIO_MODEL` or `VISION_MODEL` does not match what the server lists, the diagnostic shows the served ids and, when exactly one of them plausibly matches, a copyable `.env` correction. Nothing is applied automatically. A model the server lists but that refuses images is reported as incompatible, not as usable.
- **The installation probes have configurable time budgets (#1444).** `LLM_PROBE_TIMEOUT_S` (3 s by default) and `VISION_PROBE_TIMEOUT_S` (10 s) bound the whole model probe and image probe, within 1 to 60 seconds. A probe that runs out of time is reported as a timeout, not as an unreachable server or a missing model. The analysis's own `LLM_TIMEOUT` and `VISION_TIMEOUT_S` are unchanged.
- **An administrator can test the text and vision models from the worker, on demand (#1445).** `POST /api/llm/inference-test` asks a running worker to make one short text call and one image read with the configured providers, each step in its own child process under `INFERENCE_TEST_TIMEOUT_S`; `GET /api/llm/inference-test` gives each step's status and a fixed sentence. No key, URL, prompt or model answer is stored or served. The TLP policy is checked before any request. The test runs under the administrator's active LLM settings, but with its own timeout. Migration 36 adds one table. On the Installation page, an administrator runs the test with a **Run the test** button: the text and the image answers are shown apart, with their result, provider, model, duration and cause, and the request is sent only when an administrator clicks the button.
- **Administrable LLM settings are versioned, and each analysis keeps the values it was submitted with (#1447).** Ten LLM settings (sampling, timeouts, budgets, JSON schema, vLLM thinking) form a closed registry with their bounds and defaults; a change is stored as an append-only revision, and a job, a rerun or a resumed job uses the revision active when it was submitted. With no revision, nothing changes. `GET /api/settings/llm` shows the effective values to administrators. The worker subprocess applies these values before it imports the pipeline, so `LLM_TIMEOUT`, `LLM_MAX_PROMPT_LENGTH`, `LLM_DOC_MAX_PROMPT_LENGTH`, `LLM_MAX_RESPONSE_LENGTH` and `LLM_MAX_OUTPUT_TOKENS` take effect, and a rerun's `run_config_overrides` on these five names, which had no effect until now, now apply.
- **Preview and save the administrable LLM settings (#1448, ADR-0149).** `POST /api/settings/llm/preview` says what
  saving a set would change, names each refused field and the settings that would change, and gives the provider's
  state from the last published diagnostic; it writes nothing. `PUT /api/settings/llm` saves the set as one revision:
  it is refused as a whole when a value or a combination is invalid, and answers 409 when another administrator saved
  first. Administrators only.
- **Administrators can see, compare and restore earlier sets of LLM settings (#1449, ADR-0150).** The history lists each revision with its author, its reason and what it changed, newest first. Two revisions can be compared, and an earlier one can be restored as a new revision: its values are checked again against today's settings, a value no longer valid is refused until it is set aside, and nothing is written when the restore changes nothing. Analyses already submitted keep the values they were submitted with. Administrators only.
- **An administrator can choose the text provider and its model from the Settings page (#1450).** The deployment
  sets the providers that may be chosen with the new `LLM_ADMIN_PROVIDERS`, and keeps their keys and addresses.
  Unset, only the model of the current `LLM_PROVIDER` can be changed. A new choice is saved only after a worker's
  inference test of that provider and model. It applies to the next analysis: those already submitted keep theirs.
  Database migration v37 runs at start-up: stop the workers before the upgrade, as for any migration.
- **An administrator can change the LLM inference settings from the Settings page (#1451).** Temperature, seed, reasoning,
  structured output, timeout, total retry time, parallelism and budgets are shown with their unit, their bounds, the
  value the next analysis would use and where it comes from. A setting the active provider ignores is off, with the
  reason. The changes are previewed, then saved for the next analysis; each setting can go back to the deployment's
  value. `LLM_RETRY_MAX_DELAY` is now documented in `.env.example`. Nothing changes until an administrator saves.
- **The figures' provider and model, the figure and OCR limits and the OCR language can be set from Administration
  (#1452, ADR-0155).** Figures and OCR have separate blocks and separate states. A new vision model is saved only after
  a worker read the test image with it, and an OCR language only if no running worker lacks it. Running analyses are
  not changed. The keys, the server addresses and `VISION_ASSUME_CAPABLE` stay in `.env`.
- **`VISION_CONCURRENCY`, `VISION_TIMEOUT_S`, `FIGURES_MAX_READ` and `OCR_MAX_PAGES` are now bounded (#1452).** A value
  out of bounds is read as the default, with a warning. `VISION_CONCURRENCY` above 32 is thus read as 1.
- **Measured extraction settings recommendation (#1458).** Added
  `evaluation/settings_recommender.py` and `scripts/recommend_settings.py` to
  turn comparison reports (#1435) or normalized variant evaluations into either
  a human-reviewable recommendation (`auto_apply: false`,
  `requires_human_approval: true`) with diffs, gains, regressions, and limits,
  or a structured abstention under ADR-0060 split, target compatibility,
  stability, reliability, contradiction, missing-metric, and tie guards while
  preserving #1410 zero-vs-missing cost counters. Documented in
  `docs/eval/settings-recommendation-1458.md`.
- **The Ollama image takes the fixed `libexpat1` (#1459).** Compose now uses `localhost/ctiparsor-ollama:0.40.25-r3`: build
  it again before you restart the `ollama` profile. The dependency guide lists the images that wait for their
  publisher, each with a date to look again.
- **The open Dependabot alerts are triaged every quarter and before a release (#1459).**
  docs/dependencies.md says how: group them by advisory, fix the image's locks first,
  and end each one as fixed or as accepted with a reason and a review date. The
  candidate dossier does not read these alerts, and docs/releasing.md now says so.
- **The dependency audit covers the eight Python locks (#1460).** CI's
  `dependency-audit` job and `make audit` read four of them. Both now run
  `scripts/audit_locks.py`, which also audits the locks of the API image, the
  documentation, the OpenCTI check and PyTorch's CPU build. A package the scanner
  could not look up now fails the audit: `torch+cpu` used to pass unchecked. It
  is now looked up under its public version. Accepted vulnerabilities are in
  `requirements/audit-exceptions.toml`, each tied to a version, to the locks it
  covers and to an expiry date. Three accepted ones are gone, and a fourth
  was found: the OpenCTI check's lock now takes the fixed releases of opentelemetry
  and setuptools in place of the ones pycti pins
  (`requirements/requirements-opencti-overrides.txt`).
- **Dependabot follows the image of the OIDC test provider (#1461).**
  `docker/oidc-test/compose.yaml` was in no Dependabot entry and named its image by
  digest alone. It now has a weekly entry, and the tag of that digest (2.1.10)
  beside it. The image itself is unchanged.
- **A daily report says which locked Python versions GitHub does not see (#1462).**
  Dependabot reads GitHub's dependency graph, which keeps one version of a package per
  file. `scripts/compare_dependency_graph.py`, run by the workflow
  `dependency-graph.yml`, compares it with the eight locks. It found two gaps, both on
  Linux versions hidden by another platform's: `magika 0.6.3` and `torch 2.14.0+cpu`.
  The report informs and blocks nothing; `make audit` already audits both.
- **Automated quarterly Python lock maintenance (#1463).** Added
  `.github/workflows/python-locks-maintenance.yml` and
  `scripts/maintain_python_locks.py` to regenerate all eight Python locks
  together on a quarterly schedule (or manually from `main` with an optional
  `dry_run`), check shared versions and the `ruff`/`reuse` pre-commit pins
  (#1176), run the `#1460` audit, and propose a single summary pull request
  with no auto-merge.
- **Grafana runs from an image without a shell or Alpine packages (#1465).** The `monitoring`
  profile uses the `distroless` variant of the same Grafana 13.4.1. The admin password still
  comes from `.secrets/grafana_admin_password`; data and dashboard are kept. If you override
  `GF_..__FILE` variables in your own Compose file, write `$$__file{path}` there instead: this
  image ignores the first form without an error.
- **`setup.sh --https` checks the nginx configuration with the proxy's image again (#1465).** Since that
  image changed, the check was skipped on a machine without nginx.
- **Hardened container images: no package manager, Perl, pip or setuid program (#1465).**
  Both images drop the system tools CTIParsor never runs; the API image also loses the
  X server and the worker image its copy of Node.js. They are smaller, and nothing
  changes in how they are started. An image of yours built `FROM` one of them can no
  longer run `apt-get` or `pip install`: install what you need in CTIParsor's
  `Dockerfile` instead, above the hardening step.
- **The images around CTIParsor lose most of their known vulnerabilities (#1465).**
  PostgreSQL 18.7, Grafana 13.4.1 and Node.js on Debian 13 replace older builds. The
  capture proxy moves to Squid 7.2 on an image without Perl, bash or a package
  manager, and the TLS proxy to the official nginx `slim` image. No setting, port,
  certificate path or volume changes. Run `bash scripts/rebuild_service_images.sh`,
  then `docker compose up -d`: the database restarts briefly.
- **The monitoring profile builds Prometheus and keeps only Grafana's signed Prometheus data source (#1465).**
  Enable `monitoring` in `COMPOSE_PROFILES` and run `bash scripts/rebuild_service_images.sh`
  before `docker compose up -d`. Allow time to compile Prometheus with an updated Go
  toolchain. See `docs/operations.md` to restore the full Grafana image for other
  data sources. Regenerate offline bundles on a connected host.
- **The API and worker reject conflicting HTTP Content-Length values (#1465).**
  Both images include the CPython 3.14.11 backport for CVE-2026-147483. The Squid
  image and the Redis image on the OpenCTI test bench also have updated digests.
- **The local Ollama image updates glibc (#1465).** Rebuild the `ollama` profile
  to use `localhost/ctiparsor-ollama:0.40.25-r2`.
- **PostgreSQL, nginx and Ollama get package fixes at build time (#1465).**
  On a connected host, run `bash scripts/rebuild_service_images.sh` with your
  usual `COMPOSE_PROFILES`, then `docker compose up -d`. A pull alone leaves
  the local images unchanged. For offline installs, regenerate the bundle
  on a connected host and transfer it with the matching source tree.
- **GitHub Code scanning can filter Grype alerts by scope (#1465).** Use
  `tag:ctiparsor-production` for the API, worker and production services or
  `tag:ctiparsor-test` for development images and test benches.
- **Compose and test-bench container image scans (#1465).** Added
  `scripts/scan_compose_images.py` and
  `.github/workflows/third-party-image-scans.yml` to scan every digest-pinned
  third-party image across `compose.yaml` (all profiles including `backup`,
  `proxy`, `ollama`, `monitoring`, and `dev`), `docker/oidc-test/compose.yaml`,
  and `docker/opencti-test/compose.yaml` directly from its OCI registry without
  starting any service. Shared digests are deduplicated, `.grype.yaml` stays
  strictly scoped to CTIParsor's own API and worker images, failed scans fail
  loudly instead of reporting zero findings, results upload under stable
  `compose-production-*` and `compose-test-*` Code scanning categories, and
  `SECURITY.md` documents triage responsibilities. Existing API and worker
  image scans in `.github/workflows/ci.yml` are unchanged.
- **NLP model provenance, license, and hash monitoring (#1466).** Added
  `requirements/nlp-models.toml` covering the five NLP models referenced by
  CTIParsor (`all-MiniLM-L6-v2`, `gliner_large-v2.1`,
  `CyNER-2.0-DeBERTa-v3-base`, `en_core_web_lg`, `en_core_web_sm`), the
  stdlib-only `scripts/check_nlp_models.py` CLI (`inventory`, `verify-cache`,
  `check-updates`), the weekly `.github/workflows/nlp-models-check.yml`
  read-only workflow, and `docs/nlp-models.md` documenting offline hash checks,
  unpinned metadata gaps, index rebuilds, rollback steps, and the mandatory
  ADR-0060 / #1377 evaluation gate.
- **An analysis records the version of its data** (#1467): the ATT&CK release and the revision
  of each public detection corpus, with the number of its rules in the store. It is in the run
  configuration the API shows (`run_config.data_versions`). What cannot be read is `unknown`,
  and private corpora are counted without being named.
- **Track provenance, versions, and integrity of ATT&CK tracks and detection-rule corpora (#1467).**
  Adds `pipeline/detection/provenance.py`, `scripts/audit_cti_corpora.py`, the weekly
  `CTI Corpora Integrity` workflow (`.github/workflows/cti-corpora-integrity.yml`), and
  `docs/detection-coverage.md` to verify ATT&CK track manifests and SHA-256 checksums,
  inventory public detection-rule corpora while omitting private entries, check upstream
  updates read-only with offline guards, validate staged tarballs before activation, and
  create/restore checksum-verified offline rollback snapshots.
- **The dependency check dashboard shows when each check last passed (#1468).** The weekly
  summary had no data: every ecosystem read `no_results`. It now gives the date, the commit
  and the page of the last run that passed on `main`, or the reason why there is none. A
  check that does not fail on what it finds is not shown as clean.
- **The dependency check dashboard has run on its schedule (#1468).** The page on maintenance
  gives that run, and what the summary shows for a late check, an unreadable file, no data
  and an advisory found in several files.
- **Consolidated dependency check coverage and freshness dashboard (#1468).**
  Added `scripts/dependency_dashboard.py`, the weekly read-only
  `Dependency Check Dashboard` workflow
  (`.github/workflows/dependency-dashboard.yml`), and documentation in
  `docs/maintenance-continuity.md` to aggregate all six supply-chain ecosystems
  (`python`, `frontend`, `container-images`, `github-actions`, `nlp-models`,
  and `cti-corpora`), track freshness SLAs and expiring exceptions, deduplicate
  cross-file advisories by shared aliases, enforce a strict five-state status
  model, and fail closed for maintainer-only output while redacting secret
  patterns in public summaries.
- **An exported bundle file no longer stays ahead of the database (#1508).** The
  file in `output/` is written just before PostgreSQL commits its bundle. When
  the commit failed, the analysis was cancelled at its end, or the process was
  killed between the two, the file held a bundle that was never published. It is
  now rewritten from the stored bundle, or removed when there is none, at once or
  at the next start of the API or a worker, or at the worker's next sweep. The
  API never served such a file.
- **The ADR index, the stage ids and the staleness register agree with the code
  again (#1509).** The index lists ADR-0144 and 0145, and a test compares every
  ADR with its row. The documentation names Stages 3t and 3i. A bundle built
  before entity positions were recorded (#966) says so among its staleness
  reasons. CONTRIBUTING.md says what closes an issue and when to attach
  `funnel-compare`; the README links the tutorial at its top.
  Eleven ADRs whose code is in service are accepted; 0145 (TAXII) stays
  proposed. The tutorial shows its five screens, an animation and
  [one recorded run](https://github.com/Stixaly/CTIParsor/blob/main/docs/tutorial/example-llm.md)
  with a local LLM.
- **The progress dialog no longer announces a success when the stream closes before the job ends (#1527).**
  When the progress stream reached its time limit, or the session expired while
  the job was running, the dialog showed "Complete — ready for review" and
  ticked the running stage green. It now says that progress updates stopped
  before the result and that the job may still be running. Only the statuses
  `for_review` and `completed` read as a success.
- **Prevent negative attachment sizes in `omit_attachments` (#1528).**
  Compute `x_ctiparsor_size_bytes` from `len(value.rstrip("=")) * 3 // 4`
  instead of subtracting `value[-2:].count("=")` after scaling, so
  padding-only or short malformed base64 values report `0` rather than a
  negative byte count while preserving exact decoded lengths for valid and
  line-wrapped base64 payloads.
- **A bundle whose freshness could not be checked is no longer downloaded without asking (#1529).**
  When the check failed, the download went on as if the bundle matched the
  review. The analyst is now told that the check failed and confirms first, as
  for a bundle known to be older than the review.
- **The compare view says when the list of reports could not be loaded (#1535).**
  The selector stayed empty with no message. The error is now shown in the panel.
- **Return stripped relationship endpoints on creation (#1536).** `POST /api/jobs/{id}/relationships` now returns the trimmed `source_value` and `target_value` that it stores in the database, matching subsequent `GET` responses.
- **The compare view no longer shows the result of an earlier opening (#1537).**
  Closing the panel during a comparison and opening it again left the Compare
  button blocked, then showed the old result with no report selected. The late
  answer is now ignored and the button is free at once.
- **The triage table now decides relationships (#1549).** On the Relationships
  tab, the accept, reject and reset buttons and the A/R/U keys sent the row to
  the entity route, which failed. They now write the relationship. A held
  relationship is still accepted on its own card, and the table says so.
- **An export to an unreachable OpenCTI answers 502 instead of 500 (#1550).**
  In draft mode nothing is recorded, so the export can be asked again. In direct
  mode the attempts are recorded, and the export fails after
  `OPENCTI_MAX_ATTEMPTS` like for any other unreachable destination. A malformed
  OpenCTI answer no longer causes a 500 either.
- **The relationship check asks only what it reads** (Stage 3d, #1551). The prompt asked the
  model to classify each quoted sentence even with `STIX_VERIFY_HOLD_NON_STATEMENT=false`,
  the default, where the answer is not used. The instructions, the field and its schema are now
  sent only with the option on.
  Measured on eight seeds of a local model, the two prompts show no difference (docs/eval/verify-context-1551.md).
- **A malformed redirect from an OpenCTI destination answers 502, not 500 (#1552).**
  A `Location` header that is not a valid URL (bad IPv6 literal, port out of range)
  is now refused as a destination error, so the export fails like any other refused answer.
- **An OpenCTI or TAXII server that sends its answer one byte at a time is cut off (#1553).**
  The headers of an answer to a push, then its body, must each arrive whole within
  `OPENCTI_TIMEOUT_S` or `TAXII_TIMEOUT_S`; before, the timeout started again at every byte
  received. The push then fails and is not sent again by itself, since the server may have
  accepted it.
- **A malformed TAXII discovery or redirect answers 502, not 500 (#1554).**
  An API root or `Location` header from the TAXII server that is not a valid URL is now refused
  as a server response error, like the other malformed TAXII answers.
- **A TAXII batch whose answer was lost is not sent again blindly (#1556).** The client then asks the server which
  objects of the batch it holds, and sends the others only. When it cannot ask, it stops and says that the state of
  the batch is unknown.
- **The OpenCTI preview tries every address of the destination (#1557).** When the first one accepted
  no connection, the preview answered `unverified` although the export would have worked. The total time
  of the preview does not change.
- **The database password no longer appears in the startup log or in a connection error (#1558).**
  The job store line shows only the host, port and database of `DATABASE_URL`, however the password
  was written. The container banner says only whether the variable is set, and the errors about an
  unusable `DATABASE_URL` no longer repeat it.
- **Bundle comparison keeps the case of names and file names (#1559).** Only hashes, domains, URLs, e-mail addresses and IP literals are compared without case, so `Emotet.V2` and `emotet.v2` are now different objects.
- **OCR_LANG refuses a language named twice in another case (#1560).** `eng+ENG` used to be saved, then made the OCR step of every job that used it fail.
- **A job cancelled while its process starts keeps its process handle (#1561).** The loop's stop pass leaves a job whose process is still starting to the next pass, so the process is counted and can be stopped.
- **Orphan export files and expired jobs are swept in the first hour after a start (#1562).** The first sweep used to wait for an hour of uptime after a reboot.
- **A job that has finished is never put back to work by a late process (#1563).**
  A run starts only on a queued or processing job.
- **A job that fails gives up its worker lease (#1563).** Its worker and heartbeat are cleared with the status, as on the other exit paths, so a late stamp cannot bring it back to processing.
- **A transaction opened inside another one is refused instead of committing the outer work (#1564).** No code path nests them today; a failed rollback also no longer replaces the error that caused it.
- **A failed cluster lookup no longer stops a start whose migrations have committed (#1565).** The cluster record is skipped and logged when the database address cannot be read, as its own docstring already promised.
- **A lost connection during a migration no longer hides the migration error (#1566).**
  The two statements that end a migration fail too on a dead connection. Their error is now logged,
  and the one that made the migration fail is the one reported.
- **The API answers at `http://[::1]:8000` (#1567).** `[::1]` is in the default `API_ALLOWED_HOSTS`,
  but every request with an IPv6 address in its Host header was refused with 400.
- **Two renames of one entity at the same time no longer leave its relationships
  on a name that is gone (#1568).** The second one starts from the name the
  first one wrote.
- **An OpenCTI push of a job with an unrecognized TLP answers 409, not 500 (#1570).**
  A stored TLP outside the known levels (a legacy row) is refused before anything is sent,
  as the preview already refused it. Known TLP levels are checked as before.
- **A grouped accept never takes an entity that the pipeline is holding for
  review at that moment (#1572).**
- **A grouped accept never takes a relationship held for review, even one held
  a moment before (#1572).** The check is now part of the write.
- **A rebuild request is refused when the job became active after it was read (#1574).**
  The 409 and the revision of a finalize request are now decided under the job's row lock,
  as the status and revisions it writes are. A job claimed between the read and the lock
  answers 409 and gets no rebuild row.
- **A rerun refused for a full queue leaves no progress event behind (#1575).**
  The refused child's progress events are deleted with its row. Before, each refused rerun
  left its final event in the store, since that table has no foreign key.
- **The warning about an unknown database address no longer quotes a raw
  exception (#1576).**
- **The worker's log lines no longer quote the text of a database error (#1576).**
  They give its class and SQLSTATE, as the text can hold a part of the report.
- **Database errors logged by the job routes no longer quote the report (#1576).** The text of a PostgreSQL error can hold the row it refused. The job, rerun, metrics and policy routes, the queue and the health check now log the error class and SQLSTATE only.
- **Rate limits hold with several API processes and across a restart (#1577).** Each process counted in its own
  memory, so `API_WORKERS=4` allowed four times the quota. The counters are now in a small table of the database
  (migration 39, applied at the next start). While the database does not answer, each process counts by itself.
- **An anonymous client can no longer fill the disk through the audit log (#1578).** Each refused anonymous
  request wrote one JSON line, without a limit. The lines are now limited to 60 per minute and per API process,
  and one line gives the number of those left out. Failed sign-ins are still all recorded.
- **The API refuses other machines when it was started without its guard (#1579).** A bare
  `uvicorn --host 0.0.0.0` with `AUTH_MODE=off` served everyone, with only a warning. Each request is now judged
  by the address it arrived at, under the rules of the start guard: it gets 503, and the log names the setting to
  change. `run_api.py` and the Compose stack behave as before.
- **Calibration counts an IoC the report does not contain as wrong (#1580).** The calibration report of the IoC layer (ADR-0134) counted every predicted IoC that is neither in the gold nor an observable as right, which overstated precision, ECE and the auto-accept share. It now counts it as wrong, leaves out the gold observables the run extracts, and no longer scores host artifacts the gold does not annotate, as `inhouse.score` does.
- **Calibration matches entities one-to-one, as the official score does (#1581).** Two predictions of the same gold entity (for example "APT28" and "APT 28") both counted as right in the calibration report. Only the pair the official matching picks is right now, so calibrated precision no longer exceeds the official score.
- **Funnel noise leaves out predictions matched through an alias (#1582).** A predicted entity that matches a gold entity by one of its surface forms was listed as noise, labelled as a partial match. It is a true positive of the score, so it is no longer counted as noise; only a strict partial containment of a gold form is still listed as noise.
- **Entity precision after review ignores accepted IoCs (#1583).** The "entities after review" score counted each accepted IoC or domain as a false positive. It now scores only the entity types the layer annotates, as `inhouse.score` does.
- **The IoC diagnosis no longer crashes on a run recorded without a bundle (#1584).** A run record written without a bundle has no indicated list; its Indicator layer is now left unmeasured, as in `inhouse.score`, instead of raising a TypeError.
- **The IoC false-positive report no longer ends with a fixed conclusion (#1585).**
  The text about the LLM question described one earlier run and was printed for every run. The report
  now gives the counts only.
- **The d3-force types come from the official package (#1586).**
  A local declaration shadowed the types of d3-force and hid type errors in the
  graph code. It is removed; the package types are used.
- **`make lock` and `make audit` run digest-pinned images (#1587).** They used floating `python` and `node` tags. They now read the pinned images from the `Dockerfile`, as do `make npm-outdated` and `make npm-update`, which therefore use its Node version.
- **Two different type answers for one entity name hold it for review (#1588).**
  Stage 3b used to let the last of several answers for the same candidate decide its type.
  Now two answers that give different types send the entity to review with the reason
  "type verification answers conflict" and it is not dropped; identical answers count once,
  and for one type the first citation the code can verify is kept.
- **The migration check reports the files a migration adds (#1589).** `scripts/check_migration_from.py` compared only the files it had before the migration, so a new file in the state directory went unnoticed. It now reports it as added, as its documented step 8 says.
- **Inference bench: a variant is compared on the documents both sides scored (#1590).** One that
  failed on the hard documents could show a quality gain. The report says how many documents
  were compared.
- **An expired session sends to the sign-in page again after authentication was off for a while (#1591).**
  The page redirects only once per session; with authentication off, nothing allowed it to do so again.
- **The OpenCTI qualification workflow does not keep its token in the checkout (#1592).** Its two `actions/checkout` steps now set `persist-credentials: false`, as every other workflow of the repository does.
- **A passage with very long lists of known names keeps its text and its question
  (#1593).** The lists could fill the prompt, which then lost the passage and the
  answer format. They are now shortened, and the log says by how much.
- **A damaged bundle manifest now stops the build (#1594).** When `attack_manifest.json` is truncated, unreadable or not a JSON object, `build_indexes` refuses to ingest a bundle found in a search directory, as it already does when the manifest pins a different sha256. A missing manifest still means nothing is checked.
- **An incomplete AnnoCTR copy is refused (#1595).**
  Without an annotation file, its reports were scored against an empty gold. Loading now stops and
  names the missing file.
- **A detection rule in an unknown format no longer empties the review page (#1596).**
  The rule store accepts any text as a format. The Detections tab now shows such a rule under
  the name of its format, without a colour of its own.
- **Every CI job has a time limit (#1598).** A stuck step held a runner for up to
  six hours.
- **The browser-journey helper drops only the databases it creates (#1599).** `scripts/browser_e2e_db.py` checked only the prefix of the database name before building a DROP statement from it. A name must now match the exact shape `create` gives.
- **Dragging one entity to another opens one panel, for those two entities
  (#1600).** The text selected on the way could open a second one, or replace the
  entities.
- **A model reply without any answer counts as a failed request (#1601).** A
  content filter was reported as "the model found nothing".
- **The Makefile comment for the database password file is correct (#1602).** It said the file is 600, while the recipe sets 644 and the directory 700, as `setup.sh` does. Only the comment changed.
- **The IoC layout analysis reads bundles with the same checks as the other readers (#1603).** It refuses a bundle outside the run folder or one whose hash does not match the run record, and it names the records it cannot analyse (processing error, no ledger) instead of stopping on them.
- **Bundles are indexed in the domain of their option (#1604).** `scripts/build_indexes.py` took the ATT&CK domain from the file name, so a bundle passed with `--enterprise` under another name was indexed as `unknown`. The domain now comes from the option.
- **An entity added from a defanged value is stored clean (#1605).** `evil[.]com`
  in the text gives `evil.com`, as the extraction does. Names and command lines
  keep their characters.
- **The LLM diagnostic cache drops its expired answers (#1606).**
  Each write removes the answers older than their 60-second lifetime, so a long-running API
  process no longer keeps one answer per settings set it ever saw.
- **A `DATABASE_URL` with an unsupported scheme stops the start with a clear message (#1607).** It used to end in a raw traceback before the server bound its port; the message names the required `postgresql://` scheme and leaves the URL out, since the URL can hold the password.
- **The two-pass comparison no longer stops on a document the gold does not have (#1608).** Such a document is left out of the score and named in `documents_without_gold` in the report.
- **A campaign name accepted by the keyword fallback is counted (#1610).**
  Stage 3b still accepts a campaign that shares one significant word with the report. Each such
  acceptance is now counted as `campaign_keyword_fallback` in the LLM statistics of the run.
  The stage report does not show the count yet.
- **Documentation links with a space in angle brackets are checked (#1611).** `scripts/check_doc_links.py` did not read a Markdown link whose destination is written between angle brackets and contains a space, so a broken link of that form passed. It is now checked.
- **The evaluation guide says how a macro average counts an empty document (#1612).**
  A document with gold and no prediction counts as precision 0. The calculation does not change.
- **An ATT&CK Navigator layer no longer scores a technique under every tactic
  (#1613).** A technique whose STIX object names no tactic of the exported matrix
  was drawn in all of them. It is now left out and counted in the layer's
  description, under "no valid tactic for this domain".
- **Re-running the atom backfill keeps the store consistent (#1614).** `scripts/build_rule_atoms.py` kept a stale platform when a rule lost its platform, and it deleted the atoms of a Sigma body it could not re-read. The platform is now rewritten for every rule, and the atoms of an unreadable body are kept.
- **Every file of a drop is used or named (#1615).**
  The New report window takes the first document of a drop. The other documents, and the files whose
  format is not supported, are now listed as not used, as it already did for a second bundle.
- **AnnoCTR mentions of a repeated passage get their own offset (#1617).**
  A caption written twice in a report gave both annotations the first offset. Two techniques
  annotated on one passage still share its offset.
- **The lint panel reports a dangling granular marking reference (#1618).**
  A `marking_ref` inside `granular_markings` that points to a missing object is now a
  warning of rule L01, as a dangling `object_marking_refs` already was. The check is
  informative and does not block the export.
- **The backup and migration checks cannot hang or hide their verdict (#1619).** The commands of `scripts/check_backup_restore.py` and `scripts/check_migration_from.py` now time out after 30 minutes, and a failed clean-up DROP no longer replaces the verdict with a traceback. The databases left behind are named in the output.
- **Graph zoom with the mouse wheel has the same speed in Firefox (#1620).**
  Firefox reports wheel steps in lines rather than pixels, so one notch zoomed
  about 30 times slower there. The zoom now scales those steps.
- **The argument patterns of `gazetteer_context_rules.json` go through the regex guard
  (#1621).** They were compiled apart from the other patterns read from data (ADR-0049).
- **Stability diagnosis: an IoC lost at ingestion is no longer hidden by a longer one (#1622).** The presence test at ingestion matched a substring, so `192.0.2.1` counted as present inside `192.0.2.10`. It now matches a whole token, as the other stages do.
- **Export signatures: a non-ASCII digest is refused (#1623).** In a signature file or a trust
  store it raised an error instead of the `refused` answer.
- **Select all in the margin skips hidden groups (#1624).**
  Select all no longer selects the entities of a group you hid, so Accept or
  Reject no longer applies to rows you cannot see.
- **`build_detection_index.py --strict` refuses a partial rule store (#1625).** The script printed the corpora it skipped and the files it could not read, then exited 0. It still does by default; with `--strict` it exits 1.
- **Near-duplicate detection finds identical short texts (#1626).** Two identical texts shorter than five words had no shingles and were never reported. Equal normalised text is now reported as a duplicate.
- **Export signatures: a retired key must have an end date (#1627).** A trust store that declares
  one without `not_after` is refused: the key went on verifying signatures for ever.
- **"Us" opening a sentence is no longer a location (#1628).**
  The pronoun was read as the United States, because the country table matches "us" in any
  case. Only the abbreviation "US" is a place now.
- **Smoother relationship arrows while scrolling (#1629).**
  The arrows of a long report are recomputed once per animation frame during a
  scroll, instead of on every scroll event.
- **The OSV floor check reads every non-lock requirements file (#1630).** `scripts/check_requirement_floors.py` read five fixed files, so the floors of the API and OpenCTI requirements were never checked. It now reads every `requirements*.txt` except the locks.
- **Language bench: a rate nothing was measured for reads "not measured" (#1631).** It read 100 %.
- **An infinite confidence shows as a dash in the summary (#1632).**
  The summary crashed on an infinite confidence; it now shows "—", as it already did for a
  NaN.
- **A malformed entry in the ATT&CK index is skipped, not raised on (#1633).**
  An entry without a string id and name is dropped when the index loads, with a logged
  count, so the lookups and the search keep working on the others.
- **The "same first 180 characters" ratio counts pairs on both sides (#1634).**
  `python -m evaluation.ttp_exact_errors` counted some confused techniques twice, and divided pairs
  by predictions, so the ratio could pass 1. Both sides now count each pair of a gold technique and a
  wrong prediction once.
- **The unescape equivalence check fails when it compares nothing (#1635).** `scripts/check_unescape_equivalence.py` skipped the YARA rules its parser rejected and printed OK even when no literal was compared. It now fails on an unparsed rule or on zero literals checked.
- **The copy note timer is cleared with the triage table (#1636).**
  The timer of the "Copied" note in the triage table is cancelled when the table
  is unmounted.
- **Gazetteer policy: the trace counts every occurrence (#1637).** In shadow mode it stopped at
  the first occurrence of a name, so the counters of the stage report were too low. In apply
  mode it now also lists the repeated occurrences the policy lets through. A paragraph is read
  once, however often a name is repeated in it.
- **A repeated gazetteer name no longer claims a span the context policy withheld (#1637).**
  In apply mode, a later occurrence of a name already found is now judged by the policy
  first: a lowercase form it withholds is no longer attached to that entity as a mention,
  and its withholding is traced.
- **A nested reference to a merged baseline object follows the merge (#1638).**
  When a CTIParsor object refers to an object that the baseline holds under another id,
  the reference is now rewritten at any depth (for example in a granular marking or a
  custom property), not only at the top level, so no bundle keeps a reference to an id
  that is no longer shipped.
- **The negative-case simulation reads only the claims of the verifier prompt (#1639).** A numbered line of the report text that looks like a claim was parsed as one, which could raise a KeyError or attribute a verdict to the wrong claim.
- **The quarterly lock update no longer overwrites commits made by hand on its
  branch (#1640).** It pushes only when the last commit of the branch is its own,
  and says what to do otherwise.
- **Coverage no longer blanks on a malformed bundle (#1641).**
  Entries of a report's STIX bundle that are not objects are skipped, as the
  Graph page already does, instead of crashing the Coverage page.
- **Matching names in a long run of text without a blank no longer slows down quadratically (#1642).**
  The gazetteer policy checks that a name is not part of a URL. It now reads the URLs of a text
  once, instead of once more for every name and every URL start. The names found are the same.
- **The export and the STIX rules share one list of domain object types (#1643).**
  The export's own list lacked `grouping`, `malware-analysis` and
  `observed-data`. No bundle changes: the mapping builds none of them.
- **No double delete of a relationship in the Graph editor (#1644).**
  The Delete button of a relationship is off while its delete request is in
  flight, so a double click no longer shows a false "Not deleted: 404" error.
- **A campaign-context source that is missing or unreadable is named in the report (#1646).** Its document was measured with an empty context without any trace. It now prints a warning and is listed in `campaign_context_unreadable` in the JSON output.
- **A second pass that breaks no longer costs the first one** (Stage 3e, #1648). When the
  consensus call, or the comparison of the two results, stopped on an error, the passage was
  read again from the start, and could end as not analysed. The result already read is kept,
  and the pass counts as unanswered.
- **Removing a corpus asks for confirmation (#1649).**
  Settings asks before removing a corpus, and its Remove button stays off while
  the removal is in flight, so a double click no longer reports a false failure.
- **A source that cannot be read is named in the IoC diagnosis (#1650).** Its false positives were filed silently as figure or OCR causes. The document is now left out of the cause table and named in `unreadable_sources`, with its error.
- **The weekly NLP model check turns red when a pinned model moves (#1651).** `check_nlp_models.py check-updates` takes `--fail-on-drift`, which exits 1 when a pinned revision or a licence changed upstream. A model without an approved revision has nothing to compare and stays in the summary only. The workflow passes it with `--fail-on-error`, so a source that cannot be read is red too.
- **A .txt or .md file in UTF-16 is read as text (#1652).**
  Notepad's "Unicode" files used to come out with a NUL between every character. A byte
  order mark selects UTF-8, UTF-16 or UTF-32. From the command line, UTF-16 without a mark is
  recognised when most of its characters are ASCII; the upload still refuses such a file.
  Damaged bytes, and a text that still holds NULs, are noted as an incomplete read.
- **The LLM schema journal is read bounded, and an invalid line is refused by its number (#1654).** A `calls.jsonl` larger than the run-file cap is refused, and a line that is not JSON stops with its line number instead of a traceback.
- **Resetting the policy asks for confirmation (#1655).**
  The Reset button of the Policy page replaces the whole stored policy with the
  default model. It now asks first, and saves nothing when you cancel.
- **The API contract records the allowed values and the default of a whole body or response (#1656).**
  Only those of its fields were kept, so such a change would have gone unnoticed. No current
  route has any: the recorded contract does not change.
- **Drop folder: two files of one name are both kept (#1658).** Two workers could overwrite each
  other's file in `done/` or `rejected/`, or a new deposit in `incoming/`.
- **Bundles are read bounded in the evaluation (#1659).** A bundle larger than the score-report cap (50 MiB) is refused before it is read, in the bundle reader used by the run scores and in the calibration.
- **Dashboard actions are independent per report (#1660).**
  While one report is being deleted, cancelled or run again, the buttons of the
  other reports keep working instead of doing nothing.
- **Drop folder: a line or a journal cut by a crash no longer stops every run (#1662).** The line is
  ignored with a warning. A claim whose journal is unreadable goes to `rejected/`, as its
  marking is lost.
- **Drop folder: a disk that fills up just after a deposit is enqueued no longer enqueues it twice
  (#1662).**
- **The `balanced` objective of the settings recommender compares like with like
  (#1663).** It added a difference in F1 points to relative gains in time and
  tokens. The three are now relative to the baseline, so its advice can change.
- **The PyPI lock rewrite refuses a pin it cannot read (#1664).** `scripts/lock_pypi_hashes.py` skipped a pin with extras or without the continuation backslash, which would keep it without hashes. It now stops and names the line, and it replaces the lock through a temporary file.
- **An unknown address shows a page, not a blank window (#1665).**
  An address that matches no page now says so and links back to the dashboard,
  instead of an empty window with no sidebar.
- **The Dashboard and the comparison list show every report (#1666).** They
  stopped at the 500 most recent ones.
- **TAXII conformance check: an empty suite is a failure (#1667).**
- **Drop folder: a file another worker moved is skipped, and directories on two filesystems are
  refused with a message (#1668).** Both stopped the worker with an error.
- **"Use of stolen credentials…" is no longer read as advice (#1669).** Stage 2c leaves out sentences that open with an advice verb such as "Use" or "Review". A capitalised verb followed by "of" is a noun, so the sentence is now a candidate for a technique.
- **A render error shows a message, not a blank window (#1670).**
  An unexpected error while a page draws now shows a short message with a way
  back to the dashboard, instead of an empty screen. The technical detail stays
  in the browser console.
- **Promotions and exclusions follow across browser tabs (#1671).**
  A rule promoted or excluded in one tab now shows up in the other tab of the
  same report, so the detection export matches what is on screen.
- **Drop folder worker: it exits 1 when a deposit waits for disk space (#1672)** or is on another
  filesystem, and 2 when the layout is refused. It always answered 0.
- **Priority queue model: its history is bounded and the caller's role is required (#1673).** The
  role was `admin` by default.
- **An address of the wrong family no longer becomes an observable (#1674).** An
  IPv6 value could ship as `ipv4-addr`, and any text as `ipv6-addr`.
- **Bundle rebuild status is right in development (#1675).**
  Under React StrictMode, the wait for a rebuilt bundle was cancelled at once in
  development, so a stale bundle could be shown as current. The wait now keeps a
  live signal.
- **Two different floors for one package are refused (#1676).** `scripts/check_requirement_floors.py` kept only the last floor it read for a package, so an earlier, different floor was never checked. The check now stops and names both files.
- **Following a long analysis no longer gets slower as it goes (#1679).** The page keeps the last event of
  each stage, and of the live graph only what is new, instead of every event received.
- **vite.config.ts is type-checked (#1680).**
  The end-to-end TypeScript project now includes vite.config.ts, so a type error
  there is caught by `npm run typecheck`.
- **CI checks the frontend with Node 26, the version that builds the image
  (#1681).** It used Node 24.
- **Figures with the same box on the same page keep their reading order (#1682).**
  Their ordinals no longer depend on which read finished first, so a re-run numbers them the
  same way.
- **The HTML encoding prescan reads 1024 bytes, not 1024 characters (#1683).**
  A declaration after the first 1024 bytes of a UTF-8 page with many multi-byte characters
  is no longer honoured, as a browser would not honour it.
- **A technique named once with its ATT&CK id and once without is one object
  (#1684).** The bundle held two `attack-pattern` objects, and relationships
  reached only one of them.
- **The IoC coverage check no longer reports traffic as missing because of the
  case of its host (#1685).**
- **A long figure span no longer hides the spans nested in it (#1686).** The figure span overlap invariant of `scripts/audit_store_invariants.py` compared each span only with the one before it, so a long span with several short spans inside it was counted once. It now keeps the furthest end of the job's spans.
- **An audit check that raises now fails the audit (#1687).** A database error or an unexpected value during an invariant check of `scripts/audit_store_invariants.py` or `scripts/audit_bundle_invariants.py` was reported as SKIP, so the script could exit 0 without checking anything. It is now a FAIL of error severity, whatever the severity of the check, and the script exits 1. A table or column that is missing is still a SKIP.
- **A failed release preparation leaves the tree as it was (#1688).** When `scripts/release.py prepare` failed while writing a file, the files already written kept their new content and the fragments were not removed, so a second run could list the same entries twice. The files are now put back and the error is reported.
- **A changelog entry that would not ship is refused (#1689).** `scripts/release.py` ignored any file in `changelog.d/` whose name did not match `*.md` in lower case, and any folder. It now refuses them, naming the file. Hidden files are still ignored.
- **The provenance audit exits 1 on a verdict of failure (#1690).** `scripts/rebuild_bundle_provenance.py` printed that an edge had no evidence label or that the pinned-edge cap was exceeded, and still exited 0. It now exits 1 in both cases.
- **The SQLite migration scripts report every lost row (#1691).** With `--append`, a source row that conflicts with another row of the target was dropped, and the count check could miss it because the target already held other rows. The same went for progress events whose number another job already used. The scripts now look for each source key in the target, name the table and exit 1.
- **Export signing keys: the command says when the private key file may be readable by others
  (#1692)**, as on Windows, where the 0600 mode is ignored. A file that already existed is
  restricted before the key is written.
- **A script that prints JSON no longer mixes log lines into it (#1698).**
  Importing the package configured logging on stdout, so a warning logged during the import
  corrupted the output of a script such as `check_taxii_conformance.py --json`. The import now
  logs to stderr. The API server, the worker, the job processes and the `api.migrate` and
  `api.admin` commands still log to stdout.
- **A page whose scripts keep sending requests no longer holds a URL capture (#1700).** With page
  JavaScript enabled, such a page kept the browser working long after the time limit, and nothing
  could stop it. Each capture now runs in a process of its own, which is killed with its browser
  after 45 seconds. No network request is sent after that.
- **Relation FN first-loss reconciliation (#1724).** Added the standalone
  pure-stdlib `evaluation/relation_fn_reconcile.py` harness, executable CLI
  (`scripts/reconcile_relation_fn.py`), report documentation
  (`docs/eval/relation-fn-reconcile-1724.md`), and unit/CLI tests
  (`tests/test_issue_1724.py`). Reconciles bundle scores (`relations.stated`),
  stage reports, and decision ledgers by `(doc_id, canonical_oriented_triple)`
  with zero unexplained count discrepancy checks, marks archives lacking
  `bundle_relations` explicitly as `non_comparable`, cancels drops restored by
  later recoveries, tracks concurrent causes without double-counting, separates
  attested causes from unverified hypotheses while keeping `indeterminate` in
  the denominator, isolates denied assertions from positive FN counts, and
  reports optimistic recoverable recall upper bounds `k / (TP + FN)`, paired
  family-level bootstrap CIs (`seed=13`), and Cohen's kappa. Defaults to
  synthetic offline fixtures (`real_llm_executed=false`) under ADR-0060; real
  archived replay and blind human audit remain pending.
- **Event-grouping evaluation prototype (#1725).** Added the standalone
  pure-stdlib `evaluation/event_grouping_eval.py` harness, executable CLI
  (`scripts/eval_event_grouping.py`), report documentation
  (`docs/eval/event-grouping-eval-1725.md`), and unit/CLI tests
  (`tests/test_issue_1725.py`). Evaluates `current_triples`,
  `enriched_triples_1406`, and `event_grouped_roles` on frozen intermediate
  passages with separate `oracle_boundaries` and `predicted_boundaries`
  reporting, `no_coreference`/`no_time`/`no_extended_context` ablations,
  partial temporal intervals without date fabrication, explicit STIX
  projection-loss logging, one-to-one text-anchored matching without requiring
  explicit triggers from triple arms, explicit zero-denominator
  `not_measurable` handling, and paired family-level bootstrap CIs
  (`seed=13`). Defaults to bilingual FR/EN synthetic offline fixtures
  (`real_llm_executed=false`) under ADR-0060; no new STIX type is shipped and
  real annotated corpus evaluation remains pending under #933.
- **Offline L1-L5 detection evidence matrix (#1726).** Added a pure-stdlib
  read-only prototype (`evaluation/detection_evidence_matrix.py` and
  `scripts/eval_detection_evidence.py`) evaluating Sigma, Suricata, and YARA
  detection-rule evidence across five independent dimensions (L1-L5) with
  expiration, revision-mismatch, no-inference, and pseudonymized export checks.
  Existing artifact-level coverage scores and ADRs remain unchanged.
- **OpenCTI test stack: platform, worker and pycti 7.261224.0 (#1750, #1814).** Dependabot now proposes the
  platform and its worker together, and a test refuses two versions. The import check compares the Report's date to
  the millisecond OpenCTI keeps, and accepts that a surer object already in OpenCTI keeps its own markings
  (ADR-0144). Dependabot no longer proposes TypeScript 6.1 or later, which `typescript-eslint` refuses.
- **An exact quote is found again when the PDF cuts a word at the end of a line (#1759).** The checks of the
  relationships, the techniques, the entity types and the object properties compared the sentence of the model
  with a text where "com‑" and "panies" were two words, and said that the quote was not in the report. The
  sentence is also located, so it can be highlighted. This can change the bundles built from a justified PDF.
- **A long block without spaces no longer exhausts the memory (#1791).** GLiNER (Stage 2e) received a word whole,
  whatever its length. A report with an inline base64 image of 133,376 characters took 14.7 GB and was killed. Such a
  word is now cut into overlapping pieces within `GLINER_CHUNK_TOKENS`. The other reports are read as before.
- **CI runs the unit tests in six parallel shards (#1821).** The
  `Fast tests (lint + type check + unit tests)` check no longer runs about
  15,000 tests in one 35 to 48 minute job: one plan splits the test files
  across six runners, balanced on recorded timings, and the check fails unless
  every test the suite collects ran exactly once, the merged coverage meets the
  same floors, and every shard succeeded. Nothing changes for someone who runs
  CTIParsor; contributors find the procedure in `docs/validation.md`.
- **A report that succeeded is no longer logged as crashed (#1831).** The queue could stop a run between the moment it
  stored its result and its exit. The run now has 60 seconds to exit; after that it is stopped.
- **The "Reviewed only" export is now called "Accepted only".** It also ships what the auto-accept policy
  accepted, and the button says how many elements nobody read. The API identifier `reviewed_only` does not
  change; the downloaded file ends in `_stix_accepted_only.json`.
- **Correcting a row counts as reviewing it.** Changing the type, name, verb, ends or dates of a
  row that was accepted automatically makes the acceptance the analyst's.
- **The evidence label is no longer presented as a reliability level.** Measured on eight reports,
  `observed` relationships were right less often (0.138) than `reported` ones (0.282).
- **A malware, tool, actor or campaign the report says it did not observe is held for review.** "We did
  not observe Mimikatz" used to be accepted automatically and exported. The name is held with that
  sentence when every mention of it is denied; nothing is deleted.
- **`transformers` moves to 5.27.1, which fixes CVE-2026-145808.** The flaw is in the `transformers serve`
  command, which CTIParsor never runs. `huggingface-hub` moves to 2.8.0 with it. `gliner` goes back from
  0.2.29 to 0.2.24, because the later releases refuse this `transformers`. The new `kernels` package can
  run compiled code downloaded from the Hugging Face Hub: that is off unless `USE_HUB_KERNELS=YES` is set.
- **A non-breaking hyphen (U+2011) is now read as a hyphen by CyNER and GLiNER.** `transformers` 5.16 gave
  the models an unknown token instead. Scores can move slightly on PDFs that use it to split words.
- **A domain listed on its own is kept when it is also the host of a URL.** Stage 2 dropped every
  occurrence of a domain that any URL or e-mail of the report had as host. Only the occurrence inside
  the URL or the e-mail is skipped now. Run a report again to get its missing domains.
- **Air-gap installs now need a proof of where the bundle comes from.**
  `setup.sh --offline`, `check_offline_bundle_docker.sh` and
  `update_offline_corpora.sh` load nothing without
  `OFFLINE_BUNDLE_DIGEST=<sha256 of SHA256SUMS>` (printed by the packaging
  script), `OFFLINE_ALLOWED_SIGNERS=<file>` (bundles signed with
  `OFFLINE_SIGNING_KEY`) or `OFFLINE_ALLOW_UNVERIFIED=1`. A file that
  `SHA256SUMS` does not list is refused, and `bundle.env` is read as data.
  Unpack the bundle in an empty directory outside the source tree.
- **The `proxy` profile limits the request rate.** Each client address gets 10
  requests a second, with bursts of 1000, then `429`. Use a long generated
  password all the same.
- **Deployment files are stricter.** Nested `.env` files and `.secrets`
  directories stay out of the image build context (rebuild images you built
  from a checkout that held such files, and renew what they contained); the
  capture proxy blocks every destination range the application calls not
  public; `CTI_DB_PASSWORD` is blank in the environment of the containers that
  read `.env`; the CI service images are pinned by digest.
- **Documented: what stays readable inside a deployment.** LLM API keys show in
  `docker inspect`, and with the `monitoring` profile any container on the app's
  networks can read Prometheus.
- **Site-local IPv6 addresses are internal.** `fec0::/10` is refused as a destination of a page capture or of a push.
- **Size bounds on a report.** At most `MAX_REPORT_CHARS` characters of a
  report's text are read (default 10,000,000; a longer text is cut and the
  stage report says so), and the offsets kept per character take about a ninth
  of the memory they took. A PDF page is rendered to at most 40 million pixels,
  at a lower resolution or not at all when it is larger. A figure image above
  10 MiB is not sent to the vision model. A YARA rule above 64 KiB is left out,
  also from a baseline bundle, and at most 500 quoted detection rules of a
  report are checked.
- **The source file's name is written as plain text** in the Report's
  `original_document` reference, and the Navigator layer's comments write URLs
  defanged.
- **A missing `google-re2` is logged as a warning, and the drop-folder inbox
  reads regular files only.**
- **Lists and names quoted in prompts are data.** The lists made from the report or from an earlier answer
  are enclosed between marker lines, like the report itself, and a quoted name stays on its line. The page
  text given with a figure is prepared the same way. Prompts change, so the prompt fingerprint and the figure
  prompt version change: earlier scores describe the earlier prompts.
- **A technique nobody checked goes to review.** With `TTP_MODE=verify`, a technique whose check failed, could
  not be read or gave no single verdict is held for review; it used to be exported.
- **Only ATT&CK and CAPEC ids become references.** An id written any other way is dropped, and the technique
  keeps its name.
- **A new password or a change of role now ends what was granted before.** `set-password` (and the
  administrator's password form) revokes the account's API tokens, and a change of role, by an
  administrator or from the identity provider's groups, ends its sessions and revokes its tokens; so does
  removing every mapped group.
- **An OIDC account must have signed in recently.** Its sessions and API tokens are refused more than
  `OIDC_ROLE_MAX_AGE_HOURS` (default 24) after the last sign-in: a script using such a token stops
  until the owner signs in again.
- **Bundle rebuilds are bounded.** A worker runs `REBUILD_MAX_CONCURRENT` of them at a time (default 1), and
  the API as many `sync=1` ones: beyond, 429 with `Retry-After`.
- **TAXII: `TAXII_TLS_VERIFY=false` alone is refused.** Pin the certificate with `TAXII_CERT_SHA256`,
  or set `TAXII_ALLOW_INSECURE_TLS=1`.
- **Credentials are kept out of logs, answers and progress events.** Provider errors, git errors and
  corpus addresses are redacted, and an unreadable model answer is no longer quoted in the log. The
  `done` event of a failed run gives the error type; the detail is in the server log.
- **A name in `LLM_LOCAL_HOSTS` must resolve to private or loopback addresses.** One that does not
  resolve, or resolves elsewhere (a global IPv6 address included), is treated as external: put the
  server's private IP address in the base URL. 100.64.0.0/10 is accepted for a listed name.
- **The progress stream, the detection-rule ZIP export and the rule lookup are rate limited.**
- **A rule's source is linked only when it is an http(s) address.**
- **A webhook event id with a `.` is neither signed nor accepted.**
- **`scripts/download_attack.py` without `--release` now fetches the default track's release**, checked
  like `--release`, instead of the unverified latest bundle. A corpus entry may pin its tarball with
  `sha256:`.
- **A third export keeps only what an analyst accepted.** `?mode=human_only` ("Human-reviewed only" on the
  Review page, `EXPORT_MODE=human_only`) leaves out everything accepted automatically, inferred or pinned.
  It is empty until someone reviews the report.
- **Playwright moves to 1.66.1, which fixes CVE-2026-143945 (critical) in the Node.js it embeds.** Node.js goes
  from 26.15.0 to 26.15.1 in both images. The Chromium that captures URLs goes from 160 to 161 with it. Pull or
  rebuild the images to get the fix.
- **Queue: a rebuild whose worker thread cannot start is handed back, and the heartbeat only stamps rebuilds with a live thread (#1230).**
  If `threading.Thread` construction or `start()` fails after the rebuild was claimed `running`, the row is set back to
  `pending` (conditional `UPDATE … WHERE status='running' AND worker_id=?`) and the handle is dropped, so the lease
  expires and `requeue_orphan_rebuilds` can take it again; the give-back no longer NOTIFYs (no claim→fail→notify hot loop
  across workers). `heartbeat_rebuilds` accepts `only_job_ids`, and the loop only heartbeats rebuilds present in
  `running_rebuild_ids`: a `running` row without a live thread is no longer refreshed forever.
## [1.1.0] - 2026-12-21

CTIParsor 1.1.0 is the first minor release of the 1.x line: everything merged on `main` since 1.0.0
(245 pull requests). No stable surface changes incompatibly: `contract/` at v1.0.0 and at this release differ by
558 entries, all classed `compatible` by `scripts/contract.py` (no `breaking`, no `default`). Highlights: two
container images from one commit (`api` and `worker`, ADR-0133); export to OpenCTI from the review page with a
preview (ADR-0136) and a TAXII 2.1 push client (ADR-0137); the extraction scope by STIX type (ADR-0117);
paginated search across reports (ADR-0115); merge and split of entities (ADR-0126); related reports (ADR-0131);
aliases and rich object properties (ADR-0132, ADR-0139); office formats PPTX, XLSX, CSV (ADR-0113); confidence
as a capped producer score (ADR-0134); a versioned documentation site (ADR-0141); and the fixes planned for
1.0.1, which was never published.

**Upgrade notes.** Back up first: migrations v0023 to v0031 run at the first start, and 1.0.0 then refuses to
start on the database. `.env` now pins two images by digest, `CTI_IMAGE` and `CTI_WORKER_IMAGE`: take both digests
from these notes and follow [docs/upgrading.md](docs/upgrading.md#from-one-release-to-the-next). One default of
the exported bundle changes: Stage 4b's ATT&CK reference-grounding edges are withheld (#666); restore them with
`"completion": {"reference": true}` in the relationship policy. Confidence values are capped by producer (#934).
Stored bundles are marked stale and a finalize rebuilds them; until then a bundle stored by 1.0.0 is served with
`x_ctiparsor_validation` and `x_ctiparsor_export_mode` added to its Report (ADR-0111), its stored bytes
unchanged. Every new setting keeps the previous behaviour by default (`contract/config.json`, `.env.example`).
The published images carry no spaCy model, as 1.0.0 did not: Stage 2's spaCy named-entity recognition is off on
a Docker install, and each report now says so with Stage 2 `degraded` (#982); the measurement below ran from a
development environment with `en_core_web_sm`.

**Measurement.** The in-house gold set (8 reports, gold v2), scored from the exported bundle, 1.0.0 then 1.1.0
(precision / recall / F1): stated relationships 0.057 / 0.400 / 0.100 then 0.223 / 0.450 / 0.298 (false
positives 2,107 then 503); ATT&CK techniques 0.628 / 0.642 / 0.635 then 0.790 / 0.642 / 0.708; IoCs 0.390 /
0.667 / 0.492 then 0.502 / 0.639 / 0.562; malware F1 0.355 then 0.367; threat actors F1 0.400 then 0.408; tools
0.647 / 0.538 / 0.587 then 0.686 / 0.496 / 0.576; campaigns 0 both times. Two recalls drop: tools by 0.042 (5
fewer found) and IoCs by 0.028 (7 fewer found); neither is analysed yet. The two runs do not use the same model:
1.0.0 ran Qwen3.8 27B (NVFP4), 1.1.0 ran Qwen4 35B-A3B (MXFP8) with vision off, both on vLLM at temperature 0
and seed 13, so the differences mix the release and the model. Runs `qualified-vllm-inhouse-2-gold2-20261221`
(the 1.0.0 run re-scored on gold v2) and `inhouse-rel-1.1.0-b60d6d07`.

- **Security: requests that carry an API key never follow a redirect (#1195).** The LLM diagnostic and the
  vision (VLM) clients no longer follow an HTTP redirect when the request holds a key, so a redirecting endpoint
  cannot receive the credential on another host. Covered by `tests/test_issue_1195.py`.
- **Stages 3d and 3t no longer fail on a server that wants an object at the root of a JSON schema.** Their
  answers are lists. Since #955 the OpenAI-compatible providers (vLLM, Ollama, LM Studio, Mistral, Gemini) were sent
  that list as a `response_format` schema, which a server enforcing OpenAI's rule refuses with a 400, losing every
  3d and 3t call. These two calls are now sent without a schema and parsed and repaired as before #955; every other
  call keeps its constraint, and Anthropic keeps `output_config.format`. The run settings list `verify_3d` and
  `type_3t` under `json_schema.calls` only where they are constrained, so a checkpoint does not resume across the
  change. Covered by `tests/test_array_root_json_schema.py`.
- **Stage 2e GLiNER windows are sized in tokens under the model's 384-token limit (#1245).**
  With a tokenizer available, chunks are built token by token under `GLINER_CHUNK_TOKENS` (default 320, overlap
  `GLINER_OVERLAP_TOKENS` 64) so no band of a chunk is left unread; `GLINER_CHUNK_TOKENS=0` falls back to the old
  character windows, and an unread share above `GLINER_UNREAD_WARN_RATIO` (0.05) is reported in the stage note.
  Bundle-affecting (BUNDLE_AFFECTING). Covered by `tests/test_issue_1245.py`.
- **Renaming an entity via PATCH value now re-points its relationships in the same transaction (#1254).**
  A rename answers 409 on an alias collision with an existing value or when a shipping bundle relationship still
  references the old value, instead of orphaning the relations. `changeType` also reports superseded failures
  distinctly, and the dead `edit` popover mode / unused `deleteEntity` client were removed. Covered by
  `tests/test_issue_1254.py` and `Review.issue1254.test.ts`.
- **Async finalize no longer reports "Completed" when the rebuild failed or timed out (#1256).**
  `waitForBundleCurrent` results are now checked and the job status re-read from the server before marking the bundle
  current/completed; a failed or timed-out rebuild keeps the stale state and alerts instead of showing "Completed".
  Covered by `frontend/src/pages/Review.finalizeOutcome.test.ts` and `useDebouncedFinalize.outcome.test.ts`.
- **Blind 3d verification keys by verb, keeps quotes, and the verification flags join the stage 3 fingerprint (#1269).**
  Blind items are keyed by (source, verb), an earlier non-empty quote is no longer overwritten, `context` is emitted,
  blind+hold_non_statement no longer holds 100% of claims, flags are read at call time and `stage3_settings` carries
  them. Default flags off: default bundles unchanged (BUNDLE_AFFECTING). Covered by `tests/test_issue_1269.py`.
- **`GET /api/jobs` now exposes `entity_count` and `relationship_count` per job (#1272).**
  The list computes the same counts as `GET /api/jobs/{id}` with one grouped COUNT per table restricted to the page,
  so the Dashboard KPI and Kanban cards show real numbers instead of 0 / "awaiting extraction". Additive response
  fields (no contract break). Covered by `tests/test_issue_1272.py`.
- **Role-gated UI controls are hidden from unauthorized users (#1273).**
  The coverage ZIP export requires write access, Revalidate is not offered in read-only mode, and the dashboard Delete
  button only appears when the API's `can_delete` (now exposed per job in `GET /api/jobs`, additive) allows it —
  readers and other analysts' reports no longer trigger 403s. Covered by `tests/test_issue_1273.py` and vitest suites.
- **Seven small confirmed defects fixed (#1275).**
  Detection artifact matching is whole-word (CamelCase aware) instead of substring, `license: null` no longer crashes
  rule building, the progress SSE stream accepts `cancelled`, an empty upload answers 400 (was 500), the CLI exits
  non-zero when the TAXII push had failures, `/graph/:jobId` is keyed by job, the debounced-finalize timer is nulled
  on cleanup, and SECURITY.md names CIRCL (not NVD) for the stage 2f lookup. Covered by `tests/test_issue_1275.py`.
- **CI: a new commit on a pull request cancels the runs of the commit it
  replaces.** The CI, CodeQL and Fuzzing workflows no longer queue checks for
  commits nobody will merge. Runs on `main`, scheduled runs and releases are
  never cancelled.
- **Each change has its own changelog file, `changelog.d/<issue>.md`.** Every pull request used to add its
  entry at the same place in `CHANGELOG.md`, so each merge put the others in conflict.
  `scripts/release.py prepare` moves the files into the release's section and deletes them.
- **PostgreSQL back to 18 (#1204).** A Dependabot bump (`5924a8d8`, 2026-11-28) had moved the `postgres`,
  `backup` and `backup-init` images to `postgres:19-alpine` without a data move, while CI, the docs and
  `scripts/db_upgrade.sh` stayed on 18: an existing stack stopped at its next start (the 19 image starts an
  empty cluster beside the 18 one in `pg-data-18`). The three images are back on `postgres:18-alpine` at the
  digest `scripts/db_upgrade.sh` pins, and Dependabot no longer proposes a new PostgreSQL major: a major is a
  data move, tested and announced as its own change (ADR-0076). **If you started a new install from `main`
  between 2026-12-15 and this change**, its data is in a PostgreSQL 19 cluster that 18 cannot read: before
  pulling, `pg_dump` it with the 19 image, then restore it into 18 (docs/upgrading.md), or keep your local
  `compose.yaml` on 19 until a tested 18 → 19 move ships.
- **Versioned documentation site on GitHub Pages (#943, ADR-0141).** Built with MkDocs, Material for MkDocs
  (`theme.font: false`, light/dark palette, built-in search), and `mike` (`mkdocs.yml`, `strict: true`,
  `docs/index.md`) under seven audience sections with dynamically populated ADR, evaluation, and release
  navigation. Build-time hooks (`scripts/mkdocs_hooks.py`, stdlib-only at import time) filter `docs/` to
  git-tracked files (`git ls-files -z -- docs/`) while preserving theme assets, virtually mount root project docs
  (`ROADMAP.md`, `CHANGELOG.md`, `SECURITY.md`, `TESTING.md`, `CONTRIBUTING.md`) under `project/`, render
  `contract/openapi.json` (1,909 entries across 100 operations) offline to `api-openapi.md` plus downloadable
  `openapi.json` without importing `api.main` or installing FastAPI, inject GitHub-compatible heading anchors
  (`github_slugify`), and rewrite repository-relative and `exclude_docs`-tracked links in memory without
  modifying source files (`docs/gazetteer-ordinary-words.md` `../data/` links become inline code; broken
  internal `docs/` links still fail strict builds). Dedicated hash-locked toolchain in
  `requirements/requirements-docs.txt` / `.lock.txt` (`scripts/lock.sh`, `scripts/check_requirement_floors.py`),
  excluded from the `api` and `worker` Docker images. `.github/workflows/docs.yml` runs `check_doc_links.py` and
  `mkdocs build --strict` on every PR (no `paths:` filter), deploys `dev` on `main` and `X.Y` / `latest` on
  stable `vX.Y.Z` tags via `mike` and a `$GH_TOKEN` `credential.helper`, with strict `git ls-remote` probing.
  Manual maintainer setup after merge: enable GitHub Pages on `gh-pages` and set the repository `homepage` to
  `https://stixaly.github.io/CTIParsor/`.
- **A database down during a rerun failure no longer answers 500 (#1199, suite de #1115).** The error path of
  `POST /api/jobs/{id}/rerun` wraps the status re-read and the child discard: if PostgreSQL stays unreachable
  the route answers 503 and deletes the child job's files instead of leaving them on disk.
- **An unreadable `entity_overrides` store now refuses the bundle build (#1198, suite de #1128).** Finalize,
  rebuild and on-demand export raise before anything is stored or exported when the overrides read failed: no
  bundle is written with a name the analyst denied, the rebuild row lands in `failed` with a retryable
  reason, and `/metrics` exposes the counter `ctiparsor_overrides_read_failures_total`.
- **Role classification no longer drops Indicators on `targeted` sentences (#1196, ADR-0116).** A `target*` verb
  governing another noun of the sentence now yields `undetermined` (review) instead of `victim`, and the
  malicious cues gained `beacon(ed|ing)?`, `lured to`, `redirected to` and bare `phishing`, so a phishing page
  or a C2 beacon keeps its Indicator. Bundle-affecting (BUNDLE_AFFECTING): indicators can be regained where a
  malicious cue co-occurs with `target*`.

- **A relationship's assertion status survives the whole worker path (#1194, ADR-0119).** The worker INSERT
  now writes `relationships.assertion_json` and the finalize rebuild reloads it, so a relation marked
  `denied`/`hypothetical`/`past`/`named_third_party` by stages 3/3d — or patched by an analyst — ships in the
  bundle with that status (`x_assertion_polarity`) instead of being rebuilt as `affirmed`, and the value
  pushed to OpenCTI/TAXII matches the bundle. Bundle-affecting for jobs already stored (BUNDLE_AFFECTING).
- **`POST /api/jobs/{job_id}/finalize` is rate-limited (#1182, #697).** 10 per minute per authenticated user
  (per client address without auth), like the other costly write routes: the 11th finalize in the window
  answers 429 with `Retry-After` and inscribes no `rebuild_jobs` row. The 429 response is now declared in
  the route's OpenAPI responses (`contract/openapi.json`, additive).

- **Intrusion sets no longer receive threat-actor-only STIX properties (#1255).**
  `PROPERTIES_BY_STIX_TYPE["intrusion-set"]` listed `threat_actor_types`, `sophistication` and `roles`, which do not
  exist in the STIX 2.1 intrusion-set schema; they are removed (ADR-0139 amended) and a guard test now asserts every
  governed property exists in its `stix2.v21` class and embedded schema, so a bundle stays `validated` without
  out-of-schema keys. Covered by `tests/test_issue_1255.py`.
- **Release notes past 100,000 characters list bold-titled bullets too.** `scripts/release.py notes` took
  them for the opening text, kept them whole and refused the release.
- **Review page keeps its export actions after a reload of a completed report (#1257).**
  The Download STIX / Export to OpenCTI / Reviewed-only actions are now derived from
  `(reviewCompleted || job.status === "completed") && !bundleStale` instead of transient state only, so reopening a
  completed report shows them again. Covered by `frontend/src/pages/Review.reload.test.tsx`.
- **Deleting a report from the dashboard now asks for confirmation and ignores double clicks (#1240).**
  Like cancelling a run, `handleDelete` confirms with the file name first, and the Delete/Cancel/Rerun buttons are
  disabled while their mutation is pending, so a double click no longer sends a second DELETE that 404s with a
  misleading alert. Covered by `frontend/src/pages/Dashboard.test.tsx`.
- **Rich STIX object properties, each value only when the report states it with its sentence (#975, ADR-0139).**
  `is_family` is no longer hardcoded `true` and `indicator_types` no longer hardcoded `malicious-activity`: values
  come from a deterministic lexicon over the object's mention sentences or one closed enumerated LLM question per
  entity, each value carrying its localized citation (`x_ctiparsor_citations`, covered by the mapping ledger) and
  pinned to the STIX 2.1 vocabulary plus documented extensions; out-of-vocab values are refused and counted.
  Aliases stay under ADR-0132 (ATT&CK spellings only — no unwanted OpenCTI merge on import). The review UI shows and
  cites each value on the entity card. Kill switches `OBJECT_PROPERTIES` / `OBJECT_PROPERTY_<NAME>` (not
  rerun-overridable). Contract and stage 4 reference fixtures regenerated.
- **Rejecting a baseline observable now drops every object that references it (#1258).**
  `merge_baseline` propagates the rejected/excluded set transitively through all `_ref`/`_refs` fields (a
  network-traffic whose `dst_ref` points at a rejected IP is dropped and ledgered `baseline_rejected`), and lint L01
  now checks SCO ref fields (`src_ref`, `dst_ref`, `resolves_to_refs`, …), so no dangling ref ships in a bundle
  reported `validated`. Bundle-affecting (BUNDLE_AFFECTING). Covered by `tests/test_issue_1258.py`.
- **A long extension name no longer stalls STIX validation.** stix2validator 3.3.1's schemas name a custom
  extension with `^([a-z][a-z0-9]*)+(-[a-z0-9]+)*\-ext$`, which backtracks exponentially on a run of letters
  that does not end in `-ext` (22 letters inside an observed-data object: 10 s; the baseline intake fuzzer timed
  out on 67). Stage 5 now refuses such a key before the schemas, with an equivalent pattern that cannot
  backtrack: the verdict is the one the schemas give (`additionalProperties: false`), reached at once.
- **Two-pass relationship extraction measured, kept opt-in only (#964, ADR-0140).** Behind
  `TWO_PASS_RELATIONS` (default off): step B builds candidate pairs from co-presence (same
  sentence, then same paragraph, a STIX-specific verb required, capped by `TWO_PASS_PAIR_CAP`)
  and step C classifies them in groups of `TWO_PASS_GROUP_SIZE` with a constrained verdict schema;
  a verdict whose quote is not in the text or whose direction/verb/label is outside the enum is
  dropped and counted, never repaired, and pair relationships still go through the 3d verification.
  Published A/B on the in-house reports (neutral witness `TWO_PASS_RELATIONS=false`, seed 964):
  two-pass loses precision AND recall at +66 % LLM calls (F1 0.042 vs 0.136), so the default stays
  free-form extraction. The four flags are recorded in the run config, `.env.example`,
  `contract/config.json` and the stage 3 checkpoint fingerprint; no bundle change with the mode off.
- **Six opt-in form variants for the 3d verification, measured (#962, ADR-0138).** New bench
  `evaluation/verify3d_forms.py` with published tables (`docs/eval/verify3d-forms-2026-12-18.md`, 89 items, neutral
  witness, seed 962): batch 40 stays the default — batch 1 costs 18× calls for the same stopped FPs. Retained
  combination, all off by default: `STIX_VERIFY_BLIND` + `STIX_VERIFY_PARAGRAPH_FIRST` + `CONSENSUS_DISAGREE_REVIEW`
  (a 3e disagreement sends the relation to review). The five flags are recorded in the run config, `.env.example`,
  `contract/config.json` and the stage 3 checkpoint fingerprint; the prompt fingerprint covers every variant.
  No bundle change with the flags off.
- **Document-level coreference resolution, off by default (#951).** 27.8 % of the in-house stated relations carry
  an anaphoric quote (89/320; 26 typed). Measured with a neutral witness (`COREF_RESOLUTION=off`, seed 951): the
  `llm` mode — one document pass, offsets verified in code, ambiguous anaphors always to review — raises
  correctly-resolved typed anaphors 3→9 at t=0 with no new mis-attachment; the `local` rules mode is rejected.
  Shipped behind `COREF_RESOLUTION=off|local|llm` (default off), recorded in the run config, `.env.example`,
  `contract/config.json` and the stage 3 checkpoint fingerprint; the resolution chain stays in the evidence
  (`coref_chain`, rendered by the Why).
- **TAXII 2.1 push client for validated STIX 2.1 bundles (#1023, ADR-0137).** In-house client (`api/taxii_client.py`)
  built on `httpx` and the pinned-socket SSRF transport of `api/opencti_client.py` (no new external dependencies;
  `cabby` supports TAXII 1.x only). Configured strictly via environment variables (`TAXII_SERVER_URL`,
  `TAXII_COLLECTION_ID`, `TAXII_API_ROOT`, `TAXII_AUTH_TYPE`, `TAXII_AUTH_FILE`, `TAXII_MAX_TLP` default `GREEN`,
  `TAXII_ALLOWED_HOSTS`, `TAXII_DEV_ALLOWLIST`, `TAXII_TLS_VERIFY`, `TAXII_CERT_SHA256`, `TAXII_TIMEOUT_S`,
  `TAXII_MAX_ATTEMPTS`, `TAXII_RETRY_BACKOFF_S`, `TAXII_MAX_REDIRECTS`, `TAXII_BATCH_SIZE`,
  `TAXII_MAX_RESPONSE_BYTES`, `TAXII_MAX_BUNDLE_BYTES`; no change to `export_destinations`/`export_jobs`). Performs
  `/taxii2/` discovery (rejecting cross-origin `api_roots`), `can_write` collection verification, and batched
  `POST /collections/<id>/objects/` (`application/taxii+json;version=2.1`, 200/202 Status parsing), relying on
  deterministic UUIDv5 IDs (ADR-0066) for server-side deduplication and pushing the full bundle on `enrich` jobs
  (ADR-0090). Enforces `bundle_validation == "validated"` (ADR-0084), fail-closed TLP on both job and STIX bundle
  markings, SSRF IP/scheme pinning with `trust_env=False`, post-handshake leaf cert SHA-256 pinning, and
  `O_NOFOLLOW` `chmod 600` auth files. Exposed via `POST /api/jobs/{job_id}/push/taxii` (`TaxiiPushResponse`, role
  `analyst`, `10/minute`, `audit_events`) and `main.py --push-taxii`, with `fuzz/fuzz_taxii_response.py` (5 corpus
  seeds) and updated `contract/{openapi,cli,config}.json`. TAXII 2.1 server, pull/polling, and channels (#701)
  remain out of scope; live integration against OASIS `medallion` and OpenCTI TAXII 2.1 is pending.
- **Native PostgreSQL job and rebuild queue with `FOR UPDATE SKIP LOCKED`, `LISTEN/NOTIFY`, and server clock (#1062, ADR-0046).**
  `claim_next_queued` and `claim_next_rebuild` (`api/queue_loop.py`) now claim rows via atomic CTEs with
  `FOR UPDATE SKIP LOCKED`, backed by composite index `idx_jobs_status_created` on `jobs (status, created_at)`
  (migration `v0032_jobs_queue_index`). Enqueueing transactions (`run_pipeline_async`, `start_job`,
  `_enqueue_rebuild`, and requeue/settlement paths) emit empty-payload `pg_notify` events on
  `ctiparsor_job_queued` and `ctiparsor_rebuild_queued`; `WorkerLoop` waits via `selectors.DefaultSelector()` on
  the autocommit `LISTEN` socket and a `stop()` wakeup pipe, falling back fail-soft to `WORKER_POLL_S` (2.0 s)
  with secret redaction on error logs. All claim, heartbeat, lease-expiry, and `worker_heartbeats` pruning
  timestamps now use PostgreSQL `NOW()` (`_PG_NOW_ISO`, `NOW() - make_interval(secs => ?)`), eliminating worker
  clock-skew sensitivity. On a 3-worker micro-benchmark (`ctiparsor_f1062`, 12 jobs, `poll_s=2.0`), claim latency
  dropped from median 2257.5 ms (p95 2894.3 ms) poll-only to median 13.9 ms (p95 28.9 ms).
- **ATT&CK exact-id gap diagnosed; parent fallback measured and shipped behind a flag, off by default (#935, #981).**
  `docs/eval/ttp-exact-id-935-981.md` + `python -m evaluation.ttp_exact_errors`: on AnnoCTR dev the parent/exact
  gap is mostly an annotation convention (129/129 gold ids are parent-level); the parent-fallback rule lifts exact
  F1 +0.144 (paired 95% CI [+0.078, +0.214]) with parent F1 unchanged, and ships behind `TTP_PARENT_FALLBACK`
  (default off; the three TTP flags are captured in the run config, `.env.example`, `contract/config.json` and the
  stage 3 checkpoint fingerprint). #981: a definitions-load failure is now fail-visible on the selection, and
  budget-dropped candidates are traced per chunk in the review.
- **Diagnostic of the null campaign F1 and the malware/actor false positives (#936).** New read-only tool
  `python -m evaluation.campaign_fp_936 --run <run>` with the published tables (`docs/eval/campaign-fp-936.md`):
  11 of the 12 gold campaigns are extracted but re-typed malware (CyNER/spaCy), 1 is removed by ADR-0092; the
  372 FP malware/actors split by production source (CyNER 248, spaCy 70, gazetteer 23, LLM 23, alias 5, IoC 3),
  with measured candidate corrections.
- **Co-mention actor×target edges are identified inferences, off by default (#667, ADR-0135).** The actor×target
  product edges (origin `targeted_location`) are stamped `x_inference_rule="co-mention:actor-target-lists"` and
  `x_evidence_label="inferred"`, leave the Report `object_refs`, and are marked `outside_report` in the ledger,
  behind the policy flag `completion.comention_identify` (default off, validated as a boolean). Cited relations,
  explicit pins, IoC associations, engine edges and baseline objects are preserved. TP/FP/FN per method are
  published in ADR-0135: the product shipped 1 385 edges with TP 0 on the measured run.
- **The image's Playwright moves to 1.66.0, for 17 Grype alerts (Code scanning 133 to 149).** Its driver
  embeds Node.js 26.15.0 in place of 26.13.1, the version Grype gives as fixed (4 high, 12 medium, 1 low).
  Only that pin moves in `requirements.lock.txt`. The image's Chromium follows the package: 159.0.8154.6 →
  160.0.8195.19.
- **The accepted CPython alerts were reviewed again for 3.14.11 (Code scanning 119 to 126).** The eight left
  are fixed in 3.15 or 3.16 only, and none is reachable or exploitable from CTIParsor: the reasons are in
  SECURITY.md, each with its rule in `.grype.yaml`. Grype no longer reports CVE-2026-12345, CVE-2026-124249
  and CVE-2026-119170 for this version: their rules and reasons are removed.
- **Two Docker images from one commit: `api` and `worker` targets (#1067, ADR-0133).** One Dockerfile, two build
  targets sharing layers: `api` 2.07 GB (light venv, Chromium, UI) and `worker` 3.51 GB (full ML venv, no UI/Chromium)
  versus 4.31 GB for the single image before; hardening identical on both. Hash-locked `requirements-api.lock.txt`
  is a strict subset of the full lock. CI builds, scans, smoke-tests and publishes both images from the same commit
  (`ghcr.io/<repo>` and `<repo>-worker`); compose pins both by digest (`CTI_IMAGE`/`CTI_WORKER_IMAGE`); the offline
  bundle ships both. `make docker-build` builds `app worker`.
- **Confidence is now a capped producer score, measured and documented (#934, ADR-0134).** Reliability curves and
  ECE are published per layer/source/band (`docs/eval/confidence-calibration-2026-12-17.md`) and reproducible with
  `python -m evaluation calibration` from an existing run. Any non-`stated` production mode — including unknown
  ones — fails closed at 0.89, and an LLM relationship without a cited sentence never reaches the 0.90
  auto-accept tier; the 90–100 band measured 0.347 precision before, 0.351 after the cap on the same run.
- **LLM outputs are constrained to a per-call JSON schema where the provider supports it (#955).** One schema
  per call (extraction, document pass, 3d verification, 3f selection, 3t typing), built from the pydantic models
  with closed enums (relation verbs, roles, ATT&CK ids limited to the call's candidates); the provider-specific
  parameter was verified in each provider's documentation and the path used is recorded in the run config.
  Kill-switch `LLM_JSON_SCHEMA` (default on, captured in the run config). Repair/salvage guards are kept, and no
  prompt text changed, so the exported bundle is unchanged.
- **Context protocol for claim verification, off by default (#670).** The 3d verifier is now asked for the
  context of each quoted claim (statement, denied, partial negation, recommendation, citation, example); with
  `STIX_VERIFY_HOLD_NON_STATEMENT=true`, non-factual claims are held (ADR-0082) instead of shipped as
  affirmed. The flag is captured in the run config, `.env.example` and `contract/config.json`. Reclassification
  of the 36 historical negative cases is published (`evaluation/negative_cases.py`, 17/36 violated, train/dev
  split per ADR-0060).
- **Observables read only in figures get a distinct source and confidence (#958).** An IoC whose mentions all
  come from a figure/table block now carries `source=figure:N` and confidence 0.85 (below the 0.90 auto-accept
  threshold), recorded in the MappingLedger on every path; forged figure sentinels cannot steal a real block.
  Published diagnostic (`docs/eval/ioc-fp-causes-958.md`): dominant false-positive cause is figure/OCR
  reading; rule-based roles keep reference/victim/diverted-service values with 0 gold IoC lost.
- **The entity-overrides exclusion list is re-read per bundle (#1128).** `_load_active()` no longer caches
  across bundles: a `deny`/`promote` row activated by another process is seen at the next run and finalize
  without a restart, and a failed read is never cached (warning when a store is configured). One snapshot per
  bundle (RLock-guarded) keeps a single version of the list for the whole bundle; the gazetteer rebuilds from
  the same snapshot; an unreadable list is flagged in the Stage 2b report; secrets are redacted from error
  messages. Measured cost: ~5 ms per re-read for 5 000 active rows.
- **Cancel a queued or running job (#1150).** `POST /api/jobs/{id}/cancel` (analyst, 10/minute) gives a queued or
  processing job the final status `cancelled`, with its `done` event, in one transaction; any other status answers
  409. Any analyst may cancel any report (shared team space, ADR-0097); the audit log keeps who did. A queued job is
  never claimed again. A running one stops: its subprocess re-reads the job at most every 5 seconds (measured
  6–8 s from the cancel), and the queue loop terminates what is left (terminate, 5 s, then kill), also when the
  report was deleted after its cancel. A result that arrives late writes nothing over the cancel, and crash
  recovery never requeues a cancelled job. The source document is kept (only the LLM checkpoint is removed): a
  cancelled report can be run again or deleted, not edited or finalized. The dashboard has *Cancel* (with a
  confirmation) on queued and running reports and *Run again* on cancelled ones; the progress dialog says
  *Cancelled*. No migration.
- **Export to OpenCTI from the review page (#1142).** An analyst opens *Export to OpenCTI* next to *Download
  STIX* (hidden for a reader, disabled with its reason when the bundle is not validated), picks an administered
  destination, previews it, then confirms. The export sends the previewed bundle's SHA-256 and answers 409 if the
  bundle changed since, before any network call; the dialog then asks for a new preview. Names coming from
  OpenCTI are shown as text, and a failed export shows a fixed message, never OpenCTI's answer. A new
  `GET /api/export/opencti-destinations` gives an analyst each destination's name and TLP ceiling only, never its
  URL. Not run against a live OpenCTI from the browser.
- **Preview an OpenCTI export before sending it (#1142, ADR-0136, API only).** `POST
  /api/jobs/{id}/export/opencti/preview` reads the destination, never writes to it, and says for each named object
  of a validated bundle whether the export would create it, join one existing object (its id and name are given),
  meet several objects or another type, or could not be checked. A failed, partial, contradictory or over-budget
  read is "unverified", never "new". Threat actors, intrusion sets, campaigns, malware and tools are covered;
  sectors and locations are "unverified" because the push does not yet send them as OpenCTI stores them. Lookups
  were checked on OpenCTI 7.261210.0 for an existing name, an alias, two homonyms and a new name; the comparison
  with a real push, and OpenCTI's case and accent folding, are not yet verified there.
- **Community files (#941).** A code of conduct (Contributor Covenant 2.1; reports go through a private security
  advisory titled `Conduct:`, never published), `CITATION.cff`, `CODEOWNERS`, `SUPPORT.md`, `GOVERNANCE.md`,
  `.editorconfig` and an optional `.pre-commit-config.yaml`. CI stays the reference. Dependabot keeps the hooks
  current except ruff and reuse, which run the version the CI lock installs: a Dependabot bump of either had made
  the hook drift from CI (#1176).
- **Several analysts at once, qualified on a synthetic report (#1040).** Tests against PostgreSQL and a browser
  journey with two analysts and a reader cover shared decisions, overlapping writes, a decision made during a
  finalize, private tokens, sign-out, report deletion and the audit trail. On the same row, the last decision
  wins and both are journaled. The recipe, its results and its limits, including a known defect when a report is
  deleted during a review, are in docs/releases/multi-analyst-qualification.md.
- **Aliases of actors, malware and tools (#975, ADR-0132).** A report that says "Cozy Bear" ships `APT29` with
  the alias `Cozy Bear`; the object's `name` and `id` do not change. Only ATT&CK spellings of the same object that
  the report writes count: "APT29 (aka X)" adds nothing when ATT&CK does not know X. Ambiguous names, names of
  another object in the bundle, and names rejected, held for review or on the deny list are refused, each with its
  reason in the mapping ledger (`object_aliases`). Importing an alias can rename an object that OpenCTI holds
  under that name. Existing bundles get their aliases at the next finalize.
- **Performance regressions can be measured (#686).** `scripts/perf_bench.py` times eight pipeline functions on
  synthetic data, without a model, a database or the network, and compares two runs made on the same machine.
  A test fails when the CPU time of one of them grows much faster than the size of its input. A separate command
  runs the pipeline on a report with the local models and records its duration and peak memory. These figures
  are not production performance (docs/performance.md).
- **Local sessions work behind the proxy password gate (#1113; frontend of #1098).** With
  `AUTH_MODE=local` and the shipped nginx `auth_basic`, login succeeded but every following
  request answered 401: the browser's `Authorization: Basic` made the app ignore the session
  cookie. nginx now forwards `Authorization` only when it is a Bearer token, and the app only
  reads a Bearer header; the session cookie decides otherwise. API tokens still work and a
  forged `X-Forwarded-For` still grants nothing (docs/deployment.md). Coverage also reads the
  ATT&CK index of the release the report declares, and object URLs are revoked in
  `try/finally` at every download site (#1098).
- **A worker killed mid-work, including during a bundle rebuild (#1050).** The ingestion's export file was written
  in place, so a worker killed while writing it left a truncated file; it is now written beside and renamed, like
  the rebuild's, and an interrupt no longer leaves the temporary file behind. **A new export file is now 0600**
  (owner only; it followed the umask, usually 0644); a replaced one keeps its mode. Tests kill a real process after the
  rebuild has written its file and before it is published: the previous bundle is still served, the reviewed
  decisions are kept, and after the lease expires the real code reclaims the rebuild and publishes it once; three
  expired attempts put it in quarantine with a reason. The failure recipe gains `worker-killed-rebuild`, and
  `worker-killed` now proves the claim was interrupted and the worker came back; `restore-drill` drops its
  database and deletes its files even when a step fails. Not yet replayed on Docker. docs/operations.md gives the
  procedure after a killed worker, and the known window between the file rename and the database commit.
- **OpenCTI export of a report deleted at the same moment (#1139).** The export answered 500. It now answers 404,
  and nothing is sent if the report was deleted before the push. If it is deleted during the push, the answer
  says that objects may already be in OpenCTI, no other attempt is made, and the log records what happened.
  The push in progress is not interrupted, and deleting a report removes nothing from OpenCTI.
- **Export, queue and rerun bugs fixed (#1092, #1114, #1115; backend of #1098).** A GraphQL
  mutation result of `null` is refused with its reason, never counted as imported, and each
  STIX type uses its typed mutation (`indicatorAdd` keeps `valid_from`, `groupingAdd` sends
  `context`, threat-actor by class, artifact with `hashes` or `url`) (#1092). The queue count
  and the transition to `queued` share one advisory lock, so simultaneous imports can no longer
  exceed `API_QUEUE_MAX_DEPTH` (#1114). A rerun whose start fails discards the child row and
  its files and answers 503, leaving no orphan «uploaded» job (#1115). `X-Attack-Release` is only
  sent for a numeric release, and a non-hashable report id in a stored bundle no longer 500s
  `GET /bundle` (#1098).
- **Maintenance continuity (#680).** docs/maintenance-continuity.md says who can release today (one maintainer,
  no deputy), how to delegate a release, where each secret lives and how to renew it, and what a user can do
  without any access. It records a read-only exercise on the 1.0.0 release; the recovery build from a fork was not
  run. A test keeps the list of workflow secrets complete.
- **Rate limits count per signed-in user (#697).** Behind a proxy or a NAT, a whole team shared one quota per
  address. Each signed-in user now has their own, whatever the address, session or token. Without a user
  (`AUTH_MODE=off`), the address still counts, and sign-in is always limited per address. The values do not
  change, and the counters are still in the memory of each API process.
- **Four open Stage 1 bugs fixed (#1086, #1116, #1117, #1118).** `entity_overrides` terms are
  capped at 2 048 bytes at both entry points, under the 2 704-byte B-tree index row limit of
  `UNIQUE(term, entity_type, action)` (#1086). `html_to_text` is linear again with byte-identical
  output: 20 000 paragraphs in ~0.2 s instead of 33 s (#1116). A failure to read the HTML
  publication date now degrades Stage 1 with its reason instead of staying silent (#1117,
  ADR-0104). Error messages no longer copy values read from the document (date value, archive
  member name, XML entity name, relationship target) into the step report or the job's error
  field (#1118).
- **The documented 1.0 scope matches the release (#713).** The roadmap, README, support policy, configuration
  and contract pages describe 1.0.0 as released and cite its qualification. They separate what the 1.0.0 image
  showed from later runs on `main` (OpenCTI 7.261210.0 is the qualified version), publish the 1.0 scores in place
  of the 0.6.0 ones, and keep OCR accuracy, reports in other languages and the full air-gapped install as not
  measured or experimental. A test refuses a page that calls 1.0 unreleased.
- **A report deleted while another analyst reviews it (#1040).** *Accept pending* and the bulk decisions answered
  200 with a count of 0, and creating a relationship answered 500. They now answer 404. When PostgreSQL cancels
  the creation of a relationship, or the bulk decision on relationships, to end a deadlock with a deletion in
  progress, the request runs again, three attempts in all, then answers 503. The same kind of defect is fixed
  for the OpenCTI export (#1139), the finalize (#1140) and the split and merge of entities (#1138): a split of a
  report deleted midway answered 500, or a misleading 409 "current 0" with an expected revision, and now answers
  404 with nothing written; a deletion that arrives once the operation holds the report waits for it to finish.
- **A finalize racing a report's deletion (#1140) and the rebuild's attempts counter (#1173).** A finalize that
  ran while the report was being deleted could answer 202 and leave a rebuild request for a report that no longer
  exists. The finalize now locks the report's row (without blocking review writes) and the deletion waits for it,
  then removes the request with the report; a report already gone answers 404. A test runs the real deletion in
  another process, and removing either lock makes it fail; the retention sweep also waits for a finalize. A
  finished rebuild that a new finalize requeues now restarts its attempts at zero, so past rebuilds no longer
  bring the quarantine closer; a quarantined one keeps its count, so one more crash puts it back in quarantine.
- **Accessible triage table on the review page (#718, ADR-0127).** A **Table** tab of
  `/review/:jobId` lists the report's entities and relationships as a filterable, sortable table
  (state, provenance, citation per row) with an explicit checkbox selection — the header checkbox
  selects the shown (filtered) rows only — and bulk accept/reject/reset over that selection, through
  the same per-row `PATCH /entities/{id}` as the margin's selection bulk (held rows excluded from a
  bulk accept, ADR-0082). IoC values are defanged for display and copy only (`evil[.]com`,
  `hxxp://…`), never stored, labelled or exported; a clipboard failure shows the value instead of
  staying silent. Accessible by construction: semantic `<table>` with `aria-sort`, native controls,
  visible focus ring, state as text, live region; the page's existing `j/k/a/r/u` keys act on the
  focused row and a focused field wins over them; axe e2e on the table. No new API route and no
  virtualization (measured: 20 000 rows filter+sort ≈ 2 ms, 1 500-row render ≈ 0.6 s —
  docs/review-triage.md). A reader gets the read-only table; a direct write stays 403.
- **Related reports (#694, ADR-0131).** The review page links to a new page that lists the reports sharing
  values with this one, with the shared values shown (`GET /api/jobs/{job_id}/related`, role `reader`). Only
  rows that ship in both bundles count. ATT&CK aliases link (`APT34` and `OilRig`); benign and widespread values
  are left out; reruns and identical imports are not proposed for their own report; tools and techniques alone
  never propose a report. The page counts what was left out, and a failed comparison is an error, never an
  empty list. Sharing values does not establish attribution. No migration.
- **Merge and split of entities from the graph (#704, ADR-0126).** On the Graph page's review view, a node's panel
  offers Merge into… and Split…, and dragging a node onto another opens the merge; both show a preview (links
  rewired, self-loops deleted, duplicate groups, conflicts) before calling the new analyst-only
  `POST /api/jobs/{id}/relationships/merge` and `…/split`, which rewire relationships by value in one transaction
  and report everything that happened. Conflicts — another session's edit (409 on a stale `expected_revision`),
  an alias collision between types, or a row of your STIX bundle (ADR-0090) — change nothing and say so; a reader
  gets 403. The bundle rebuild after the operation stays coherent with the decisions.
- **Stage 1 reads document parts it lost (#983, ADR-0123).** Word headers, footers, footnotes, endnotes, text
  boxes, content controls, simple fields and tracked insertions are read; deleted text is not. An HTML page is
  decoded from its byte order mark, its bytes or its declared encoding (Windows-125x, ISO-8859, KOI8, Chinese,
  Japanese and Korean encodings included) instead of always as UTF-8, and invalid bytes are replaced with a note.
  A row of an HTML data table is one line, so a file name stays beside its hash. One scanned page no longer
  changes how the other pages of a PDF are read. A partial read degrades Stage 1 with its reason. Reports already
  processed need a new run.
- **An import can ask before analysing content already imported (#682, ADR-0125).** `POST /api/upload`,
  `/api/ingest/text` and `/api/ingest/url` take `on_duplicate`: `create`, the default, behaves as before; `ask`
  answers 409 when a report with the same content exists, with the five newest matches and their TLP, PAP,
  extraction scope and mode, and creates no job. The New report dialog asks, then offers to open a report,
  analyse anyway or cancel. Migration 31 adds `jobs.source_sha256`; reports imported before it never match, and
  no review decision is reused. With `create`, a database failure while storing the job now answers 503 instead
  of an unhandled 500. When the answer to the COMMIT is lost, the stored job decides the answer; the source is
  kept if the store cannot be read.
- **Mutexes and command lines can be extracted, off by default (#974, ADR-0124).** With
  `EXTRACT_HOST_ARTIFACTS=true`, Stage 2 extracts the mutexes a report names and the command lines of a fixed list
  of programs, each with its sentence; a command whose end is uncertain is left out and counted. They ship as
  `mutex` and `process` objects with their Indicators, can be chosen among the types to extract, and the direct
  OpenCTI export sends them. A `process` carries OpenCTI's own id: Stage 5 reports a warning for it, and a strict
  external STIX validator can refuse it. Their precision is not measured yet
  (`docs/eval/host-artifacts-974.md`). A hand-typed command line with a control, bidi, zero-width or
  surrogate character is a 400, as the extractor refuses it. The process id trims as OpenCTI's
  JavaScript `trim()` does, and the UUIDv4 warning needs every object on that id to be such a process.
- **Responsive layout fixes: review top bar, sidebar, dashboard Kanban (#1276).**
  `.top-actions` wraps and secondary actions collapse under 1400px (Complete Review / Download STIX / Export to
  OpenCTI stay visible at 1280px), the sidebar becomes a toggleable drawer under 720px, and the dashboard Kanban goes
  3 → 2 → 1 columns. Covered by `frontend/src/test/issue1276.responsive.test.tsx`.
- **ATT&CK Navigator layers (#703).** Download a UTF-8 Enterprise, Mobile, or ICS layer from Review or
  `GET /api/jobs/{id}/navigator`, with tactics and parent expansion from the export's ATT&CK track and
  the strongest review colour and evidence for each technique and tactic. The API warns when a stored
  export falls back to the running index and returns 503 when the selected index has no tactics for the
  domain. Review shows a notice when the download contains no techniques.
- **Bundle consistency checks (#963).** The graph's Consistency panel and `GET /api/jobs/{id}/bundle/lint`
  report issues such as dangling references, duplicates and date conflicts in the stored bundle without
  changing Stage 5's verdict.
- **Extraction fixes: all motivations kept, no internal *_review fields on the wire, document-level figure context (#1274).**
  `secondary_motivations` is filtered against the winning primary value only (not all primaries), the LLM wire schema no
  longer exposes `ttp_review`/`rel_review`/`entity_review`, and a document-level pass re-qualifies observables of
  figures split across chunks (and figure-only host entities) as `source=figure:N`, confidence 0.85. Bundle-affecting
  (BUNDLE_AFFECTING). Covered by `tests/test_issue_1274.py`.
- **Versioned Grafana dashboard, alert runbooks and an optional `monitoring` Compose profile (#945, ADR-0122).**
  `docs/monitoring/ctiparsor.dashboard.json` is a Grafana dashboard (schemaVersion 39) built only on
  the metrics `GET /metrics` already exports; `tests/test_monitoring_consistency.py` scrapes the real
  endpoint (bounded read) and fails if a cited metric is renamed, an alert has no runbook or points at a
  missing section, or `/metrics` is unavailable or empty. Each alert runbook in `docs/operations.md`
  gained a confirmation and a false-positive note. `docker compose --profile monitoring up -d` runs
  Prometheus (scraping `/metrics` on loopback through the app's network namespace, no token, no published
  port, rules from `docs/monitoring/ctiparsor.rules.yml`) and Grafana on `127.0.0.1:3000` only, with the
  admin password read from `.secrets/grafana_admin_password` and digest-pinned images; the profile is
  EXPERIMENTAL and off by default (ADR-0122). The metrics noticed missing while building the dashboard
  (LLM call count/duration/errors/truncated answers, per-stage duration and failure rate, queue-wait
  histogram) are listed in `docs/operations.md` and not added in this PR.

- **Stage 3t can verify the type of every named entity with a citation, and is off by
  default (#949, ADR-0121).** With `ENABLE_ENTITY_TYPE_VERIFICATION=true`, the LLM answers
  a closed type list (or "aucun") for each entity candidate — all sources — with the report
  sentence that establishes the type; the quote must be found word-for-word in the report
  text (never a substring) and contain the name as a whole word, otherwise the entity is held
  for review with its `held_reason` (ADR-0082), shown in the mapping ledger and on the review
  card, never silently dropped. Unambiguous ATT&CK gazetteer entries (one MITRE id, one type)
  skip the call. Measured on the in-house gold
  ([docs/eval/entity-type-citation-2026-12-14-auto.md](docs/eval/entity-type-citation-2026-12-14-auto.md),
  criterion fixed before the measurement): 0 of 225 false entities kept, but 85.7 % of the
  258 true-typed ones held for review, so the default stays `false`
  (`ENTITY_TYPE_VERIFY_BATCH_SIZE=40`, `ENTITY_TYPE_VERIFY_MIN_ENTITIES=1`).

- **Stage 3f: a `selected` list of raw id strings is no longer read as an abstention (#1241).**
  `{"selected": ["T1059"]}` now falls through to UNPARSED (all candidates go to review) instead of selecting nothing
  silently, and when no ATT&CK index is available LLM proposals are counted as `no_id` instead of being accepted on
  regex shape alone. Covered by `tests/test_issue_1241.py`.
- **A STIX Report uses the source publication date (#978, ADR-0120).** `published`
  uses the same source day at midnight UTC or build time as IoC Indicators' `valid_from`.
  A source anchor before 1990 falls back to build time and the Report's mapping ledger
  records `implausible_anchor_date`.
  New Reports carry `report_types: ["threat-report"]`. Enrichment preserves both fields
  on the baseline Report, and direct OpenCTI export sends both.

- **verifier-bench mutations can no longer collide with true gold relations (#1197).** `mauvais_sujet` /
  `mauvais_objet` / `mauvais_type` now skip a mutated triple already present in the gold (like
  `sens_inversé`); the bench is re-run and republished (`docs/eval/verifier-bench-2026-12-19.json` + delta
  note): 12 biased items removed on the real gold, 3b F1 0.329 → 0.340.
- **`GET /api/jobs/{id}/bundle` answers 304 to a bundle the page already holds, and the browser keeps no
  copy (#1064).** The stored bundle carries a strong `ETag` (the sha256 of the bundle, its verdict, its export
  mode and its ledger) and a matching `If-None-Match` gets a 304; a refused bundle is still a 409 first. The
  stored bundle and the on-demand export (`?mode=`) are `Cache-Control: no-store`, since a bundle can be
  TLP:RED. The web UI keeps the last bundle it fetched in memory only (one entry) and revalidates it itself;
  a session end (a 401, a sign-out, even one whose request fails or is pending) drops it, and an answer that
  arrives after the end is shown but not kept. Only an exact `*` is the `If-None-Match` wildcard, on this
  route and on `/api/attack/index` (`W/*` no longer matches).
- **Graph rendering no longer re-renders React on every simulation tick (#1247).**
  Node/edge positions are written straight to the DOM while the force simulation runs (React re-renders only on data
  or layout change and at `end`), markers are precomputed per color, and the radial BFS uses a head index (O(n+m)
  instead of O(n²)); large bundles no longer freeze. Covered by `graphLayout.test.ts` and `GraphCanvas.ticks.test.tsx`.
- **A finalize no longer holds the job's row while it writes the export file (#1064).** The bundle is written
  to `output/.ctiparsor-export-<16 hex>.tmp` before the publication's transaction and renamed into place
  inside it, so the file is still the last bundle published, keeps its mode, and is not written by a refused
  build or for a deleted job; a write that fails still publishes nothing. A process killed between the write
  and the rename leaves the temp file behind ([operations.md](docs/operations.md#disk)).
- **The in-house evaluation gold is versioned (format 2) and tells a stated relation from an external enrichment (#933).**
  A `gold.json` under `data/eval/inhouse/` can carry `"format": 2`; without it the gold is read as v1 with every relation `stated`. In v2 each relation requires `"assertion": "stated" | "enrichment"`; an `enrichment` requires a `"provenance"` (`source`, `version`, optional `ref_id`) and no report `quote` — a co-occurrence alone never validates a relation. `python -m evaluation inhouse-migrate-v2` archives each v1 gold byte-identically (sha256 recorded) under `.archive/<timestamp>/` before rewriting it, idempotent and lossless, and logs every change to `GOLDCHANGELOG.jsonl`; `inhouse-check` verifies the size cap, the JSON, the format, `assertion`/`provenance`, the layers, the manifest sha256s and the journal. Gold files are read bounded before any parsing (`MAX_GOLD_BYTES` = 10 MiB, tested at MAX-1 / MAX / MAX+1); a malformed, oversized or hostile file gets a named refusal and a non-zero exit, never a silent skip. `inhouse-score` publishes relations twice — `relations.stated` (the primary extraction metric) and `relations.with_enrichment` — each with tp/fp/fn, precision/recall/f1, micro and macro, per document and per STIX relationship type; score reports become `inhouse-score/3` (format /2 stays readable; `inhouse-compare` refuses a /2-vs-/3 mix with exit 2). `inhouse-compare --allow-gold-change` still refuses differing golds by default (exit 2); with the flag it publishes `gold_changed`, documents added/removed/unchanged, both gold sha256 sets, guide versions, per-layer counts and metric deltas, so a gold correction is never presented as an engine gain. The double-annotation device is ready (`data/eval/inhouse-second/<doc_id>/`; `agreement` reports the pair as `human/human`, `human/ai` or `ai/ai`); the `double_annotation` gate of the 1.0 readiness record stays `not_run` until an independent human annotation exists. `preannotate` never promotes a draft to gold — a failed or empty LLM answer leaves a `partial: true` draft and a non-zero exit. No extraction-pipeline code changed, and no threshold or model was tuned on this corpus (ADR-0060).


- **Review keyboard shortcuts f/a/r/u are guarded against double presses (#1248).**
  `handleFinalize` is protected by an in-flight ref and a/r/u are ignored when repeated on the same entity, so a
  double key press no longer sends two finalize/PATCH calls. Covered by `frontend/src/pages/Review.kbd.test.tsx`.
- **Migration 30: hash indexes for the exact search match, and a long value no longer fails its insert
  (#1065).** `relationships (lower(source_value))` and `(lower(target_value))` are indexed with hash
  indexes, and `idx_entities_value_lower` (migration 23, a B-tree) is rebuilt as hash under the same name. A
  B-tree index row is capped at 2704 bytes: an entity value over that size failed the whole job's insert,
  and would have failed the upgrade too. Measured on 10 000 rows, the exact match on one relationship end
  goes from 2.9 ms to 0.013 ms; the search route's substring arm still scans the table. The
  `entities (job_id, accepted)` index the issue asked for was measured with no gain and is not built. The
  upgrade drops and rebuilds `idx_entities_value_lower` in one transaction, so reads and writes of
  `entities` wait until it commits. A database at version 22 or below that already holds an entity value
  over 2704 bytes still fails at version 23. Migration 25's docstring names its own version, and a test
  checks every migration's.
- **Eight bugs of a code-wide bug hunt are fixed.** The stage volumes count every IoC Stage 3 did not offer the
  model (it said 1 whatever the number). After an `https://` or `hxxps` scheme, the offsets of the mentions that
  follow are no longer shifted by one per scheme, so the sentence read for an IoC's role is the right one. A
  Suricata rule's description keeps every `metadata:` option, not the last. A hash the layout wrapped across
  lines gets its sentence as context again. A tarball corpus whose new copy cannot be swapped in keeps its
  previous copy instead of losing both. `scripts/build_rule_atoms.py` runs as one transaction: a run stopped
  half-way no longer leaves the Sigma atoms deleted. A job whose start fails before it reaches the queue is
  failed with its reason (503) instead of staying "uploaded"; one already queued is answered as queued.
  `scripts/migration_compare.py` reports a dropped, renamed or retyped column of a table without a primary key
  once, not as every row missing and added.
- **Stage 3 LLM parsing requires a known key in the first JSON object (#1242).**
  A leading JSON object without any `LLMEnrichmentResult` key (e.g. `{"note": "x"}`) no longer parses as an empty
  result; the scan continues and the strongest known-keyed object wins. Bundle-affecting for such answers
  (BUNDLE_AFFECTING). Covered by `tests/test_issue_1242.py`.
- **The API takes the STIX types a report extracts (ADR-0117, lot 2).** `POST /api/upload`, `/api/ingest/text` and
  `/api/ingest/url` accept `extraction_preset` or `extraction_types` (400, before anything is written, for a scope
  that is unknown, empty, not offered here or contradictory); `GET /api/extraction-scope` lists the types and the
  presets; migration 24 adds `jobs.extraction_scope_json`, NULL for every type; `GET /api/jobs` and
  `GET /api/jobs/{id}` return `extraction_scope`, and the run config records it. The worker runs with it and
  Finalize builds no Indicator when the scope leaves it out. A job without a scope is unchanged. The page does
  not offer the choice yet.
- **Review/Graph messages are no longer misleading (#1251).**
  The undo auto-accept tally counts only the latest failed writes (superseded ones are reported separately), the split
  panel announces when the value already exists on an entity of the same type (and refuses a type collision up front),
  and graph nodes sharing a value across different types are flagged. Covered by `rowWrites.issue1251.test.ts`,
  `SplitPanel.issue1251.test.tsx`, `buildGraphData.issue1251.test.ts`.
- **The pipeline can extract only the STIX types a report chooses (ADR-0117, lot 1, pipeline only).**
  `Document.extraction_types` (`None` = every type) and the new `pipeline/extraction_scope.py`: the 19 types
  offered, the four presets, and one filter applied after Stage 3r and before `extraction_ready`, once the
  conflicts between types are settled (ADR-0092 included, so a name whose winner is left out does not come
  back under its loser). Stages nothing in the scope needs are skipped with the reason `outside the extraction
  scope`; Stage 4 builds no Indicator when `indicator` is left out; the Stage 4 record and the funnel count
  what was removed per type, without values. It is not reachable from the API or the page yet, and a run
  without a scope is unchanged.
- **Coverage export streams the ZIP instead of buffering it in memory, and sanitizes the rule format path (#1249).**
  The export ZIP is written to a `SpooledTemporaryFile` and returned as a `StreamingResponse` (no more 268 MB
  `BytesIO`/`getvalue()`), the `format` column value goes through `_safe_slug` before entering a zip entry path (no
  `..` segment), and the UI disables the download link while a request is pending and shows the server's error message
  (e.g. the 413 promotion cap) instead of a generic one. Covered by `tests/test_issue_1249.py` and
  `CoverageExportPanel.issue1249.test.tsx`.
- **The review page gives the report its space back.** The skipped stages, the run configuration and the
  stage volumes are one folded "Run details" line instead of three; opened, the panel scrolls on its own
  instead of pushing the report out of the window. The relationship rail starts folded to its header while
  the report has no relationship, and opens when a first one is added. On an offline run at 1440×900, 587 px
  of the report are visible instead of 270. What changes how the result is read stays in view without a
  click: no LLM, a failed, degraded or refused stage, a partial read, a removal without a recorded reason.
  The stage volumes, until now in French, are in English like the rest of the interface.
- **Paginated search across the reports, `GET /api/search` (#688, ADR-0115).** Minimum role
  `reader`; it reads nothing the job routes do not already read (ADR-0097: one team, shared
  data). Query `q` (1–512 chars) matches an exact IoC — defanged or not, `evil[.]com` finds the
  stored `evil.com` — on `entities.value` and the relationship endpoints, and the full text of
  the stored fields (`to_tsvector('simple', report_text)` plus case-insensitive substring on
  filenames, contexts, ATT&CK ids and relationship values; `%` and `_` stay literal). Pages are
  keyset (`created_at DESC, id DESC`) with an `X-Next-Cursor` header, `limit` 1–100 default 20.
  Each hit lists at most 5 matches with excerpts of at most 240 characters, plain text to render
  escaped; the answer carries no total count, so nothing leaks through counts or snippets. 400 for
  a blank or unstorable `q` or a malformed cursor, 422 for a missing/oversized `q` or a bad
  `limit`, 429 past 120 requests per minute per address. Two new indexes (migration 23),
  justified by profiling on 500 reports / 40 MB / 10 000 entities: `entities (lower(value))`
  (2.2 ms → 0.03 ms for the exact IoC) and a GIN `to_tsvector('simple', report_text)` on `jobs`
  (the 412 ms substring scan becomes index-driven; a full page measured 17 ms post-index on
  500 reports / 40 MB, the page query being a `UNION` of arms so each arm uses its index). The
  indexes build with plain `CREATE INDEX` inside the migration transaction (PostgreSQL refuses
  `CONCURRENTLY` there): `SHARE` lock window measured 14 ms / 3.3 s on that volume; the wait for
  the migration advisory lock is bounded by `DB_MIGRATION_LOCK_TIMEOUT_S` (600 s), but the build
  itself waits for any open writer on the table, unbounded. Latency target fixed
  after measurement: a page under 500 ms up to ~1 000 stored reports. The web UI gets a Search page (`/search`) that
  walks the cursor and renders excerpts as text. `contract/openapi.json` regenerated (addition
  only, compatible).
- **A first run without an LLM is visible and guided (issue #939, ADR-0112).**
  - **New route `GET /api/llm/diagnostic`** (reader): the install-level LLM state — provider and
    model, whether the provider is configured and the *names* of what it is missing, whether the
    model is reachable (probed on a local server only, bounded, never a hosted API), whether the
    image probe passed, the egress verdicts for the default marking, and whether Stage 3 would
    run. No secret in the answer: no API key, no base URL. Recorded in `contract/openapi.json`
    and documented in `docs/api.md`.
  - **Banners "no LLM configured"** on the dashboard (while Stage 3 would not run on the
    installation) and on every report processed without an LLM (from its stage report), naming
    what the result is missing — technique selection, LLM relationships, figure reading — and
    linking to the new page.
  - **New Installation page (`/install`)**, in the sidebar for every role: reads the diagnostic
    route and lists what runs, what is skipped and why, then the qualified configuration of
    ADR-0100 as a block to copy, with the link to `docs/configuration.md#qualified-for-10`.
  - **`GET /api/jobs/{id}` also returns `run_config`**, the run's stored config without the stage
    report (allow-listed env, manifest, stage availability — ADR-0094 item 13), shown on the
    review page under "Run configuration". No secret by construction — and as defense in depth,
    any `env` key matching `API_KEY|TOKEN|SECRET|BASE_URL|PROXY` is dropped server-side, whatever
    wrote the row.
  - **Probe errors carry no secret.** The vision HTTP helpers raise `HTTP <code>` only — the
    response body is never put in the exception, because a server may echo the request's
    `Authorization` header in it — and credential-looking fragments (`Bearer …`, `api_key: …`,
    `user:pass@`) are redacted from `unavailable_reason` and from every string
    `GET /api/llm/diagnostic` serves. The image probe now runs under a **total 10 s deadline**
    (a monotonic deadline shared by its requests), not 10 s per request.
  - **One documented qualified-configuration path**: `docs/configuration.md#qualified-for-10`,
    linked from the README, `.env.example` and the Installation page; `.env.example` still ships
    `LLM_PROVIDER=anthropic` with no key (unchanged default, ADR-0100 decision 4).
  - The browser journey `frontend/e2e/no-llm.spec.ts` covers the no-LLM state end to end.

- **Queue/export/graph races fixed (#1271).**
  A superseded rebuild that succeeded (`published`) is re-queued instead of marked `failed` at max attempts;
  `export_opencti` answers 409 on `UniqueViolation` (was 500); merge/split take the revision lock before reading
  entities. Covered by `tests/test_issue_1271.py`.
- **A readable summary of a report can be exported (#695, ADR-0114).** `GET /api/jobs/{id}/summary?format=markdown` (default)
  answers a Markdown synthesis as a download (`<report>_summary.md`; ASCII `filename=`, UTF-8 `filename*` per #922/ADR-0103, so a
  Unicode report name no longer 500s), and `?format=html` a standalone printable HTML page
  (inline, with a CSP). It is generated only from stored structured data — the job row, the stored STIX bundle, and the
  entities/relationships read with the same `SHIPS`/`WITHHELD` filters as every other reader — and states identity/TLP/PAP,
  provenance (source file, SHA-256, author identity, CTIParsor version, stage report, report-text excerpt), the review state
  (counts per state and decision origin), what ships in the bundle (object-type counts from the bundle, shipping rows with their
  decision label and quoted evidence), the rows that do not ship (rejected, held with the reason), and the coverage limits.
  A pending row ships marked "pending — not reviewed"; an `unverified`/`unknown` bundle is displayed as such (never as
  validated, and the `X-Bundle-Validation` header mirrors it); a bundle Stage 5 refused gets the same 409 as
  `GET /{id}/bundle`; `review_revision` past `bundle_review_revision` is stated as "N review decision(s) behind". All
  report-derived text is escaped/defanged in Markdown (`pipeline/markdown_text.py`, ADR-0093) and `html.escape`d with no links
  and a CSP in HTML; long fields are cut at 2,000 chars with the cut stated, Markdown tables page at 200 rows with repeated
  headers, HTML tables repeat their header on every printed page. In the UI, the Review top bar gets **Summary · MD** and
  **Summary · HTML** buttons (a read, so readers see them too). The route is `reader` in `api/auth/permissions.py` and is
  recorded in `contract/openapi.json` (compatible addition). PDF export and LLM-written summaries stay out of scope.
- **Baseline remap covers duplicate exact indicators; worker pass 2 stamps export props with the ledger (#1270).**
  `_remap_target` tries every kept indicator matching the object (not just the first), and the second worker pass passes
  `ledger=` like the first, so kept baseline reports keep their `x_ctiparsor_export_mode`/`x_ctiparsor_validation`.
  Bundle-affecting (BUNDLE_AFFECTING). Covered by `tests/test_issue_1270.py`.
- **Export « relu seulement » and the verdict in the bundle (ADR-0111, #929, #930).**
  - Two export modes behind one predicate family in `pipeline/decisions.py`: `SHIPS` (mode `all`,
    unchanged) and `REVIEWED_ONLY = "accepted = 1"` (mode `reviewed_only`), picked by
    `ship_predicate(mode)` so no reader duplicates the SQL. The installation default is
    `EXPORT_MODE=all` (the historical behaviour; `.env.example` section 8); a report can override
    it with `POST /api/jobs/{id}/finalize?mode=reviewed_only`, and either export is downloadable
    per report with `GET /api/jobs/{id}/bundle?mode=…` (built on demand, never stored; the
    download answers with a new `X-Export-Mode` header). In `reviewed_only` no dangling
    reference ships (relation with an unreviewed end, Indicator of an unreviewed observable,
    Report `object_refs`), and every row the mode left out is in the mapping ledger with its
    reason (`not_reviewed`, `dangling_ref`).
  - The review status is readable in the bundle: `x_ctiparsor_review_status`
    (`human` / `automatic` / `unreviewed`) on every object built from a review row, and on the
    Report `x_ctiparsor_review_summary` (accepted / rejected / pending / held, entities and
    relationships) and `x_ctiparsor_export_mode`.
  - The validation verdict travels with the file (option A, HTTP unchanged): the Report of a
    served bundle carries `x_ctiparsor_validation` (`validated` / `unverified` / `unknown` /
    `invalid`) beside the unchanged `X-Bundle-Validation` header and the 409 on `invalid`;
    a stored pre-ADR-0111 bundle is stamped `unknown` on the fly at download. Option B (409 on
    `unverified`/`unknown` without an explicit parameter) is reserved for a major version.
  - New `GET /api/jobs/{id}/bundle/meta`: verdict, export mode and per-state review counts
    before the analyst chooses an export. The Review page shows the verdict next to the
    download, proposes both exports with the count of elements that would leave unreviewed,
    asks a confirmation to download an `unverified`/`unknown` bundle, and offers a revalidation
    (quick finalize) for an `unknown` one.
  - `/metrics` gains `ctiparsor_bundles{validation=…}` (validated / unverified / unknown /
    invalid, all four series always emitted).
  - `contract/openapi.json` and `contract/config.json` updated (`scripts/contract.py write`);
    `contract/stix.json` is unchanged — the new properties are stamped by the export path, not
    by Stage 4.
  - Known limit: in a `reviewed_only` export where no row is reviewed (100 % pending), no
    Report is emitted — the vendored OASIS STIX 2.1 schemas require a non-empty `object_refs`
    on a Report, and bundle-level provenance stays out of it — so the downloaded file carries
    no `x_ctiparsor_*` property; only the `X-Export-Mode` / `X-Bundle-Validation` headers do
    (ADR-0111, consequences; `tests/test_edge_929_930.py::test_edge_4b_…` xfail non strict).

- **An observable's role in its citing sentence decides whether it gets an Indicator (#958, part 1 — ADR-0116).**
  Stage 2 now keeps the citing sentence in each regex-extracted IoC's `context`, and Stage 4 reads every
  observable's role in the window around its mention, under the nearest section title
  (`pipeline/ioc_role.py`, rules only): `malicious`, `victim`, `legitimate_abused`, `neutralized`
  (sinkholed, seized), `reference`, `undetermined`. The list filter (`benign_reason`) still runs first;
  when no rule fires the role stays `malicious`, so a missed rule costs nothing. A non-malicious role
  builds **no Indicator** — the SCO still ships (ADR-0095) and the mapping ledger says why
  (`no_indicator: "role:<role>"` with `role_reason`/`role_section`/`role_sentence` on the observable,
  `reason: "role:<role>"` on a dropped IoC association, `role_observable` on a dropped edge,
  `held_by_role` in the IoC coverage). `IOC_ROLE_FILTER=false` turns the rules off. On the 8 in-house
  reports of the qualified run, the Indicator layer goes P 0.358 → 0.360 with recall unchanged and no
  gold IoC held (0 after the review fixes); diagnostic published in [docs/eval/ioc-role-2026-12.md](docs/eval/ioc-role-2026-12.md).
  The LLM question with citation (part 2) is a separate task.

- **Coreference resolution is span-filtered and its chain ships as `x_coref_chain` (#1268, migration v0033).**
  `CorefResolution.attach` filters anaphors by the evidence span, duplicate claims merge into one note with all
  candidates, and the chain is persisted (`relationships.coref_chain_json`) and emitted on SROs. Default off
  (`COREF_RESOLUTION=off`): bundles unchanged (BUNDLE_AFFECTING). Covered by `tests/test_issue_1268.py`.
- **Ingestion of the office formats: PPTX, XLSX, CSV (#1025, [ADR-0113](docs/adr/0113-office-formats-ingestion.md)).**
  Stage 1 reads `.pptx` (one block per slide with its title, then the speaker notes), `.xlsx`
  (one `Feuille!Cellule = valeur` line per non-empty cell, so an IoC cites the cell its
  evidence span lands on) and `.csv` (numbered rows, quoted fields kept whole); the CLI, the
  upload allowlist and its MIME sniffing accept them, and the accepted extensions are recorded
  in `contract/formats.json`. Every OOXML container gets the DOCX's zip-bomb guard (512 Mo
  decompressed on the declared sizes, transient inflation bounded to 1 MB per read against
  lying zip headers), a 50,000-entry cap checked on the file size before the archive is
  walked, zip depth bounded at one (a nested archive member is refused) and VBA macros
  refused without ever being executed; `ingest()` also refuses a file over 50 Mo on the CLI
  path, like the API; `openpyxl` reads with
  `data_only=True`, so a formula is never evaluated. `python-pptx` and `openpyxl` join the
  light runtime and the hash-locked locks (ADR-0080); the office readers are fuzzed
  (`fuzz/fuzz_office_intake.py`, seeds in `fuzz/corpus/office_intake/`). Slide figures are not
  read yet (text only). Tests: `tests/test_stage1_office.py`, `tests/test_upload_office.py`,
  `tests/test_fuzz_targets.py`.
- **Two-pass relation extraction no longer drops pairs on multi-chunk reports (#1267).**
  `candidate_relationship_pairs` validates mention offsets against the chunk text (falling back to a chunk-local span
  scan), so document-level offsets past the chunk no longer lose pairs and offset collisions no longer create false
  ones. Only affects `TWO_PASS_RELATIONS=true` multi-chunk reports (BUNDLE_AFFECTING). Covered by
  `tests/test_issue_1267.py`.
- **The `BUNDLE_AFFECTING` registry lists #666 and points #976 at its landing commit (#1034, #1035).** The
  #976 entry named a placeholder sha that predates the feature (now `dd75c9f`), and #666 (ADR-0106) never
  added its entry, so bundles built before it were not marked stale and kept shipping `attack-reference:` edges.
- **Stage 3t entity-type prompts use the document ceiling (300k), not the 32k default (#1266).**
  `_entity_type_call` now passes `max_prompt_length=_DOC_MAX_PROMPT_LENGTH` like every other document-level call, so
  long reports are no longer silently truncated in the type-verification prompt. Covered by `tests/test_issue_1266.py`.
- **The Stage 3b removal trace counts its overflow in the funnel and keeps Stage 3doc's own removals (#967,
  #1036).** The synthetic `trace_truncated` entry now counts for its `count` in the funnel's `removed`, not 1;
  and `dropped_trace(since=trace_mark())` gives Stage 3doc its own removals even when the trace was already full.
- **PPTX notes slides without a body placeholder no longer crash ingestion (#1265).**
  `notes_text_frame` can be `None` on a valid deck; `_read_pptx` now guards it instead of raising AttributeError.
  Covered by `tests/test_issue_1265.py`.
- **`GET /api/jobs/{id}/funnel` answers 500 "Bundle ledger JSON is corrupted" on an unparsable ledger (#967,
  #1036),** like `/bundle/ledger`, instead of a funnel without its Stage 4/4b removals that read as clean.
- **Stage 4 strips CVE and ATT&CK ids before dedup (#1264).**
  A whitespace-padded value (`CVE-2024-1234 `) now yields a single `vulnerability` with clean `name`/`external_id`/NVD
  URL and a `validated` bundle, instead of a duplicate object pair failing Stage 5. Bundle-affecting (BUNDLE_AFFECTING).
  Covered by `tests/test_issue_1264.py`.
- **A job's `done` event is stored in the same transaction as its terminal status.** The worker used to
  write the status and then the `done` event (with the `error` of a failed run) in a second write, so a
  slow write or a process that died between the two left the client with a fallback `done` and no reason
  (#1019). `set_job_status` and the worker's finalize now write both at once, and write neither when the
  job was reclaimed by another worker.
- **Stage 4 keeps URL path case when keying IoC mappings (#1263).**
  `value_to_sco`, `ioc_associations` and `verify_ioc_coverage` now key URLs by their case-preserving URL key, so
  `https://evil.example/Path` and `/path` produce two distinct SCOs/indicators (`total_iocs=2`) instead of colliding on
  `.lower()`. Bundle-affecting for bundles with case-differing URL paths (BUNDLE_AFFECTING). Covered by
  `tests/test_issue_1263.py`.
- **`build_indexes.py --only retrieval` refuses to run without the Mobile and ICS bundles.** Auto-discovery
  does not look in `data/attack-stix/v<release>/`, so the bare command quietly rewrote an Enterprise-only
  corpus (#1007). It now exits with an error naming the missing domains; the commands quoted by the
  warnings and the docs pass `--mobile` and `--ics`.
- **OpenCTI client reads the STIX 2.1 plural `threat_actor_types` (#1262).**
  Preview and mutation building no longer read the non-existent singular `threat_actor_type` (kept only as a legacy
  fallback), so a threat actor with `threat_actor_types: ["individual"]` previews as Threat-Actor-Individual and the
  mutation input carries `threat_actor_types`. Covered by `tests/test_issue_1262.py`.
- **The stage report says when a document was read only in part (#940, ADR-0110).**
  - **A bound that cuts writes a `partial_reads` entry on its stage.** Stage 2's spaCy character cap
    (`SPACY_MAX_TEXT_CHARS`, default 100 000, applied per chunk, so it cuts only if set below the chunk size), Stage 3doc's `LLM_DOC_MAX_PROMPT_LENGTH`, Stage 1f's figure cap
    (`FIGURES_MAX_READ`, default 40), Stage 2c's candidate caps (`TTP_MAX_CANDIDATES`,
    `TTP_CANDIDATES_PER_CHUNK`) and GLiNER's 384-token chunk limit each record, when they actually cut, how
    much was read of how much (e.g. "document-level relations (3doc) read 299,500 of 412,300 characters
    (LLM_DOC_MAX_PROMPT_LENGTH=300000)"). A document under every bound produces no entry; the stage stays `ran` —
    it is a warning, not a `degraded`.
  - **The review page shows the cuts as a warning panel** (amber, under the stage refusals), and
    **`/metrics` counts them per stage**: `ctiparsor_jobs_with_partial_reads{stage="…"}`.
  - **The full inventory of read bounds is in `docs/pipeline.md`**, the two new variables in
    `.env.example` / `contract/config.json`, and the signal is declared on the `StageRecord` response model
    (`contract/openapi.json`). No default bound was raised. Windowed spaCy instead of a prefix was measured
    (3.5× the cost, recovers the tail) and left unchanged — needs-eval (ADR-0110).

- **Finalize and auto-finalize now invalidate the `bundleMeta` query (#1261).**
  The validation badge, unreviewed count and Export to OpenCTI button refresh after a finalize without a reload.
  Covered by `frontend/src/pages/Review.writes.test.tsx`.
- **The funnel accounts for losses and noise per stage, for every layer (#967, ADR-0109).**
  - **`python -m evaluation funnel`** writes `funnel.json` beside a run (`--name` for an AnnoCTR
    split, `--inhouse` for the in-house set) and prints, per layer (entities, IoCs, techniques,
    relations), the **pertes** (a gold element absent from the run: last stage where it existed,
    cause and reason) and the **bruit** (a run element absent from the gold: introducing stage and
    source, barriers passed), each row with the element's stage-by-stage trace. `--markdown` writes
    the tables for `docs/eval/`; `funnel-compare --a A --b B` diffs two reports line by line
    (what a change moved) — the `needs-eval` PR template now asks for it.
  - **No second journal:** the tables are rebuilt from the stage report and the mapping ledger, both
    now stored in every evaluation run record. Stage 3b's hallucination filter and Stage 2's regex
    refusals now record *what* they removed (values, with the reason) in the stage report, and
    `pipeline.funnel.audit_removals` — printed by `funnel`, tested — fails on any removal left
    without a reason.
  - **Without a gold:** per-stage volumes (outputs and removals by reason) for any report, at
    `GET /api/jobs/{id}/funnel` (recorded in `contract/openapi.json`) and on the report page
    (new `StageVolumes` panel); a brutal gap between two versions is a regression signal.
  - The first pertes/bruit tables of the current runs are published under `docs/eval/`:
    `funnel-baseline-dev.md` (AnnoCTR dev) and `funnel-inhouse-bundle-0.6.0.md`
    (in-house set, all four layers).
- **`check_stages.py` is role-aware and docs target the worker image for cli/check (#1260).**
  The script reads `CTIPARSOR_ROLE` and skips the checks outside the image's role (ML imports for `api`, browser for
  `worker`), so `app check` and `worker check` each validate their own image; README and docs now say
  `worker cli` / `worker check` where the full pipeline stack is required. Covered by `tests/test_issue_1260.py`.
- **Changed default: the exported bundle no longer carries Stage 4b's ATT&CK
  reference-grounding edges (#666, ADR-0106).** Those `attack-reference:`
  SROs (`x_evidence_label="external-reference"`, `x_inference_rule="attack-reference:<idA>><idB>"`)
  are facts MITRE states, not the report — 316 of the 2,041 relation false positives
  (15.5 %, precision 0.006) of the in-house eval. The completion policy's
  `"reference"` switch now defaults to `false`: the grounding pass still runs and its
  candidates are recorded in the mapping ledger's new `withheld` list, drawn as ghost
  edges in Review and counted in `x_synthesis_stats.completion.reference_withheld` and
  the 4b stage record, so an analyst can accept them explicitly — by setting
  `"completion": {"reference": true}` in the relationship policy (the edges then ship
  with their provenance intact, as before) or by adding the row in Review. Bundle
  consumers that want the old behaviour must opt in; stored bundles are marked stale
  (`BUNDLE_AFFECTING`, scope `mapping`) and a finalize rebuilds them without the edges.
- **Worker job writes are guarded by status='processing' and the worker lease (#1259).**
  `_finalize_job` and every intermediate write (`text_ready`, `extraction_ready`, `policy_used`, stage reports) now
  require `status='processing'` and the matching `worker_id` in the same transaction, and the lease
  (`worker_id`/`heartbeat_at`) is released when leaving `processing`: a teardown crash or a stale hook can no longer
  overwrite `for_review`/`completed`/`cancelled` jobs or insert a second `done` event. Covered by
  `tests/test_issue_1259.py`.
- **Security review fixes (F1–F11).**
  - **Corpus downloads and git fetches connect to the address they checked.** They used to resolve the
    host a second time, so a nameserver could answer an internal address to the connection after a
    public one to the check (DNS rebinding). The archive download connects to a checked address, with
    TLS still verified against the host name. git gets the same addresses through
    `http.curloptResolve`, in the API's sync and in `scripts/sync_corpora.py`.
  - **Proxy variables no longer apply to corpus fetches.** A proxy resolves the name itself, so the
    downloads and git now ignore `http_proxy`, `https_proxy` and `all_proxy`. A network that reaches
    the internet only through a proxy can no longer fetch corpora; use the offline corpus bundle there.
    git also ignores a proxy set in its configuration (`http.proxy`, `remote.origin.proxy`), which the
    first version of this change (#1027) left applied.
  - **The URL capture drops the caller's credentials on a cross-origin redirect.** A redirect hop to
    another origin is sent without Cookie, Authorization and Proxy-Authorization.
  - **The URL capture refuses an oversized response.** A response above `CTIPARSOR_CAPTURE_MAX_RESPONSE_BYTES`
    (default 50 MB), by its Content-Length or once read, is now refused. The body is read whole into
    memory before the size is measured (Playwright's `route.fetch` cannot stream), so the limit keeps an
    oversized response from the browser without stopping it being received; the capture timeout bounds the time.
    A value of 0 or below is taken as unset.
  - **`/metrics` asks for the token on any request carrying a proxy header.** That means
    `X-Forwarded-For`, `X-Real-IP` and `Forwarded`, even from loopback. Behind the `proxy` profile,
    nginx sets `X-Forwarded-For`, so a scraper there now needs `METRICS_TOKEN`.
  - **The `proxy` profile lets the metrics token through.** nginx's password gate took Basic credentials
    only, so a Prometheus sending its `METRICS_TOKEN` bearer got nginx's 401 and never reached the app.
    `/metrics` alone is now forwarded without the password, and the app's token check gates it.
  - **Secrets on disk are owner-only.** `setup.sh` sets `.env` to 600, on a new install as on an
    existing one; the dev container reads its variables through `env_file`
    (`PYTHON_DOTENV_DISABLED`). The secret directories of `check_opencti_candidate.sh` and
    `docker_smoke.sh` are 700.
  - **`lock.sh` works in a private temporary directory.** It no longer uses fixed names under `/tmp`.
  - **`check_clean_install.sh` checks its version string.** It refuses a version read from the
    candidate's tree that is not a semantic version.

- **Credential redaction is linear-time: RE2-compiled patterns and a 2000-char cap before `_redact` (#1253).**
  The `user:pass@` pattern was quadratic without `@` (3.5 s for 32k chars, 150 s for 200k); `_redact` now runs in
  ~16 ms. Diagnostic strings only, no bundle impact. Covered by `tests/test_issue_1253.py`.
- **A test file skipped for a missing import fails CI's fast job again.** With
  `CTIPARSOR_REQUIRE_TEST_DEPS=1`, `tests/conftest.py` turned a module-level `importorskip` into a
  collection error in a `tryfirst` `pytest_collectreport`, after pytest's own session hook had already
  counted the report as a skip: the run printed "1 error" and exited 0. The report is now changed where
  it is made (`pytest_make_collect_report`), so the run stops at collection with exit 2;
  `tests/test_require_test_deps_hook.py` checks the exit status in a subprocess. The file it had hidden,
  `tests/test_stage3_retry_issue_968.py`, now runs in CI: `openai` (2.54.0, the image's version) joins
  `requirements/requirements-dev.txt` and the CI lock. It stays optional at runtime.

- **`stated_in` folds ligatures and Unicode normalization (NFKC) (#1252).**
  `words()` now applies NFKC before tokenizing on both sides, so a citation containing a ligature (`ﬁ`) or a
  decomposed accent matches PDF text; previously such citations were judged unfound. Bundle-affecting
  (BUNDLE_AFFECTING). Covered by `tests/test_issue_1252.py`.
- **A failed job's progress stream keeps the reason.** The worker sets a job's terminal status, then
  stores its `done` event, with the error, in a second write. A progress stream that read the job between
  the two sent a `done` of its own carrying only the status, so the reason was lost (the cause of an
  intermittent failure of the `failed-job` browser test). The stream now waits up to 2 seconds for the
  stored `done` before making one up.
- **Names containing U+0130 (İ) are found by find_mentions again (#1250).**
  Needle and text are now lowercased with the same per-character rule on both sides (length-preserving, offsets
  unchanged), so objects named e.g. "İstanbul" get their mention sentence and citations back. Bundle-affecting
  (BUNDLE_AFFECTING). Covered by `tests/test_issue_1250.py`.
- **The technique retrieval of the select path covers ATT&CK Mobile and ICS (#979).** Its corpus held
  Enterprise only, so a Mobile or ICS technique could never be a candidate. The corpus of both tracks is
  rebuilt from the three domains: 19.2 gains 1,465 Mobile and 364 ICS entries, its 17,350 Enterprise ones
  unchanged (19,179 entries, 38 MB with the embeddings instead of 35); 20.0 has 19,759. The revoked table
  maps the revoked ids of the three domains; its names stay Enterprise's (#464). A new setting,
  `TTP_RETRIEVAL_DOMAINS`, chooses which domains a report queries: `auto`, the default, is Enterprise plus
  Mobile or ICS when the report names them at least twice; `all` is every domain `TTP_SEMANTIC_DOMAINS`
  enables. Stage 2c's report lists the domains queried (`retrieval_domains`). Measured with retrieval only
  (no LLM) on the in-house gold: Mobile techniques among the candidates 0 → 14 of 21, Enterprise 235 →
  231 of 261, the four lost in mobile or ICS reports; querying every domain for every report lost 6. On
  AnnoCTR dev (Enterprise gold), 13 of the 16 documents name no Mobile or ICS domain and keep exactly their
  candidates. `python -m evaluation retrieval` builds its corpus for every enabled domain, as `all` does,
  not per document: its figures are not those of the default `auto`, nor comparable with the
  Enterprise-only runs before this change.
- **Numeric settings now have finiteness and range bounds (#1246).**
  A single bounds table (`ENV_NUMBER_BOUNDS` in `pipeline/env_flags.py`) is applied at read time and at rerun-override
  validation: `nan`/`inf`/out-of-range values warn and fall back to the default, rerun overrides outside the range are
  rejected with 400 naming the key and range, and a stage 2d/2e that reads zero chunks of a non-empty text fails
  explicitly instead of silently succeeding.
- **A report name matches a rule's text as a whole word in the detection proposals (#1004).** It was a
  substring: "rats" proposed the Molerats, morerats and Ratsnif rules, "machine" the `*.machinezdesign.com`
  dynamic-DNS rules, "socks5" the Socks5Systemz ones. A letter or digit glued before the name, or a letter
  after it, now makes it part of another word, except a case change ("HKTL_MimikatzLoader"); a digit after
  it is a version ("Remcos3"). A name of several words also matches glued or with `_`/`-`
  ("CobaltStrike", "Cobalt_Strike"), and the LIKE pre-filter looks for those forms too. Measured on the 7
  real reports of #897: 280 title proposals go, all read and unrelated to their report (dynamic-DNS
  domains, other malware families); Remcos, Telegram, Industroyer and the other real names keep every
  proposal. A spurious name gains from the glued forms: "tool set" (a Stage 2 extraction) now also matches
  "Toolset", 131 to 171 unrelated proposals.
- **3d verdict parsing: duplicate `n` holds the claim; modality word matched as a whole word (#1244).**
  A duplicated verdict number keeps the first verdict and sends the claim to review (conflict counted), and a
  modality word must appear as a whole word in the quote (`may` no longer matches `mayhem`); words under 2 letters are
  refused. Bundle-affecting for affected claims (BUNDLE_AFFECTING). Covered by `tests/test_issue_1244.py`.
- **A malware named by many rules keeps its title evidence in the detection proposals (#897).** The guard
  that drops a non-discriminative name ("powershell") from title matching was 20 % of the candidate rules.
  Every rule that names a report's name joins that set, so the share measured the name against itself: on a
  real report Remcos, named by 64 of 271 candidates, lost its 64 rules (Windows_Trojan_Remcos, Remcos C2
  domains). The guard is now an absolute count, `NAME_TITLE_MAX_RULES = 500`, the one the artifact view
  already used. Measured on 7 real reports against a 75,138-rule store: 163 proposals come back (Remcos,
  Telegram C2), 2 PowerShell-only Sigma proposals go, nothing else changes; medium (13,473 rules), route and
  powershell are still dropped, and sliver (489), cobalt strike (446), apt28 (190) keep their evidence. A
  share of the whole store was rejected: 0.2 % (150 rules) dropped Cobalt Strike, Sliver and APT28, and
  20 % kept the spurious name "medium" (194 unrelated proposals). A spurious name under the bound ("tool
  set", 347) still passes, as before: frequency cannot tell it from an identity.
- **Paragraph-first 3d verification no longer loses a second claim with the same triple (#1243).**
  The widened pass is filtered by claim identity (index) instead of triple value, and a per-lot audit asserts
  kept+held+removed == lot size. Only affects `STIX_VERIFY_PARAGRAPH_FIRST=true` (BUNDLE_AFFECTING). Covered by
  `tests/test_issue_1243.py`.
- **Stage 2 extracts fewer false and more real IoCs (#972, #973).**
  - No longer emitted: an IPv4 address after a version word (`version 2.17.1.0`), unless a port follows;
    technology names (`ASP.NET`, `Node.js`), unless written defanged; hex runs labelled imphash, JA3,
    commit, GUID, ssdeep or TLSH; the head of a longer dotted name (`reminder.uue` of `reminder.uue.rar`).
  - Now extracted: Windows paths with an environment variable (`%APPDATA%\...`) or spaces, when the
    extension is a known one; SHA-512 (`file:hashes.'SHA-512'`); IPv4 ranges (`ipv4-addr` with the prefix,
    judged benign when reserved); new extensions (docm, xlsm, dat, tmp, chm, xll, zip, 7z, rar, vhd...).
  - Stage 2 counts the values it refused, per reason, in its details (`discarded_iocs`).
  - Measured with regexes alone on the 8 in-house reports: IoC precision 0.486 to 0.499, recall 0.639 to
    0.647, F1 0.552 to 0.563, no document worse. On AnnoCTR dev (no IoC gold) the changed values were
    read: `.dat` and `.docm` taken for domains become files, /19 to /24 ranges are kept, `%SystemDrive%\...`
    paths are extracted.
  - Out of scope: a domain followed by a path with no scheme (`evil-c2[.]com/gate.php`), because a STIX
    `url` needs a scheme and inventing one would fabricate the value; SHA-384 and SHA-224, which are not in
    STIX 2.1's hash vocabulary.
- **Graph view and relationships API: duplicate edges removed and Graph page rendering fixed (#1239).**
  `GET /api/relationships` no longer returns the same relationship twice (once per direction) when both endpoints exist, and the Graph page deduplicates nodes/edges before rendering so merged/split revisions cannot draw overlapping edges. Covered by `tests/test_issue_1239.py` and `frontend/src/pages/Graph.test.tsx`.
- **A name two ATT&CK entities share goes to the one its context names (#914, ADR-0105).** Six gazetteer
  names are carried by two entities of one type (`thrip`: Lotus Blossom G0030 and Thrip G0076; `uac-0056`;
  `corona updates` and `concipit1248`; `dnsmessenger`; `spicyomelette`). The first entity used to reserve the
  span and the second was lost, even when the report wrote its identifier. Stage 2b now picks, for each
  mention, the entity named just before it by an alias link ("Lotus Blossom, also known as Thrip"), the
  one whose id is written right after it, whose canonical name it is, whose id is written
  elsewhere, or whose canonical name is written elsewhere; failing that, the first in index order, with
  one log line per name and document. An id written before the mention is not read. In `apply` mode the
  ordinary-word policy still withholds a mention with no identity (`ambiguous_identity`).
- **Stage 4 STIX mapping: TLP/CLEAR marking definitions are now emitted for every TLP level instead of only TLP:AMBER (#1238).**
  `marking-definition--TLP-CLEAR` (and the other levels) are produced with the correct `definition` payload and referenced from objects via `object_marking_refs`, so exported bundles validate against the TLP 2.0/2.1 marking vocabulary. Covered by `tests/test_issue_1238.py`.
- `BUNDLE_AFFECTING` now lists the fixes of #789-#793 and #968-#970 (Stage 3 retries, Snort parsing) and
  of #980 and #982 (ATT&CK ids written in a report, Stage 1 with no readable text).
- **`_merge_results` keeps `entity_quotes` (#1237, #966).** Stage 4 now anchors `x_ctiparsor_mentions` on the
  verbatim citation for entities found only by the LLM, instead of localizing by name alone; the merge unions
  the chunks' quotes, deduped by `name.lower()` with the best-evidenced one kept (#773 rule). Bundle-affecting
  for mentions of LLM-only entities.
- **More stages say when they could not do their work (#994-#999, ADR-0104).** The same rule as #982, applied
  to the cases its census left open. A load failure is not cached; the reason is in the stage report.
  - Stage 1: a scan-detection error (the PDF is read as text, without OCR), tables not read, and the
    table pass stopping at its cap (200 tables or 20,000 cells) give `degraded`, each with its note. A
    reference date that could not be read goes to the details of Stage 1 (`reference_date_error`), not
    to its state.
  - Stage 1f: figures that could not be listed give `degraded` ("figures not detected").
  - Stage 2c: a scoring or corpus error gives `failed`; a `TTP_HIGH_THRESHOLD` or `TTP_MEDIUM_THRESHOLD`
    that is not a number is named in the reason, with the default that applies, and warned once per
    process. In select mode, an unreadable `TTP_RETRIEVAL_EXCLUDE_CITED` gives `degraded` ("nothing excluded").
  - Stage 2g: cut off by the `alias_list` policy threshold, it is `skipped`, with the threshold and the
    stage's confidence, not `ran` with 0 entities.
  - Stage 3: a missing client (no key, no SDK) counts as a failed request (`extraction_provider_failed`),
    not as an empty answer.
  - Stage 3e: when `ENABLE_CONSENSUS=true` is refused (no `CONSENSUS_PROVIDER`, or the same as
    `LLM_PROVIDER`), the skipped reason says why instead of "disabled".
  - Stage 4: unreadable benign warning lists give `failed` and stop the run, when the benign filter is
    enabled; an unreadable revoked-id table gives `degraded`. In the ledger: a Sigma rule of the report
    that the bundle does not carry is `dropped` (`sigma_rule_end_not_found`, `sigma_rule_invalid_yaml`), a
    relationship refused by stix2 is `dropped` with the reason `stix2_refused`, on every path, and an
    object whose context could not be written carries `stamp_failed`.
  - Stage 4b: unreadable ATT&CK reference pairs give `degraded`.
  - Stage 4c: answers are counted (`long_distance_answered`, `long_distance_unparsed`,
    `long_distance_unanswered`) and the unreadable or missing ones are in the reason; it is `degraded` when
    no answer was readable.

- **One chunk's exception no longer fails the whole report (#1236, #969).** `process()`/`selection_only()` catch
  `Exception` per chunk (control exceptions — `TimeoutError`, `JobCancelled`, `RunAborted`, `KeyboardInterrupt`
  — still propagate) and route the chunk to `failed_work` → second try → `failed_chunks` with a note, instead
  of aborting the entire run.
- **A stage that could not do its work no longer reports `ran` (#982, ADR-0104).** The stage report has a
  fourth state, `degraded`: the stage ran and its result is usable, but incomplete, and the reason says why.
  It counts as run (`RunResult.ran()`, no `StageRequired`). An empty text after Stage 1 now fails the run;
  OCR that could not read some pages, an unexpected figure type (the figure is left unread and not cached),
  a missing spaCy model (unless `SKIP_HEAVY_MODELS`) or `iocextract`, and unreadable ATT&CK definitions at
  3f give `degraded`; an unreadable `gazetteer.json` fails Stage 2b. GLiNER's truncation warning is
  counted (`truncated_chunks`) instead of hidden. A failed load is no longer cached. The state shows on the
  report page, in two new `/metrics` gauges (`ctiparsor_jobs_with_degraded_stages`,
  `ctiparsor_jobs_with_failed_stages`), in one `optional dependencies missing` line when a worker starts,
  in the image smoke (a degraded stage is a problem) and in `evaluation score` ("stages degraded").
  ADR-0104 lists the silent empty returns that remain.
- **Content-Security-Policy hardening at the reverse proxy (#1235).**
  `docker/nginx/default.conf` now sends a restrictive `Content-Security-Policy` (plus `frame-ancestors`) on every response, with a per-route nonce-free policy adapted to the SPA; documented in `SECURITY.md` and covered by API tests (`tests/test_issue_1235.py`) and a Playwright spec (`frontend/e2e/csp-headers.spec.ts`).
- **An ATT&CK id written in a report is checked like one the model proposes (#980, ADR-0104).** Each id is
  classed against the embedded release. A tactic (`TA####`) gives no attack-pattern. A revoked id becomes
  the attack-pattern of its successor, merged with the model's technique when there is one; the id written
  stays on it as a `report` external reference, and the ledger says `attack_id_revoked` with `written`,
  `replaced_by` and `attack_release`. An id the release does not hold (newer, deprecated or mistyped) is
  held for review and stays out of the bundle until the analyst decides; the command line, which has no
  review, still ships it. The sentence or table line holding the id is its citation, labelled `reported`.

- **VLM: model-server responses are read with a size cap (#1234).** `_http_json`/`_http_get_json` read in
  64 KiB chunks up to a cap (default 10 MiB, `VISION_MAX_RESPONSE_BYTES`) and raise an explicit
  `_ResponseTooLarge` beyond it (early refusal on a declared `Content-Length`): a misconfigured or
  compromised model server can no longer OOM the worker.
- **Stage 3 no longer loses a passage to a passing provider error (#968, #969, #970).** A timeout or a
  dropped connection from an OpenAI-compatible provider (vLLM, Ollama, LM Studio) is retried, and so are
  408, 409, 429 and 5xx from both SDKs; other 4xx are not. `Retry-After` is obeyed up to 30 s, and the
  total time of one call is bounded by `LLM_RETRY_MAX_DELAY` (default: 3 × `LLM_TIMEOUT`). A passage
  whose answer could not be read is no longer saved to the checkpoint as done: it gets one second try at
  the end of the stage (not made once the provider is seen down), and the passages still failing are
  listed in the stage report (`failed_chunks`, with position and reason) and in the stage 3 message.
  When a passage has more than 30 IoCs, the list offered to the model takes them by turns across types
  instead of filling it with the first type in alphabetical order. New stage 3 counts:
  `provider_retries`, `ioc_omitted`, `failed_chunks`, `retried_chunks`, `recovered_chunks`.
- **API list endpoints are bounded (#1233).** `GET /api/jobs` without `limit` now returns the first page of
  500 with `X-Next-Cursor` (non-breaking; `limit` stays optional); `GET /api/jobs/{id}/entities` and
  `/relationships` cap at 5000 rows with `X-Truncated: true`. No contract change.
- **Snort parser fixes (#789-#793).** Nested IP lists are split by bracket depth; a `;` or `,` inside a
  quoted value no longer splits an option, and an escaped `\;` keeps its `;`; an unknown option name is
  rejected even when its value is a content modifier; a negated or space-led `pcre` keeps its `!`; a port
  range needs exactly two bounds with the low one first.
- **Web capture: `_launch_hint` no longer raises `IndexError` on an empty Chromium error message (#1232)** —
  the exception type name is used as the reason, and the actionable hint is preserved.
- **The image's Playwright moves to 1.65.2, which closes 15 Grype alerts.** Its driver embeds
  Node.js 26.13.1 in place of 24.22.1, which fixes CVE-2026-126051, CVE-2026-123863 to
  CVE-2026-123868, CVE-2026-123871, CVE-2026-123872, CVE-2026-123874, CVE-2026-123875,
  CVE-2026-123877, CVE-2026-123828, CVE-2026-123829 and CVE-2026-123862 (7 high, 6 medium,
  2 low). Only that pin moves in `requirements.lock.txt` (`pyee` leaves it, no longer a dependency).
  The image's Chromium follows the package: 156.0.8078.4 → 159.0.8154.6. The runtime stage now
  installs `libatomic1`: Node.js 26 links `libatomic.so.1`, which the slim base image lacks.
- **Frontend: `waitForBundleCurrent` honors an `AbortSignal` (#1231).** Leaving the review page no longer
  leaves the `/bundle/status` polling loop running (up to 120 useless requests per finalize); the signal is
  forwarded to `fetch` and aborts the in-flight request, and abort rejects with `AbortError`.
- **The Playwright 1.64.1 limitation is gone.** That driver predated the fix for
  microsoft/playwright#43242, so a URL capture with JavaScript enabled could come back empty when
  the page loaded its content through a redirected, credentialed cross-origin request. The 1.65.2
  driver, built on 2026-11-13, carries the fix.
- **Four small defects from the 19-day PR review (#1200).** (1) A domain-with-path `LIKE` pattern now escapes the
  path's `_` and `%` wildcards (STIX 2.1 §9.6) — bundle-affecting, see `BUNDLE_AFFECTING`. (2) The triage table's
  defang keeps `https://` → `hxxps://`. (3) Bundle lint L02 now fires only on duplicate names of named SDOs, not
  on two `file` objects with the same name and different hashes. (4) The opt-in blind 3d form
  (`STIX_VERIFY_BLIND`) is documented as not rendering assertion polarity (incompatible with ADR-0119).
- **Five CPython 3.14.10 alerts are reviewed and accepted.** CVE-2026-124249 (`http.cookiejar`),
  CVE-2026-115559 (`imaplib`), CVE-2026-115791 (the `tarfile` / `zipfile` command lines),
  CVE-2026-16052 (`http.cookies.Morsel`) and CVE-2026-19552 (`ssl.get_server_certificate`) are
  fixed in 3.16 only, and no newer 3.14 image exists. None is reachable from CTIParsor: the
  reasons are in SECURITY.md, each with its rule in `.grype.yaml`.

- **The 45-minute SSE progress cap now measures real elapsed time (#1228).** The stream age is read on the
  monotonic clock (`time.monotonic()`), not accumulated in poll intervals, so slow DB reads and re-authentication
  count: a stream cannot stay open ~4 hours on a slow database anymore.
- **The sign-in page has an animated background.** Behind the card, the report's graph grows like
  the world tree Yggdrasil: branches and roots draw themselves, ten nodes marked with runes light up,
  and two ravens fly along the branches. It is decorative (hidden from screen readers, no pointer
  events) and stands still for users who ask for reduced motion.
- **Queue loop fixes (#1227, #1230).** A loop returning from a DB outage no longer re-queues and re-claims its own
  running job (two subprocesses on one job with `WORKER_MAX_CONCURRENT >= 2`): `requeue_orphans` excludes the
  loop's running ids and `_kick_locked` refuses to re-claim one. And a failed `thread.start()` no longer leaves a
  rebuild `running` forever: the row goes back to `pending` and the next `kick()` picks it up.
- **The sign-in page explains what CTIParsor does.** Beside the card, a left column shows the path
  from a threat report to entities to STIX 2.1 objects, and an example graph of nine STIX objects
  drawn on the world tree Yggdrasil (one realm per object). On load, each object's ring pulses in
  turn and the relationships draw themselves once; the page then stays still. The illustration is
  hidden from screen readers, stands still for users who ask for reduced motion, and the left column
  is hidden below 1100px.
- **Non-canonical IPv4 with leading-zero octets are rejected (#1226).** `010.20.30.40`-style values (octal-ambiguous
  for `inet_aton`, refused by `ipaddress`, dedup-breaking) no longer reach the bundle: stage 2 discards them with
  `leading_zero_octet` and stage 4 guards `_entity_to_sco` for LLM/baseline entities. Bundle-affecting for
  existing extractions containing such values.
- **The 1.0 candidate `ee7847f` is qualified: every blocking gate passes.** The evidence, run on the
  candidate's image by digest between 2026-11-14 and 2026-11-15, is in
  `docs/releases/1.0-qualification.md`: the release dossier, a clean install of 0.8.0 upgraded and
  restored, the OpenCTI check, the failure recipe, the model journey, the qualified vLLM
  configuration measured with figures on (two runs, spread 0), figure reading with the default
  provider, and real use on five reports. `docs/releases/1.0-readiness.md` is filled, with every
  gate `pass`; the maintainer approved it on 2026-11-15 (`decision: release`). The qualified column of
  the capabilities table in `docs/support-policy.md` now cites that evidence; the `anthropic`
  provider stays not qualified, and several analysts working at once are still not qualified.
- **`WORKER_JOB_TIMEOUT` now applies during OCR and scans are capped (#1225).** The OCR loop of a scanned PDF
  checks the worker's deadline between page batches and before each page, and a new `OCR_MAX_PAGES` (default
  500, `0` = no cap, in `.env.example` and `contract/config.json`) stops cleanly beyond the cap with an
  incomplete-read note and `pages_failed` counted. A few-thousand-page PDF can no longer hold a worker for
  hours.
- **Bug triage of #875-#923 (ADR-0103).** 41 confirmed defects fixed, each with a regression test; six
  issues closed as not reproducible and two left open for a decision (#897, #914). Frontend: a `reader` no
  longer sees "Remove job" (#875); a dropped file that cannot be read shows a message (#876); Coverage shows
  an error with Retry instead of "0 rule", looks rules up by batches of 500 and resets when the job changes
  (#877-#879); a removed baseline object shows its name (#880); the download name never starts with `_`
  (#881); the `1f` stage no longer unticks Ingestion or shows `NaN%` (#882); entity ranges survive `İ`
  (#883), selections skip nested names (#884), a value named `constructor` no longer breaks the overlay
  (#885). Extraction: chunks respect `max_chars` (#912); a figure cut by the page edge is judged on what is
  visible (#913); `h[tt]ps[://]`, `fxp[:]//`, `{dot}` and `{at}` are refanged (#915); a URL with a final dot no
  longer yields a second domain (#916) and its user-info is no longer an email (#917); multicast and
  IPv4-mapped addresses are read as such (#920); `NO_PROXY` accepts `[::1]`, `host:port` and `*.domain`
  (#921); a malformed `attack_revoked.json` or CIRCL score is ignored (#911, #919); the manifest thresholds
  apply only to their own model (#918). Stage 3f/4c: a reply with an empty `selected` followed by a real answer
  is read (#905); the long-distance prompt is bounded (#910); the evidence span has no double space (#909);
  the TTP retriever loads its model before its corpus (#906). Detection: an empty Sigma or Suricata rule is
  refused (#898); Unicode line separators no longer break the synthesized Sigma (#899); `www.` is dropped from
  Sigma domain atoms (#900); refang and `CVE_` underscores (#901, #902); registry hive names and a final dot
  (#903); a scalar `tags:` (#904). API and tooling: a Unicode report name no longer makes the ZIP export
  answer 500 (#922); a malformed JWKS or a `NaN` claim is refused as a sign-in error (#923); auto-accept runs
  in one transaction (#887); `NaN` control-sample rates are refused (#886); a blank `display` no longer
  erases a promoted term (#890); `backfill_rule_bytes.py --batch 0`, a bad ATT&CK download that overwrote the
  bundle, a CRLF or spaced `CTI_DB_PASSWORD`, and a `.env` with no final newline are fixed (#892-#895).
  Re-ingest the Sigma corpora to apply #900 and #904 to stored rules.

- **Tracking debt triaged (#1220, ADR-0060).** The 11 ADRs whose code shipped while still `Proposed`
  (0115, 0117, 0118, 0119, 0121, 0133, 0136, 0137, 0138, 0139, 0140) are now `Accepted (2026-12-19)` with the
  code evidence cited; ADR-0119 records why #1047's alternative was not retained. Promised measurements and
  announced-but-undelivered functions are registered in `docs/eval/follow-ups-2026-12-19.md`.
- **The OpenCTI check no longer takes two ATT&CK techniques of one name for a duplicate.**
  `scripts/opencti_expectations.py` matched objects by name, value or alias, so two distinct
  techniques sharing a name failed "no second object of the same type and name, value or alias":
  seen on 2026-11-15 on a real bundle with "Spearphishing Attachment" (T1566.001, T1598.002) and
  "Code Repositories" (T1213.003, T1593.003), which OpenCTI 7.260930.0 rightly kept apart. A
  technique is now the same as another when their ATT&CK ids agree (the `mitre-attack` external
  reference, `x_mitre_id`, or the id of OpenCTI's MITRE extension in its export); the name decides
  only when neither carries one. Every other type is matched as before. The check still fails on
  the same ATT&CK id twice, and on two techniques of one name without ids. Used by
  `scripts/opencti_import_bundle.py` and `scripts/opencti_import_check.py`; a defect of the check
  script, not of the 1.0.0 candidate.

- **Four bundle/extraction defects from the code audit (#1219).** (1) Indicators of embedded rules carry the
  report's publication date as `valid_from` (bundle-affecting, `BUNDLE_AFFECTING`): a finalize rebuilds the
  same bundle for the same content. (2) Stage 5's "objects is a list" (#785) and extension-key checks run
  before the schemas-installed test: a malformed bundle is `invalid` even without schemas. (3) 3f
  `salvage_selection` also recovers a truncated bare-list answer. (4) Deleting a job no longer deletes
  another same-named job's legacy bundle file.
- **A client can no longer choose its own address behind the `proxy` profile.** nginx appended the
  peer's address to the `X-Forwarded-For` a client had sent, and with `FORWARDED_ALLOW_IPS=*` the app
  takes the first address listed: a client sending `X-Forwarded-For: 9.9.9.9` was seen as `9.9.9.9`,
  and the per-IP limits (the upload quota, the sign-in limits) could be dodged by changing the header.
  `docker/nginx/default.conf` now replaces the header with the peer's address. `.env.example`,
  `docs/docker.md` and `docs/deployment.md` say when `*` is safe: the app is reachable through that
  nginx alone, and nginx replaces the header; another load balancer in front of nginx is not covered.
  The effect on a running install is only the address the app sees, so no migration (#697, found while
  reading its text).

- **CI hardening (#1218).** The `taxii_response` fuzzer is now in the `fuzz.yml` matrix; a `secrets-scan` job
  (gitleaks, digest-pinned) scans the commits of each pull request; the `worker` service no longer carries the Chromium
  seccomp profile (only the API launches a browser); `publish-image` declares a `concurrency` group;
  `SECURITY.md` states the lock's real setuptools version (84.1.0, no known OSV advisory as of
  2026-12-19).
- **Complete Review waits for the edits already sent.** An edit whose answer arrived while the report was
  being completed made the page ignore the completion: the report was completed on the server, but the
  button stayed "Complete Review" instead of "Download STIX" (a race in the #809 fix, seen as a flaky
  keyboard journey). The page now waits, up to 10 s, for the row writes in flight before it counts the
  edits; an edit made during the finalize itself still leaves the bundle outdated.

- **Install/upgrade scripts hardened (#1217).** `setup.sh` strips quotes from `CTI_DB_PASSWORD` exactly like
  the Makefile; `db_upgrade.sh FORCE=1` now `pg_dump`s the target database into `backups/` before any
  `--clean`, and the script runs under `umask 077`; `.secrets/db_password` stays `644` inside its `700`
  directory, because postgres (uid 70) and app/worker (uid 1001) read the bind-mounted file under their own
  uids: a `600` file, briefly on `main`, stopped postgres at start on a native-Linux Docker daemon (if you ran
  `setup.sh` from `main` between #1299 and #1363, run it again); `alpine:latest` in the offline packaging
  scripts is pinned by digest.
- **The targets product needs one threat actor** (ADR-0101). Stage 4 no longer links every threat actor of a
  report to every country and sector it targets: the product is built only if the report names one actor,
  counted by object after Stage 4b's alias merge. With two or more, each pair no bundle edge covers is listed
  in the mapping ledger's `refused` (reason `ambiguous_actor`); a `targets` row the report states still ships
  with its quote. The edge's "Why" text says the actor is the only one named. This changes the bundle output
  (a `BUNDLE_AFFECTING` entry scoped "mapping" goes with the commit); no migration and no API change. The
  effect on precision and recall is not measured yet (`inhouse-bundle`).
- **Authentication posture hardened (#1216, ADR-0097).** Startup beyond loopback now requires a declared TLS
  proxy (`FORWARDED_ALLOW_IPS` + `X-Forwarded-Proto: https`) or the explicit `ALLOW_PLAINTEXT_HTTP=1` (added to
  `.env.example` and `contract/config.json`); a wildcard `FORWARDED_ALLOW_IPS` on a published port is refused
  (forgeable `X-Forwarded-For`). Account lockout counts failures per (username, client address) and ignores
  requests already holding a valid session of that account, so a known username can no longer be locked for
  everyone. `_mask_url` also masks a token placed in the URL userinfo. Additive contract: new `env
  ALLOW_PLAINTEXT_HTTP` entry.
- **Bug triage of 2026-11-14: fixes #740 to #841** (decisions in
  [ADR-0102](docs/adr/0102-bug-triage-2026-11-14-behaviour-decisions.md); each fix has a regression test
  named after its issue). Bundles change for the same report (two `BUNDLE_AFFECTING` entries).
  - **API, authentication, worker**: a concurrent create of one OIDC user name is a 409, not a 500
    (#740); a time out of range is a 400 (#741); a logout keeps its cookie deletion when the session was
    slid (#742); an absurd session lifetime is refused at start-up (#743); a malformed OIDC URL is an
    `AuthConfigError` (#744); stopping the embedded loop requeues its jobs (#747); the pipeline subprocess
    ignores SIGINT (#748); a caught error in a nested `get_conn()` no longer commits the outer
    transaction (#750); a NUL byte or lone surrogate in a bulk id is a 422 and in an upload's file name a
    400 (#758, #759); `POST /api/settings/corpora` answers 4xx, never 500, on input it cannot parse or
    store (#760, #761, #762); an entity created while its job is deleted, and a status PATCH racing a
    delete, answer 404 (#764, #765).
  - **Extraction pipeline**: Stage 2g keeps the last alias after an Oxford comma, reads accented
    capitals and drops a parenthetical annotation (#766, #769, #770); Stage 2d strips a trailing separator
    and retries a failed batch by chunk, recording FAILED when no chunk answered (#768, #775); Stage 2e
    reads offsets that are `None` and keeps the model's casing (#767, #774); GLiNER loads from its local
    cache first (#771); Stage 3 keeps an entry with a `null` field or a MITRE id alone, keeps a second
    chunk's evidence quote and trims spaces around an id (#772, #773, #776); gazetteer apostrophes are
    matched by one class (#803).
  - **STIX mapping and validation**: one id, one object in the bundle (#777, #778, #779, #780, #782,
    #784); a network-traffic takes a host of the right type (#781); a baseline URL with capitals in its
    path is found in the text (#786); an LLM conflict on a role the analyst set no longer withholds both
    native relationship dates (#802); a bundle whose `objects` is null or not a list is INVALID, and so
    is a bundle with no object at all (#783, #785); Stage 3doc is skipped after a failed Stage 3 (#787).
  - **Detection**: bracketed Suricata header lists, trailing comments and noise after normalization
    (#796, #797, #799); YARA dedup keys ignore comments and a module named in a string or comment is not
    an import (#798, #800); a download cut mid-stream is a failed sync and a PAX member name with a NUL
    byte is refused (#794, #795).
  - **Frontend**: `fetchMe` no longer sets the CSRF token, `AuthContext` does (#820); the Policy page
    is read-only until its GET answers, with an alert and Retry on failure (#814); Policy shows rules of
    every type and ignores malformed imports (#815, #825, #823); Review and Graph report a failed
    relationship write, do not mark a bundle current after an edit made during a finalize, and release
    their drag listeners (#809, #811, #812, #813, #816, #829, #832); `useSSE` ends on a refused stream
    (#819); `EntityPopover` closes on Escape after Back (#824); the new-report modal cannot be closed
    while a request is running (#826); smaller fixes in the source viewer, the PDF viewer, the coverage
    export and the API client (#822, #827, #828, #833, #834).
  - **Tooling**: the in-house runner's relations skip the technical based-on edges and name an object by
    its value, not by a pattern or an id (#836); `inhouse.score` ignores a negative relation without a
    whole triple instead of raising (#838); `run_directory` refuses a file given for a folder (#839);
    `--batch 0` is a usage error in both migration scripts instead of migrating nothing and exiting 0
    (#840); the OpenCTI expectations report creates a missing `--out-dir` (#841); `run_api` reads the
    repository's `.env` from any directory (#837); the Anthropic vision client gets the configured
    timeout (#805); `capture_url_to_pdf` without Playwright raises `CaptureUnavailable` (#806).
  - **Not fixed here**: the vendored Snort parser (#789 to #793, ADR-0070), and issues closed without a
    change (ADR-0102).

- **Docs/CI hygiene (#1213).** Fuzz counts read 7 targets / 7 in the matrix (#1218), `.env.example`'s TOC
  lists sections 15-16, ADR-0054 has a dated amendment for the node 24→26 bump, `.dockerignore` names the real
  offline `*_docker.sh` scripts, and the `policy.py` comment matches the `alias` default off.
- **Two defects found by the bug triage.** A network-traffic destination written against an arrow without
  spaces (`tcp/443->evil.com`) is read, so its entity yields a `network-traffic` object (#860, a
  `BUNDLE_AFFECTING` entry scoped "mapping"); the Review relationship creator takes a source or target
  the parent sets after it opened, so a second Shift+click fills the target (#861).

- **The Navigator layer counts techniques from domain-specific sources (#1212).** `GET /api/jobs/{id}/navigator`
  accepts `mitre-mobile-attack` / `mitre-ics-attack` `source_name`s (with a valid `T####` id) in addition to
  `mitre-attack`, so official Mobile/ICS baselines shipped verbatim (ADR-0090) are no longer counted as
  skipped with `X-Navigator-Techniques: 0`.
- **Three follow-ups of the bug triage.** The title of a network rule embedded in a report is read up to
  the rule's own closing parenthesis, so options in a trailing comment no longer set it (a
  `BUNDLE_AFFECTING` entry scoped "mapping"; #797 follow-up); the rate limiter lives in `api/rate_limit.py`,
  so a route module imports before `api.main` (#863); a bundle with no object at all is INVALID while a
  baseline emptied by its trusted objects stays VALIDATED (#785, ADR-0102).

- **One unstorable detection rule no longer aborts the whole corpus rebuild (#1210).** A rule field with a NUL
  byte or a lone UTF-16 surrogate is skipped with its reason in `file_errors` (same rule as the API boundary's
  `storable_text`); the rebuild/sync routes answer their summary instead of a bare 500, and corpora after the
  failing one are ingested normally.
- **The worker warns when its container cannot hold its concurrency.** At start-up, `queue_loop` reads
  the container's memory limit (cgroup v2 `memory.max`, then v1) and logs a warning if it is below
  `WORKER_MAX_CONCURRENT` × 4.4 GB (ADR-0037). It only informs: the default stays 1, an explicit value is
  never changed, and an unreadable limit says nothing (#675).

- **Private detection corpora can no longer be removed from the web UI/API (#1209, ADR-0006).** `DELETE
  /api/settings/corpora/{name}` answers 415 pointing at the CLI for a `private: true` corpus (like the sync
  route), and the Settings page no longer renders the Remove button on private rows, matching the page's own
  contract text.
- **The contracts have a page, and the support scope is aligned.** `docs/contracts.md` says what each of
  the five contracts guarantees, how a consumer reads the `x_` properties, how a fork changes a contract,
  and that only the Compose image is supported (#681). `docs/support-policy.md`, `ROADMAP.md`,
  `SECURITY.md`, `README.md`, ADR-0094 and the readiness record say the same thing about who 1.0 is for;
  what the evidence does not show yet is written "not qualified" (#713, which stays open for #707, #709,
  #710 and #711).

- **Docs: `docs/support-policy.md` stable-surface lists now match the contracts (#1208).** The job-status list
  includes `cancelled` (#1150/#1203) and the SSE event list includes `bundle_building`/`bundle_ready`.
- **The qualified LLM configuration gives a report an hour.** `WORKER_JOB_TIMEOUT=3600` joins the
  qualified configuration of ADR-0100: with figures read by the same vLLM server, the model journey's
  PDF ran past the default 1,800 s. The default is unchanged.

- **Two-image releases now publish and pin both digests (#1207, ADR-0133).** The README/upgrading install and
  upgrade blocks write `CTI_IMAGE` and `CTI_WORKER_IMAGE`; `scripts/release_files.sh` resolves, attests and
  publishes both images (two SBOMs, both digests in the Release notes via `release.py notes --worker-image`);
  `release.yml` tags both packages; `check_clean_install.sh` requires and verifies both.
- **The release dossier reads what it missed.** `scripts/check_release_dossier.py` reads the job
  logs whole from the REST API (`gh run view --log` stopped at a 70,000-character test id and lost the
  pytest summary line), recognises only a real pytest summary line (a test id quoting one no longer
  counts), and reads the required `CodeQL` check of code scanning on the merged pull request's head,
  the only commit it is posted on. The long-id test of `tests/test_baseline_stix.py` has short ids.

- **Docs: `docs/api.md` and `docs/web-ui.md` re-synchronized with the shipped contract (#1205, #1206, #1211).**
  The finalize route documents its 202 default and `?sync=1` (#1063) plus the `bundle/status` polling route; the
  SSE list names all seven events; the Review page lists its five view modes (#718); the completion table's
  `reference` default is `false` (ADR-0106, #666).
- **An exported ATT&CK technique carries its tactics and the report sentence that justifies it (#976,
  ADR-0107).** An `attack-pattern` the run's ATT&CK release holds now ships with `kill_chain_phases` —
  all its tactics, as MITRE's official bundle lists them, `kill_chain_name` per domain — and with
  `x_mitre_id`, `x_mitre_is_subtechnique`, `x_mitre_domains` (`x_mitre_platforms` once the index is
  rebuilt with them; `scripts/build_indexes.py` records them). Its `description` quotes the report
  first — the sentence Stage 3f verified, then the mention sentences that name the technique or its
  bare ATT&CK id, each a blockquote — followed by the extractor's summary marked `**Model summary:**`
  (escaped, defanged and cut at 400 characters like a quote: the model can copy hostile report
  content into it);
  `attack-pattern` joined the mention types of ADR-0093. The object id is unchanged (ADR-0066), so
  OpenCTI resolves the same technique, now with its tactics. What the actor did concretely stays on
  the `uses` relationship's description. The Stage 4 reference fixtures and `contract/stix.json` were
  regenerated; the OpenCTI candidate check now expects every phased attack-pattern to keep its tactics
  after import. The landing commit is listed in `BUNDLE_AFFECTING` (scope `mapping`).
- **Docs re-synchronized after the December PR wave (#1202).** Upload rate-limit scope, pinned Prometheus/Grafana
  versions, `DB_MIGRATION_LOCK_TIMEOUT_S` coverage (comment-only fix in the v0023/v0030 migrations),
  `make update-deps` scope, and the campaigns support status in `docs/support-policy.md` now match the code.
- **Missing changelog entries restored (#1202 audit).** #1063 (async finalize, PR #1112), #1085
  (`DB_MIGRATION_LOCK_TIMEOUT_S` bounds each statement, PR #1101), #1089 (orphan export-tmp sweep, PR #1097),
  #1094 (Graph page: reserved ghost ids, PR #1100).
- **Index builder supply chain (#976 security review, CWE-345).** `/tmp` is no longer a bundle
  search directory of `scripts/build_indexes.py` (world-writable), and the check is fail closed:
  when the output track's `attack_manifest.json` exists, every bundle used must be pinned in it —
  a sha256 mismatch is refused, and so is a bundle with no entry (the default manifest pins
  Enterprise/Mobile/ICS but not CAPEC), with a message saying to pin its sha256 there. Without a
  manifest, nothing is checked.
- **Web capture no longer reads a compressed response fully into memory (#1201).** Every fetch now sends
  `Accept-Encoding: identity` and any response with a `Content-Encoding` but no `Content-Length` is refused
  before any read (at every redirect hop): a gzip bomb can no longer OOM the shared worker. The residual memory
  limit is documented in `SECURITY.md` §8.
- **A domain followed by a path, written without a scheme, keeps its path (#1006).** `evil-c2[.]com/gate.php`
  gave only `domain evil-c2.com` at Stage 2; the path — often the most discriminating part of a network
  indicator — was lost, and the "out of scope" note of #972 is lifted. Stage 2 now also emits the
  host+path as a URL-typed entity whose value has no scheme (a STIX `url` SCO needs one), with the form
  the report wrote and the sentence holding it. Stage 4 keeps the domain's Indicator as it was and ships,
  in addition, an Indicator whose pattern matches the URL by its shape —
  `[url:value LIKE '%://evil-c2.com/gate.php%']`, covering http and https without inventing a scheme —
  carrying the written form (`x_ctiparsor_written`) and the citation (`x_evidence_text`), based-on the
  host's `domain-name` SCO. A trailing `/` alone (`evil.com/`) is still no path, a file path that
  looks like a domain (`payload.dat/x`) still creates nothing, a Windows path component
  (`C:\Windows\Temp\update.com/x`) is no host+path, an optional port is kept in the pattern
  (`%://evil-c2.com:8080/gate.php%`), and a URL with a scheme is unchanged — a schemed URL of the
  same host+path dedups the scheme-less spelling, one of a different path does not suppress it.
  Reserved TLDs are not filtered at Stage 2: the Stage 4 benign filter drops reference/reserved
  hosts (and the LIKE Indicator shares the host's domain-name SCO, so it inherits that decision).
  The pattern parses with stix2/stix2patterns and the bundle validates; OpenCTI 7.260930.0 imports
  the LIKE Indicator without refusing it (`scripts/check_opencti_candidate.sh --bundles`,
  0 refused of 13, twice), so the ADR-0067/0070 concern — an Indicator OpenCTI refuses, taking its
  edges down — does not apply. Known limitation: in the LIKE pattern, a `%` or `_` written in the
  report's path stays a wildcard (STIX 2.1 LIKE has no escape), so such a path can over-match only —
  the literal itself cannot be broken out of (quotes and backslashes are escaped).

- **The OpenCTI push now requires a `validated` bundle, like the preview (#1187, ADR-0118 amended).**
  `POST /api/jobs/{job_id}/export/opencti` answers 409 with the recorded verdict for `unverified`/`unknown`
  bundles, before any network call and without inscribing an `export_jobs` row; only `invalid` was refused
  before. Additive contract: the 409 response was already recorded.
- **The OpenCTI import is requalified weekly by a scheduled workflow (#937).**
  `.github/workflows/opencti-qualification.yml` runs every Monday and on demand,
  against the published image of the commit it runs on: the `qualified` job
  checks the OpenCTI version `docker/opencti-test/compose.yaml` pins by digest
  (a failure is a CTIParsor regression), the `latest` job checks the latest
  published `opencti/platform` tag and opens an issue labeled `interop` with the
  report when it fails; the workflow never runs on a pull request. All six
  images of the test stack are pinned by digest (`name:tag@sha256:…`), and
  Dependabot proposes their upgrades (new `docker-compose` entry for
  `/docker/opencti-test`). Each run uploads its report as an artifact and writes
  the run's row of the new OpenCTI compatibility table of
  `docs/support-policy.md` (first row: 2026-12-14, 87 of 87 expectations and
  1 WARN on main's image at `5a7954a`, documented local run).
  `scripts/check_opencti_candidate.sh` gains `--opencti-image` / `--opencti-latest`
  and `OPENCTI_PORT`; `scripts/opencti_expectations.py` gains the
  `latest-opencti`, `table-row`, `issue-body` and `opencti-version` subcommands
  (Docker Hub queried over TLS to a verified IP, records bounded in size and
  depth, untrusted values rendered as code spans). `docs/releasing.md` states
  which OpenCTI version is qualified and when the previous one stops being.
  `tests/test_opencti_qualification.py` (38 tests).

## [1.0.0] - 2026-11-14

- **1.0, the first stable release.** It makes three promises, and only these
  ([support-policy.md](docs/support-policy.md#what-10-promises)):
  - **a stable contract**: the surfaces recorded in `contract/` (the HTTP API, the CLI, the configuration,
    the STIX output, the formats) change incompatibly only in a new major version;
  - **data that survives**: an upgrade from the previous release, and a restore from a backup, keep the
    reports, the review decisions, the baselines and the bundles;
  - **measured, published limits**: the extraction measured on the bundle the release exports, with its
    denominators and limits.

  What 1.0 does not promise is listed in the same page. The qualified LLM configuration is a local vLLM
  serving Qwen3.8 27B, for text and figures (ADR-0100); other providers are supported, not qualified.
  The release record, [docs/releases/1.0-readiness.md](docs/releases/1.0-readiness.md), lists each gate,
  its evidence on this release's commit and image, and the maintainer's decision.
- **From 0.8.0**: no schema migration, no API change and no configuration change.
## [0.8.0] - 2026-11-13

A minor release under ADR-0085 §8: it adds two schema migrations, changes API answers and bundle
output, and changes the project's licence. It gathers the V1 work since 0.7.0 and is the base the 1.0
candidate will be qualified against (its upgrade and clean-install gates start from 0.8.0).

- **Licence:** the project is now under the GNU AGPL version 3 only (`AGPL-3.0-only`); it was Apache-2.0.
- **Schema migrations 21 and 22**, applied at start: `jobs.activity_at` (a human decision renews the
  retention clock) and the `job_file_cleanups` table (file removals retried after a failed delete). Back up
  before upgrading (docs/upgrading.md).
- **API**: `POST /api/jobs/{id}/finalize` answers 409 for a report that is uploaded, queued or processing,
  and 404 for a report deleted meanwhile; `POST /api/ingest/url` answers 503 when the capture proxy is not
  set; `DELETE /api/jobs/{id}` may carry `files_pending`. The contract records the job statuses, the
  `X-Bundle-Validation` values, the SSE event names and the detection export layout.
- **Configuration added**: `CTIPARSOR_CAPTURE_ALLOW_DIRECT`, `GLINER_ENTITY_TYPES`. Default changed:
  `OCR_LANG` is `auto` (it was `eng`).
- **Bundles change** for the same report: Stage 2d (CyNER) is off by default (ADR-0099), Stage 2e (GLiNER)
  asks for sectors and countries (ADR-0098), and scanned pages are read in the languages of their script.

**Upgrade notes.**

- **A URL capture outside Docker now needs `CTIPARSOR_CAPTURE_PROXY`** (a Squid egress filter); without it
  the capture answers 503. The Docker stack already sets it. `CTIPARSOR_CAPTURE_ALLOW_DIRECT=1` is for
  development and tests only: it leaves the DNS-rebinding gap open.
- **The `backup` profile gains a one-shot `backup-init` service**, the only container that runs as root
  (with `CHOWN` only). Start the profile as before; it runs first.
- **CyNER is off**: set `CYNER_ENABLED=true` to keep 0.7.0's entity output. **OCR is slower** on scanned
  pages with `auto`: set `OCR_LANG=eng` to keep 0.7.0's reading.
- A batch run (`--input-dir`) names colliding bundles `_2`, `_3`, ... instead of overwriting one.
- `python -m api.admin disable` refuses to disable the last enabled admin.
- The image is about 50 MB larger (the OCR language packs).

- **More V1 fixes (#739, #757, #801, #807, #835).**
  - *Security:* the URL capture checks every redirect hop (a public page could redirect it to an internal
    address) and **requires `CTIPARSOR_CAPTURE_PROXY`**: without it the capture answers 503. Compose sets
    it. `CTIPARSOR_CAPTURE_ALLOW_DIRECT=1` allows a direct capture for development and tests only (#801).
  - *Accounts:* a concurrent change of an account's name no longer restores a role or re-enables an account
    another admin changed; `python -m api.admin disable` refuses the last enabled admin (#739). An OIDC
    sign-in no longer demotes the last enabled admin: the role is kept and a warning is logged.
  - *Finalize:* refused with 409 for a report that is uploaded, queued or processing, writing nothing; a
    report deleted during a finalize is a 404 instead of a 500 or a success (#757).
  - *Web UI:* the Graph page is read-only for a reader (#807).
  - *Backup:* a one-shot `backup-init` service gives the status volume to the backup user, so the status
    reaches `/metrics` and the backup alerts can fire (#835).
- **OCR in 23 languages.** The image installs the Tesseract packs of the most spoken languages and of
  frequent CTI sources. `OCR_LANG` defaults to `auto`: each scanned page is read in the languages of its
  script, found by Tesseract's script detection. English reads as before (CER 0.0061 either way on the
  measured pages); a page takes about 2.7 times longer. `OCR_LANG=eng` restores the previous reading.
  **Bundles change** for scanned documents.
- **ADR-0100: a local vLLM is the qualified LLM configuration of 1.0** (Qwen3.8 27B, text and figures).
  Anthropic stays supported and is not qualified. `scripts/measure_default_provider.py` measures that
  configuration by default.
- **Qualification runs and tools.** The failure recipe checks the disk alert on a dedicated test filesystem
  (`--disk-test-fs`); `scripts/measure_queue_load.py` measures queue load profiles (#710). The browser journey
  runs with sign-in (`check_browser_e2e.sh --auth local`, a CI step) and against an OIDC test provider (#707).
  The dossier tests read the Grype rules of their recorded run (#830).
- **Dependencies.** `opentelemetry-api` 1.45.2 in the OpenCTI check's lock (traceparent ReDoS).
- **V1 fixes (issues #706, #707, #722–#724).**
  - *Review:* the page keeps the server's decisions apart from the writes still in flight. A decision the
    server refuses (403, 500, network) is undone on screen and shown with Retry; Undo all reports the cards it
    could not undo; a refresh shows decisions made in another session (#706). A reader opens a report
    read-only: no status change on opening, no write control, no writing shortcut (#707).
  - *Retention:* a human decision or edit renews a report's retention clock (`jobs.activity_at`, migration 21);
    reading it does not (#723).
  - *Deletion:* the files a filesystem error leaves after a report's rows are deleted are recorded in the same
    transaction (`job_file_cleanups`, migration 22) and removed again at start-up, on each sweep and on a
    repeated `DELETE`, whose answer carries `files_pending` while files remain (#724).
  - *CLI:* a batch plans every bundle path before the first file runs, so `report.md`, `report.txt` and
    `report_txt.md` no longer overwrite one another; the summary prints the path each file wrote (#722).
  - *OIDC:* a `nonce` claim with a NUL byte or a lone surrogate redirects to `/login?error=token` instead of
    answering 500 (#646). The sidebar shows `CTIParsor` and the frontend version (#645).
- **V1 qualification tools.** `scripts/check_release_dossier.py` checks a candidate's delivery proofs before
  the tag: CI jobs, image digest and attestations, Grype alerts against `.grype.yaml` and SECURITY.md (#712).
  `scripts/opencti_import_bundle.py` runs the step-7 checks on any bundle and imports it twice to check
  idempotence (#708). `contract/` records the job statuses, the `X-Bundle-Validation` values, the SSE event
  names, the detection export layout (`contract/formats.json`) and `x_ctiparsor_enrichment` (#657).
  `scripts/check_doc_links.py` checks every relative Markdown link and anchor, in `make check-docs` and CI (#654).
- **Security.** `soupsieve` is floored at 4.0 (CVE-2026-126190). CVE-2026-119170 (CPython 3.14.10, hashlib in
  FIPS mode only) is accepted until the base image carries 3.14.11: the image runs with FIPS mode off.
- **Documentation (#647–#662, #713).** Docstrings for every `api/` and `pipeline/` module, public function and
  response model, the scripts, `models/` and the evaluation commands, with tests that keep them; comments in the
  long functions; the vendored Snort parser documented, and marked modified in THIRD_PARTY_NOTICES.md. New:
  routes outside the OpenAPI schema and the internal errors with their answers (`docs/api.md`), the HTTP
  security headers (SECURITY.md), the log tags (`docs/operations.md`), the `APP_UID`/`APP_GID` build arguments
  (`docs/docker.md`), and a support table that separates implemented, qualified and limits per capability
  (`docs/support-policy.md`). The Key-techniques cut-offs of Stage 3's context are named constants.
- **Project licence changed** from Apache-2.0 to GNU AGPL version 3 only
  (`AGPL-3.0-only`). Third-party components retain their own licences;
  `REUSE.toml` and `THIRD_PARTY_NOTICES.md` identify them.
- **Attribution and branding**: `NOTICE` identifies the project's origin and
  explains existing AGPL obligations; `TRADEMARKS.md` distinguishes
  independent products and services from the official project. Commercial
  use remains permitted under the licence, without a contact or payment
  requirement.

- **Stage 2d (CyNER) is off by default** (ADR-0099). Set `CYNER_ENABLED=true`
  to run it as before; an `.env` that already sets it does not change. Measured
  end to end on AnnoCTR dev and the 8 in-house reports
  ([docs/eval/ner-swap-2026-11.md](docs/eval/ner-swap-2026-11.md)), without it
  the false malware go from 132 to 46 on dev and from 319 to 135 in-house, the
  false threat actors from 31 to 12 and from 58 to 28, and the true malware
  from 34 to 32 and from 98 to 96. **Bundles change** for the same report:
  fewer malware and threat actors that only the NER proposed. On the in-house
  set the correct tools go from 63 to 84. In these runs a pipeline process
  goes from 5.8 to 1.5 GB on dev and from 6.1 to 2.2 GB in-house, with CyNER
  and GLiNER both not loaded; CyNER's share alone was not measured. Rows
  already stored with `source="cyner"` stay as they
  are.
- **Stage 2e (GLiNER) never asked its model** (ADR-0098). gliner 0.2.29's
  `predict_entities` takes one string and returns `[]` for a list of chunks,
  without an error: the stage recorded `ran` with 0 entities for every report.
  A batch now goes through GLiNER's batch API, an answer that is not one list
  per chunk is asked again chunk by chunk, and the stage report says `failed`
  when the model did not load or answered nothing. The entry counts `chunks`
  and `chunks_unanswered`.
- **Configuration added**: `GLINER_ENTITY_TYPES`, the entity types Stage 2e
  asks for (`identity`, `location`, `campaign`, `infrastructure`, `malware`,
  `threat_actor`). The default is `identity,location`. **Bundles change** for
  the same report: Stage 2e answered nothing in 0.7.0, and now adds the
  targeted sectors and countries GLiNER finds. Measured without the LLM on
  AnnoCTR dev, GLiNER alone finds 37 correct sectors for 30 false and 7
  correct countries for 4 false; its effect beside the LLM, which finds
  sectors and countries too, is not measured. A run loads the GLiNER model
  again. Set to an empty value, the stage is skipped
  (`disabled: GLINER_ENTITY_TYPES names no entity type`) and the model is not
  loaded.

## [0.7.0] - 2026-11-10

A minor release under ADR-0085 §8: it adds schema migrations and API
operations, and changes bundle output. It carries the shared-service work of
ADR-0097: opt-in authentication (local accounts, OpenID Connect), roles per
operation, an audit trail, the TLP egress policy, `/metrics`, scheduled
backups and bounds on the queue, with the qualification runs of the 1.0
candidate (failure recipe, the journey with the real models, the in-house
measurement on the exported bundle).

- **Schema migrations 17 to 20**, applied at start: `jobs.attempts` (17); the
  account tables and `jobs.imported_by` (18); `oidc_logins` (19);
  `audit_events` (20). Back up before upgrading (docs/upgrading.md).
- **API**: the sign-in, account, admin and audit operations, `GET /metrics`,
  optional pagination of `GET /api/jobs`, 507 on a nearly full disk, and the
  response models in the OpenAPI schema. With `AUTH_MODE=off`, the default,
  every route answers as before.
- **Configuration added**: `AUTH_MODE`, `SESSION_TTL_HOURS`,
  `LOGIN_RATE_LIMIT`, `OIDC_*`, `AUDIT_RETENTION_DAYS`, `LLM_LOCAL_HOSTS`,
  `JOB_MAX_ATTEMPTS`, `UPLOAD_MIN_FREE_MB`, `METRICS_TOKEN`, `BACKUP_*`,
  `CORPUS_TARBALL_MAX_BYTES`, `CORPUS_EXTRACT_MAX_BYTES`.
- **Bundles change** for the same report: Stages 3d, 3doc and 3f run by
  default, and the Anthropic defaults move to the Claude 5 generation.

**Upgrade notes.**

- **A hosted LLM no longer receives an AMBER report.** An unmarked report is
  AMBER (`STIX_TLP=amber`), and AMBER, AMBER+STRICT and RED go only to a local
  provider. With `anthropic`, `gemini` or `mistral`, Stage 3 is then skipped,
  with the reason in the stage report. Mark the report CLEAR or GREEN, set
  `STIX_TLP`, or use a local model.
- **`AUTH_MODE=off` refuses a published address that is not loopback.** A
  stack with `CTI_BIND` beyond 127.0.0.1 does not start until `AUTH_MODE` is
  `local`, `oidc` or `both` (docs/deployment.md, *Authentication*). Create the
  first admin with `python -m api.admin create-admin --username <name>`.
- More LLM calls per report: about 1.4 times for 3d and 3f each, and one
  whole-report call for 3doc. Set `ENABLE_STIX_VERIFICATION=false`,
  `ENABLE_DOCUMENT_LEVEL_RELATIONS=false` or `ENABLE_TTP_VERIFICATION=false` to
  keep the 0.6.0 behaviour.
- A local model needs a longer `LLM_TIMEOUT` than the 120 s default: the
  failure recipe's stack timed out at 120 s with Qwen3.8 27B and ran at 600 s.

- **The 1.0 candidate measured on `5aa3e32`** (`docs/eval/inhouse-bundle-2026-11.md`): the in-house set scored on
  the exported bundle gives the same figures as `fe0b0f3` on every layer; authentication, egress and audit change no
  extraction.
- **Docs caught up with authentication, egress and audit.** An audit of README and docs/ against the code
  corrected the statements that said there is no authentication, the schema doc (migrations 17-20), the
  TLP limit on hosted LLM providers (a key alone does not turn Stage 3 on under `STIX_TLP=amber`), the API
  status codes and permissions, the diagrams, and stale counts and links.
- **End-to-end journey with the real models** (ADR-0097 item 24, `scripts/check_model_journey.py`,
  `docs/releases/1.0-model-journey.md`): a PDF upload and a URL capture on a running stack, checked for the
  job's end, the stages and models that ran, the extraction and a STIX 2.1 bundle with no dangling
  relationship. Its first run, on the CI image of `5aa3e32` with vLLM Qwen3.8 27B, passed every check.
- **Failure recipe run on the candidate** (ADR-0097 item 23, `docs/releases/1.0-failure-recipe.md`): on the CI
  image of `5aa3e32`, worker-killed, llm-down, database-down and restore-drill passed; disk-nearly-full was not
  checked (628.9 GiB free). The documented restore line took 6.7 s on a 26 MB dump.
- **Where the relation false positives come from** (`docs/eval/relation-false-positives-2026-11.md`, `scripts/relation_fp_breakdown.py`). Of the 2,041 false positives of the in-house bundle run, 66.3 % are
  the co-mention `targets` links (every threat actor of a report to every target it names, none true), 17.0 %
  Stage 4b ATT&CK-reference and transitive edges. Relations quoted from the report have a precision of 0.307.
- **Robustness fixes for 27 reported issues (#609-#635).**
  - *API:* a NUL byte or a lone UTF-16 surrogate gets a 4xx, never a 500. This covers the login (the
    wrong-password 401), the admin user and token bodies, the own-token name, the jobs and audit
    cursors, the audit `user`/`route` filters and the OIDC claims. A failed OIDC account creation
    redirects to `/login?error=account`.
  - *Pipeline:* a corrupt PDF or DOCX is a `ValueError`. `main.py --input-dir` goes on after a file
    that fails. A JSON answer nested past the recursion limit is unparsable rather than a failed
    job, and `validate_bundle` returns an `invalid` verdict for one. Stage 4b handles dict STIX
    objects. "February 29" without a year finds the previous leap year.
  - *Detection:* `check_pattern` returns `unverified` for a type it has no parser for. Snort `pcre`
    options survive a parse and re-serialisation. Corpus tarball sync is capped by the new
    `CORPUS_TARBALL_MAX_BYTES` (2 GiB) and `CORPUS_EXTRACT_MAX_BYTES` (8 GiB) settings.
  - *Web UI:* a new API token no longer shows "Copied" from the previous one. The coverage banner
    stays at or below 100%. Relationship arrows reach deobfuscated IoCs, and the arrow of the
    relationship clicked in the rail is highlighted. A bundle download is never named `_stix.json`.
    The detection export POST encodes the job id.
  - *Scripts:* `--help` and import work without optional dependencies, and missing coverage data
    exits cleanly.

- **`scripts/opencti_import_bundle.py`** imports any bundle into the
  throwaway OpenCTI and reads every object back by STIX id: counts per type
  (sent, found, missing, refused) in `output/opencti-import/<UTC time>/`, exit
  0 only when nothing is missing or refused. The real-use protocol (ADR-0094
  item 10) uses it for a real report's bundle.

- **The Anthropic defaults move to the Claude 5 generation.** Text:
  `ANTHROPIC_MODEL` defaults to `claude-sonnet-5-5` (was `claude-sonnet-4-6`),
  in the code and in `.env.example`; figures: `VISION_PROVIDER=anthropic`, or
  `auto` with `LLM_PROVIDER=anthropic`, reads them with `claude-haiku-5-5` (was
  `claude-haiku-4-5`). An `.env` that names a model keeps it. The default
  provider's measurement (ADR-0094 item 11) is made on these models.
  **Bundles change** for an install that relies on the defaults.

- **Corpus URLs no longer show their secrets in the settings API.** A
  token in a corpus `git` or `tarball` URL (in its password, or a `token`,
  `access_token`, `private_token`, `key` or `sig` parameter) comes back as
  `***`, and so does any URL in a sync or corpus error message. A create with
  a `***` URL is refused with 400. The stored URL and the fetch are unchanged.

- **A run records the embedding model it loaded, and an evaluation run
  refuses a fallback** (ADR-0094 item 13). The Stage 2c entry of the stage
  report now carries `embedding` (the model requested, the one loaded, whether
  that is a fallback, the model the cache was built for, the thresholds) and
  `ttp_mode`; when the cache was built for another encoder the stage is
  skipped with a reason naming both models and the rebuild command, instead
  of "unavailable". `python -m evaluation run` and `inhouse-run` stop before
  the first document on a fallback or a mismatched cache, write the status to
  `run.json` (`embedding`), and refuse to resume a run on another loaded
  model. An analyst's run goes on as before. No bundle changes.

- **Scheduled backups** (ADR-0097 work item 19): an opt-in `backup`
  Compose profile runs the documented `pg_dump` and `cti-state` archive daily
  at `BACKUP_TIME` (UTC, default 02:30) to `BACKUP_TARGET`, checks both files,
  keeps the newest `BACKUP_KEEP` pairs (default 7), and writes a status file
  the app reads (`BACKUP_STATUS_FILE`). Without `BACKUP_TARGET` the service
  refuses to back up; the rest of the stack starts as before.

- **The API's responses are described in the OpenAPI schema** (ADR-0094
  item 1's gap). Every JSON operation declares a response model, with
  `extra="allow"` and `response_model_exclude_unset=True`: a field the model
  does not declare is still returned, and a key a route leaves out stays out,
  so **no response changes**. Values read from the database are typed loosely,
  so a row stored by an older release still reads. The ZIP exports, the source
  file, the bundle and the progress stream declare their media type instead.
  `contract/openapi.json` now records the response fields (compatible
  additions only, none breaking).

- **`GET /metrics`** (ADR-0097 work item 18): Prometheus text format with
  job, worker, queue-age, database, disk and backup metrics, for loopback
  clients or a client with the `METRICS_TOKEN` bearer (serve it behind TLS).
  `docs/monitoring/ctiparsor.rules.yml` has the alert rules, and
  `docs/operations.md` the procedure for each alert.

- **Stage 3d (relationship verification) and the document-level relation
  pass (Stage 3doc) are on by default**, in the code and in `.env.example`
  (`ENABLE_STIX_VERIFICATION=true`, `ENABLE_DOCUMENT_LEVEL_RELATIONS=true`);
  `contract/config.json` records both as changed defaults. Cost: about 1.4
  times the LLM calls for 3d, and one extra call over the whole report per
  run for 3doc (billed calls with `anthropic`; minutes per long report on a
  local model). **Bundles change** for the same report: 3d drops the claims it
  cannot quote, and 3doc adds relationships between facts stated far apart.
  To keep the previous behaviour, set `ENABLE_STIX_VERIFICATION=false` and
  `ENABLE_DOCUMENT_LEVEL_RELATIONS=false`. `NER_PRECISION_FILTERS=true` and
  `STIX_ENRICHMENT_ENABLED=true` are now written uncommented in
  `.env.example`; their values, which the code already defaults to, are
  unchanged.

- **Authentication** (ADR-0097 work items 14 and 15, part A). `AUTH_MODE`
  (`off` by default, as before; `local`; `oidc` and `both` are refused until
  OIDC lands) turns on local accounts with Argon2id passwords, server-side
  sessions (cookie `ctiparsor_session`, 12 h sliding, `SESSION_TTL_HOURS`,
  `X-CSRF-Token` on cookie-authenticated writes) and `ctp_` bearer tokens for
  scripts (90 days by default). Every operation requires the role of
  `docs/api-permissions.md` (reader, analyst, admin); an analyst deletes only
  the reports they imported (`jobs.imported_by`), an admin any. Anonymous
  requests for `/api` and the docs get 401 before any body is read. Sign-in
  attempts are counted before the password is checked: 5 per username in 15
  minutes lock it (the real owner too, until `set-password`), and sign-in is
  limited per address (`LOGIN_RATE_LIMIT`, default 10/minute). The cookie is
  `Secure` over HTTPS only. `python -m api.admin` creates the first admin and
  manages users and tokens. With `AUTH_MODE=off`, the API refuses to start on
  a published address that is not loopback. Migration v0018 adds the account
  tables. OIDC, the sign-in page, the admin pages and the audit trail come next.

- **Sign-in with an OpenID Connect provider** (ADR-0097 items 14 and 15,
  part B). `AUTH_MODE=oidc` or `both` now works: the authorization-code flow
  with PKCE, `state` and `nonce`, tied to the browser that started it by a
  short-lived `ctiparsor_oidc` cookie. The ID token is checked against the
  issuer's keys (signature, issuer, audience, expiry, nonce). The role comes
  from the groups claim through `OIDC_ROLE_MAP` at every sign-in; no mapped
  group, no sign-in. Accounts are created at the first sign-in, never merged
  with a local one. New settings `OIDC_*` (the client secret is read from
  `OIDC_CLIENT_SECRET_FILE`), routes `GET /api/auth/oidc/login` and
  `/callback`, migration v0019 (`oidc_logins`), dependency `joserfc`. The
  request log no longer prints query strings.

- **The worker no longer logs a database backup after each report.** It never
  took one: both stores are PostgreSQL (ADR-0053) and `backup_db()` only
  logged where `pg_dump` is. The function is removed. Back up with `pg_dump`
  and the `cti-state` archive, as docs/docker.md describes.

- **Sign-in and access management in the web interface** (ADR-0097 items 14
  and 15, parts C and D). With `AUTH_MODE` on, the interface has a sign-in
  page (local account and, when configured, the organisation's provider), a
  user menu with Sign out, and returns to the page you were on after a 401;
  controls a role cannot use are hidden (the server still decides). Admins get
  an Access page (create users, change roles, disable, set passwords, create
  and revoke any token) and every user a My tokens page; a token is shown once,
  and is created only from a signed-in session, never with another token. New
  routes `GET /api/auth/methods` (open), `/api/admin/users`, `/api/admin/tokens`
  and `/api/auth/tokens`. With `AUTH_MODE=off` nothing changes.

- **Bounds** (ADR-0097 work item 20). `GET /api/jobs` takes optional
  `limit` and `cursor` (keyset pages, `X-Next-Cursor`); without them the list
  is unchanged. A job whose lease is lost more than `JOB_MAX_ATTEMPTS` times
  (default 3) is failed as "quarantined" instead of requeued; a clean worker
  stop does not count. Uploads and ingests are refused with 507 when less
  than `UPLOAD_MIN_FREE_MB` (default 1024) is free. Migration v0017 adds
  `jobs.attempts`.

- **Load and failure recipe** (ADR-0097 work item 23).
  `scripts/check_failure_recipe.py --i-know-this-stops-services` causes five
  failures on a Compose stack (a worker killed mid-job, an LLM endpoint that
  refuses, the database stopped, an upload with the disk below
  `UPLOAD_MIN_FREE_MB`, the documented backup restored into an empty database)
  and checks the data, the job state and the alert each must raise, with a
  Markdown and a JSON report. An alert that cannot be judged (a disk with room,
  a rule form the checker cannot read) is reported as not checked, never as
  passed. `docs/releases/1.0-failure-recipe.md` says what each case proves; the
  restore duration (RTO) comes from a real run.

- **TTP self-verification (Stage 3f) is on by default in the code.** It was
  already `ENABLE_TTP_VERIFICATION=true` in `.env.example`; the code's fallback
  was `false`, so a process started without `.env` did not run it. Cost: about
  1.4 times the LLM calls, as Stage 3d, since a technique with a high-confidence
  semantic match is skipped. **Bundles change** for an install whose `.env`
  does not set `ENABLE_TTP_VERIFICATION`: techniques without a quote in the text
  are dropped. To keep the previous behaviour, set
  `ENABLE_TTP_VERIFICATION=false`. The run's recorded configuration shows the
  switch as `true` when it is unset.

- **Audit trail** (ADR-0097 work item 17). Every state-changing API request
  and every change made with `python -m api.admin` is recorded: who (user,
  role, session or token), what (method, route, path parameters), the status
  and outcome, the client address and the request id. Records are JSON lines
  on the `ctiparsor.audit` logger and rows of the new `audit_events` table
  (migration v0020); admins read them with `GET /api/audit`. A request or
  response body, a query string, a header, a cookie, a token or a password is
  never recorded. An anonymous request refused with 401 is a log line only.
  `AUDIT_RETENTION_DAYS` (default 365, 0 keeps all) sets how long rows stay.

- **The review page shows why a stage did not run**, and highlights a refusal
  by the TLP egress policy with what to do (mark the report CLEAR or GREEN, or
  configure a local model). The New report dialog warns under the TLP picker
  when the marking would be refused for the configured providers, without
  blocking the import. API: `GET /api/jobs/{id}` returns `stages` (the stored
  stage report), and `GET /api/llm/egress?tlp=` returns the verdict for text
  and figures.

- **TLP egress policy** (ADR-0097 work item 16). A report marked AMBER,
  AMBER+STRICT or RED, or unmarked (AMBER unless `STIX_TLP` says otherwise),
  goes only to a local provider: `vllm`, `ollama` or `lmstudio` on a loopback
  or private address (not link-local, not behind a configured proxy), or a
  host named in the new `LLM_LOCAL_HOSTS`. Otherwise Stage 3 and what follows
  it (3d, 3e, 3f, 3doc, the 4c long-distance inference) and Stage 1f are
  skipped before any call, with the reason in the stage report; a required
  Stage 3 fails the run. The Stage 3 and 1f records carry an `egress` entry.
  **With the default `anthropic` provider, an unmarked report no longer gets
  LLM extraction**: mark it CLEAR or GREEN, or use a local model.

- **`scripts/measure_default_provider.py`**, the billed measurement of the
  default provider (ADR-0094 item 11): two AnnoCTR test runs and two in-house
  runs at `LLM_TEMPERATURE=0` with figure reading on, then the spread between
  the repetitions. It refuses a missing key, another provider or model, a
  non-zero temperature or an existing run name. `--dry-run` prints the
  commands; `--estimate` counts the calls and characters of a past run
  (input tokens approximated from characters; prices as arguments).

- **The exported bundle is measured on the in-house set**
  ([docs/eval/inhouse-bundle-2026-11.md](docs/eval/inhouse-bundle-2026-11.md),
  ADR-0094 item 6). 0.6.0 and the 1.0 candidate, run at the same configuration
  (vLLM Qwen3.8 27B, temperature 0, seed 13, Stages 3d, 3f and the
  document-level relations on), export the same bundles on the 8 reports: no
  regression. Per layer: IoCs F1 0.553, techniques 0.617, relations 0.110
  (precision 0.063), malware precision 0.231, threat actors 0.274; 17 of 36
  negative cases violated. `docs/support-policy.md` and the 1.0 readiness page
  carry the figures.

- **The in-house evaluation scores the exported bundle** (ADR-0096, ADR-0094
  item 6). `python -m evaluation inhouse-run` now keeps Stage 5 on and writes
  each report's bundle to `data/eval/inhouse-runs/<name>/bundles/` with its
  verdict and sha256 (`run.json` gains `"format": 2`).
  `inhouse-score --from bundle` scores that bundle against the gold; a report
  with an error, a verdict other than `validated`, a missing or altered file
  or an unresolved reference is listed in `documents_unscored` and the
  command exits non-zero. `inhouse-compare A B` prints the per-layer and
  per-document delta of two scores and refuses scores of another format,
  source or gold. `--from run` stays the default with its former meaning.
  `--from run` scores keep their values; its `micro` now lists the four
  entity types, zeros included. No run on the 8 gold reports has been made
  with this code yet.

## [0.6.0] - 2026-11-08

A minor release under ADR-0085 §8 because it changes bundle output: a
legitimate observable named in a report (a Windows system binary or DLL, a
standard Unix file, a standard registry key, a value no IoC type fits) keeps
its observable but no longer gets an Indicator (ADR-0095). It also records the
in-house evaluation set as gold (ADR-0094 item 5, done with limits).

- **No schema migration**, no API change, and no configuration variable added
  or removed. `BENIGN_IOC_FILTER=false` still turns the benign filtering off,
  the new list included.
- **Bundles change** for the same report (`BUNDLE_AFFECTING`, mapping): fewer
  Indicators, with the reason in the ledger and on the Graph page.
- **Evaluation scores can move:** an `iocs` false positive that the gold now
  lists as an observable no longer counts.
- Dependencies: `ollama/ollama` 0.40.14 in the `ollama` profile (was
  0.40.12), frontend minor and patch updates, CI actions.

**Upgrade notes.**

- Nothing to migrate: pull the image and restart
  ([docs/upgrading.md](docs/upgrading.md)).
- Stored bundles are not rebuilt: finalize a report again, or run it again, to
  drop the Indicators of legitimate observables. Indicators already imported
  into OpenCTI stay there until you remove them.

### Changed

- **A legitimate observable ships without an Indicator** (ADR-0095). A
  Windows system binary or DLL, bare or in its own directory
  (`rundll32.exe`, `C:\Windows\System32\comsvcs.dll`), a standard Unix file
  (`.bash_history`), a standard registry key matched exactly
  (`...\CurrentVersion\Run`, not a subkey), and a value no IoC type fits (a
  GUID, a device name such as `\\.\EPMNTDRV`, a messenger handle `@name`)
  keep their observable and lose the `malicious-activity` Indicator that
  would match every machine. The ledger says why (`no_indicator: benign`,
  `benign: legitimate_file:windows` and five other reasons), and so does the
  Graph page. A system name outside its directory
  (`C:\Users\Public\svchost.exe`), a near name (`schtask.exe`), a file with a
  hash, a mutex, and the SAM, SECURITY and SYSTEM hives keep their
  Indicator. The list is `pipeline/data/legitimate_observables.json`, part of
  the build fingerprint; `BENIGN_IOC_FILTER=false` turns it off with the
  other benign values. **Bundles change** (`BUNDLE_AFFECTING`, mapping).
- **In-house evaluation: `observables` in the gold.** `evaluation/inhouse.py`
  and the annotation guide (section 2.1) describe the new list of values a
  report names as indicators but which are not (`why: legitimate` or
  `no-ioc-type`). An extracted observable is neither a hit nor a false
  positive of the `iocs` layer; the score reports how many the bundle gave an
  Indicator (`observables.as_indicator`), from a new `bundle_indicated` field
  of each run's record. **Evaluation scores can move:** an `iocs` false
  positive that the gold now lists as an observable is no longer one.
- **Documentation:** the in-house evaluation set is gold on 2026-11-07: 8
  reports, 4 layers each (249 IoCs, 258 entities, 282 techniques, 320
  relations, 36 negatives). The annotation is AI-assisted and arbitrated by the
  maintainer (ADR-0094 item 5 done, with limits); the Caturegli negative case
  was removed. Code unchanged.

## [0.5.0] - 2026-11-07

A fix release, numbered as a minor one under ADR-0085 §8 because it changes API
answers and bundle output. It fixes 90 of the 94 issues of the 2026-11-07 audit
(#478-#571); the four not reproducible are closed with the reason.

- **No schema migration** and no configuration variable added or removed.
- **API answers that change:** 400 for a blank entity value or relationship
  end, 422 for a NUL byte or lone surrogate in a text field or rule id, 200
  instead of 400 for two upload fallbacks, and 409 from `POST /finalize` when
  review decisions overtake it four times.
- **Bundles change** for the same report (`BUNDLE_AFFECTING`, extraction and
  mapping). Two are visible to an OpenCTI user: a CTIParsor relationship that
  duplicates a baseline relationship now re-issues the baseline one under its
  own id, with the earliest `start_time`, the latest `stop_time` and both
  descriptions (#492); a technique the 3f verifier confirmed without a quote
  found in the report is removed (#493).
- **Evaluation scores can move:** entity matching is now a maximum one-to-one
  matching instead of a greedy one (#481).

**Upgrade notes.**

- Nothing to migrate: pull the image and restart
  ([docs/upgrading.md](docs/upgrading.md)).
- Stored bundles are not rebuilt: finalize a report again, or run it again, to
  get the fixes.
- A client that treated every non-2xx answer of the routes above as a server
  error should read the new 400, 409 and 422 codes as refusals of its input.

### Fixed

#### Audit batch of 2026-11-07 (#478–#571)

94 issues, each checked against the code first: fixed, or closed as not
reproducible (#549, #550, #556, #557; pin tests kept for #550 and #556, no
entry below). No schema migration.

- **API answers that change:** a blank entity value or relationship end is
  refused with 400 and a NUL byte or lone surrogate in a text field with 422
  (#494, #495, #525); a rule id holding a NUL byte answers 422 (#526); an
  upload answers 200 instead of 400 in the two libmagic-free fallback cases
  (#489, #490); `POST /finalize` may answer 409 when a review decision
  overtook it four times (#499).
- **Bundles change** for the same report (`BUNDLE_AFFECTING`). Extraction:
  #496, #497, #507, #508, #509, #493, #511. Mapping: #483, #484, #492, #503,
  #506, #517, #519, #520.
- **Evaluation scores can move** (#481).
- **`scripts/docker_smoke.sh`:** a value set in the shell now wins over `.env`
  (#543).

##### Extraction and Stage 3

- An FTP URL (`ftp://`, also once refanged from `fxp://`/`fxxp://`) is
  extracted whole with its path instead of only its host, and its host is no
  longer reported separately as a domain (#496).
- A URL written between double quotes keeps a trailing `;`, `,` or `.` that
  belongs to it; punctuation after an unquoted URL is still removed (#497).
- Report sentence spans index the original text exactly: three or more
  newlines, blank lines holding spaces or tabs, and CRLF blank lines separate
  paragraphs, and a span no longer starts or ends on blanks. The report
  sentences shown on objects change (#506).
- Values that differ only by outer spaces are one value when type conflicts
  are resolved and entities merged (#507). A promoted gazetteer override with
  no display name uses its term, stripped, as the canonical name (#508). A job
  whose stored entity has a NULL source no longer fails in named-entity
  ranking; such a source ranks last (#510).
- The VLM figure reader accepts a reply whose JSON object is followed by a
  note, and skips a `<think>` block, instead of rejecting the figure as unread
  (#509). Inline `data:` images and fonts of a captured page are no longer
  blocked by the capture request filter; every other subresource, private and
  loopback addresses included, is still checked (#511). A capture that
  finishes after its 504 deadline removes its `.pdf.part` staging file (#480).
- Stage 3f no longer keeps a technique on a `verified: true` whose quote is
  empty or absent from the report: it counts as unverified and the technique
  is removed, and an invented quote is never copied into the technique
  description. With TTP verification on, a report can keep fewer techniques
  (#493).
- Stage 3b checks a campaign given `doc_context=None` like one with an empty
  context instead of raising `TypeError` (#514).
- `PipelineConfig.from_env()` reads the model variable of the selected provider
  (`VLLM_MODEL`, `OLLAMA_MODEL`, …, then `LLM_MODEL`) instead of always
  `ANTHROPIC_MODEL` (#531).
- Calibration no longer fails with a `ValueError` when a stored cutoff exists
  for a source with no stage default; the stored cutoff is the value in force
  (#501). Applying calibrated thresholds writes every cutoff in one
  transaction: if one write fails, none is stored (#527).
- `mitre_db.get_tactics()` returns a copy, so a caller that changes the list no
  longer changes the ATT&CK index; `lookup_by_id(None)` and `search(None)`
  return nothing instead of raising (#512). A `mitre_index.json` whose root is
  valid JSON but not an object is read as an unreadable index by the alias
  resolver (#513).

##### STIX mapping and baseline

- The baseline merge keeps two URLs that differ only by the case of their path
  apart (scheme and host still fold), as Stage 4 already does (#483).
- A CTIParsor Indicator is replaced by a baseline one only when both state the
  same single comparison; it no longer folds into a compound baseline pattern
  of which it is one part (#484).
- In enrich mode, a relationship of the new report that duplicates a baseline
  relationship no longer loses what it adds: the baseline relationship is
  re-issued under its id (an OpenCTI-style upsert, ADR-0090 amendment) with the
  earlier `start_time`, the later `stop_time` and the new description after the
  baseline's (#492).
- Long-distance inference (Stage 4b `completion.long_distance`) no longer
  crashes on STIX objects given as dictionaries; a pair without an id gives no
  edge (#502). It drops a reasoning model's `<think>` block before reading the
  answer, so a draft object in it is no longer taken as the answer (#503).
- The mapping ledger accepts STIX objects given as dictionaries (#504) and
  keeps the reason and merge history of a relationship absorbed by an alias or
  baseline merge (#505).
- `validate_bundle` returns an `invalid` verdict with the reason for input that
  is not a STIX bundle (empty or malformed JSON, an object without `id`/`type`,
  a JSON list) instead of raising (#500).

##### Detection rules

- An exported YARA rule keeps the `import` lines it uses and the `private`
  rules it references, so the exported file compiles on its own (#478), and
  keeps its `global` modifier (#479). Stores built before keep the old body
  until the rule store is rebuilt.
- A blank or whitespace-only YARA rule is refused as not compiling, as #434 did
  for the other formats (#517).
- Snort rules with a single bracketed address or variable (`[$HOME_NET]`,
  `![192.168.1.1]`) parse and can ship as Indicators (#519). Snort rules with
  an out-of-range or unknown port (`999999`, `-500`, `invalid_port`) are
  refused before they can ship; the port checks were skipped (#520).
  `Sanitizer.sanitize` applies its per-option methods and `Sanitizer.depth` no
  longer crashes (not called by the pipeline, #521).
- `merge_by_technique(limit=0)` returns no candidates; a per-chunk cap of 0
  still means no cap (#515). With `evidence_only` off, the Detections panel
  keeps the rules the report's evidence admits even without an ATT&CK tag
  (YARA, brand rules), under (untagged) (#516).
- Domains taken from URLs, emails and file names lose a leading `www.` and a
  trailing dot like bare domains, so they match the rule atoms (#518).
  Technique ids differing only by case count once in the detection coverage
  (#522). An artifact's label and entity type come from the observable that
  gives its class and tier (#523).

##### API and worker

- The entity and relationship API names the field in the 400 it answers to a
  blank value or end, on POST and PATCH (#494, #495, #525, see the answers
  above). `translate_placeholders` leaves named `%(name)s` placeholders intact
  (#524).
- `POST /api/rules/lookup` and `POST /api/jobs/{job_id}/detections/export`
  answer 422 to a rule id holding a NUL byte or a lone surrogate instead of a
  500 (#526).
- The retention sweep no longer deletes a job requeued or updated after the
  sweep selected it: the delete re-checks the expiry it was chosen for (#488).
- Without python-magic, a text report whose multibyte UTF-8 character straddles
  the first megabyte is accepted (#489), and an `.html`/`.htm` page with HTML
  markup is accepted as with python-magic (#490).
- A job whose lease was reclaimed while its launch was pending is no longer run
  under the new owner's identity; the stale launch is abandoned (#491).
- A finalize overtaken by a review decision no longer publishes the bundle
  built from the older decisions: it builds again from the current rows, up to
  three times, then answers 409 so the analyst finalizes again once the review
  settles (#499).

##### Evaluation

- Entity scores no longer depend on the order of the gold annotations: the
  one-to-one matching now maximises the exact pairs, then all pairs, instead of
  taking the first candidate greedily. Earlier figures may move slightly
  (#481).
- The agreement F1 between two annotators is the same whichever is read first:
  the aliases of both are compared (#482).
- In-house negative cases use the positive scores' normalisation: canonical,
  case-folded technique ids (#528), relation triples normalised like
  `score_relations` (#529), and CVE (upper), MAC and IPv6 (lower) values
  compared case-insensitively (#530).

##### Frontend

- Ids that contain a slash, a question mark or a hash are encoded as a single
  path segment in every job, entity, relationship and coverage request (#551).
  A failed detection-export download shows the server's message instead of a
  fragment of its JSON body (#547). The progress stream forgets the previous
  job's events and status when the job id is cleared, and encodes the job id in
  its URL (#548). The ATT&CK search no longer crashes on an index entry without
  a name or an id (#552).
- Policy page: a Reset, Import, pin-mode, evidence or window change made within
  1.5 s of an edit stays the saved policy; the pending debounced save is
  cancelled instead of overwriting it (#498, #544). The Policy export and the
  Coverage ZIP download work in Firefox (#546).
- Coverage: the selection shows the saved exclusions from the first paint, and
  two quick toggles of one scope no longer cancel out (#545). The ZIP always
  includes rules promoted from the proposals panel: the download waits,
  disabled, until their metadata has loaded (#486). In the "By format · corpus"
  view an empty Suricata or YARA header shows its own badge (#566), and a
  tactic header keeps its corpus count after Clear (#567).
- Graph: the Baseline panel gives a left-out relationship its readable reason
  (#564); relationships whose endpoint values differ only by surrounding spaces
  are drawn (#565); Baseline edges get an arrowhead in their own colour (#568);
  the Differences panel lists each relationship added and each entity rejected
  once, even when several review rows share a key (#569); a right-click or
  middle-click on the canvas or a node no longer starts a drag or clears the
  selection (#570).
- Review: a URL defanged in both scheme and separator (`hxxps[://]evil[.]com`)
  is highlighted in the source (#553). The relationship creator keeps the
  picked verb when the entity list refreshes or an endpoint changes, as long as
  the new pair allows it (#555), and the rail and creator keep the current verb
  in the list even when the pair does not suggest it (#561). The type menu of a
  highlighted entity closes on Escape, on a press outside it and when the chip
  moves (#558); the margin card's type menu closes on Escape (#563).
- The entity picker accepts a defanged indicator (`evil[.]com`, `hxxps://…`,
  `user[@]host.com`) without the format warning, and Escape closes it while
  that warning is shown (#554, #559). A dropped file that cannot be read shows
  its error in the New report modal (#560). A new PDF opens unrotated at the
  default zoom (#562). Relative times no longer read "60m ago" or "24h ago"
  near the hour and day boundaries (#571).

##### Scripts and operations

- `scripts/db_upgrade.sh` (and `upgrade_postgres_17_to_18.sh`) no longer exit 1
  silently when the volume already holds the target major alone; they say there
  is nothing to do and exit 0 (#539).
- `scripts/audit_edge_provenance.py` and `scripts/audit_coverage_formats.py`
  run from the repository root again (#540, #541).
- `scripts/docker_smoke.sh` reads `.env` and writes `.secrets/` in the
  repository root whatever the current directory (#542), reads `.env` as data
  and strips the `\r` of a CRLF file; a value set in the shell wins over `.env`,
  as with Compose (#543).
- The backup commands in `docs/docker.md` name files to the second, so a second
  backup the same day no longer truncates the first (#485), and the checks run
  with `pipefail`, so a truncated archive or an unreadable dump fails (#487).
  Backups made before keep their date-only names.
- `scripts/contract.py`: `openapi_parent` no longer crashes on a root operation
  key (#532). `scripts/check_stages.py` checks the Chromium browser for URL
  capture, not only the Playwright import (#533).
  `scripts/migrate_rules_to_postgres.py` skips and counts `rule_text` rows whose
  rule is absent from the SQLite source instead of failing on a foreign key
  (#534). `scripts/check_requirement_floors.py` no longer fails on an OSV
  advisory whose `affected` entry has no `package` (#535).
  `scripts/build_indexes.py` writes no embeddings manifest for the default
  model, as ADR-0087 requires (#536). `scripts/smoke_stage_report.py` with no
  argument prints its usage and exits 2 (#537).
  `scripts/clean_install_journey.py` reads a fractional step duration (#538).

## [0.4.0] - 2026-11-07

A fix release, numbered as a minor one under ADR-0085 §8 because it migrates
both stores and changes API answers. It fixes the issue batches of 2026-11-06
(#359-#375, and the audit batch #376-#470): every issue was checked against the
code first, the wrong ones are closed with the reason, and only the real part
of each is fixed.

- **Two schema migrations,** applied at the first start, with no action on your
  part: 15 adds `jobs.resolved_types_json` (the type-conflict losers a finalize
  records in its ledger, #397), 16 adds `rule_techniques.propagated` (the
  techniques a canonical detection rule inherits, recomputed at every dedup
  pass, #432).
- **API answers that change:** a status change or a delete of a job a worker
  runs is refused with 409 (#385); a blank entity value or relationship type is
  refused with 400 (#438); a NUL byte in a path answers 404 (#386); a corpus
  sync whose corpus the rebuild skipped answers 422 (#374), and Redownload
  refuses with 409 a folder that is not the configured clone (#367); the
  rule-id detection export packages a rule promoted from outside the report's
  coverage (#366).
- **Bundles change** for the same report (`BUNDLE_AFFECTING`, extraction and
  mapping): Stage 2 and Stage 3 extraction fixes, the baseline merge (an object
  the analyst excluded stays out, #414), quoted YARA, Sigma, Suricata and Snort
  rules, and Indicators on user-content hosts. The mapping ledger gains
  `merged_via` (#416).
- **No configuration variable added or removed;** `CONSENSUS_PROVIDER=none`
  now turns consensus off (#399).

**Upgrade notes.**

- Back up first ([docs/upgrading.md](docs/upgrading.md#1-back-up-first)): once
  0.4.0 has migrated the database to version 16, a 0.3.x image refuses it, and
  going back means restoring that backup.
- A Compose install rebuilds the rule store in the `bootstrap` that follows
  every upgrade, which also clears inherited techniques written before
  migration 16. A host install does it with a rebuild from the Settings page
  (or `POST /api/settings/corpora/rebuild`); until then such rows stay on the
  rule they were written under.
- Stored bundles are not rebuilt: finalize a report again, or run it again, to
  get the fixes. A report run before 0.4.0 has no stored type-conflict losers,
  so its finalize ledger still lacks them.

### Fixed

#### Audit batch of 2026-11-06, the issues that waited for a decision (#397, #399, #400, #414, #416, #432)

The last six issues of the batch below needed a design choice; each follows the
one recorded in its commit. Two schema migrations: 15 (job store,
`jobs.resolved_types_json`) and 16 (rule store, `rule_techniques.propagated`),
both applied at start-up. The fixes change the bundles built from the same
report (`BUNDLE_AFFECTING`: extraction for #399 with consensus on, mapping for
#414 and #432).

- **Extraction.** Stage 3e no longer counts a secondary model's `gap` as
  corroboration: a triplet it proposes only as `gap` keeps its confidence and
  label (#399, ADR-0009).
- **Calibration.** A proposed cutoff's support counts only the decisions
  between it and the auto-accept level, so auto-accepted rows no longer
  validate a cutoff below them; a cutoff at or above that level is still
  reported as `above_auto_accept` (#400, ADR-0051, ADR-0058).
- **Ledger.** A finalize or a rebuild records Stage 2's type-conflict losers
  too, for jobs run under migration 15; a losing type the analyst brought back
  is not reported as dropped (#397). An entity merged by the alias merge and
  then matched to the baseline keeps the earlier merge in `merged_via`, and a
  relationship a merge removed points at the objects that replaced its ends
  (#416, ADR-0061).
- **Baseline merge.** A CTIParsor object whose id the analyst excluded from
  the baseline no longer comes back when the document states it again: it is
  left out with the relationships that name it (`baseline_rejected` in the
  ledger). An excluded entry no longer makes the index lookup ambiguous, so the
  kept baseline object of the same value absorbs CTIParsor's copy (#414,
  ADR-0090).
- **Detection.** The techniques a canonical rule inherits from the rules
  folded under it are marked and computed again at every dedup pass, so a
  removed corpus or a split cluster no longer leaves them behind (#432).
  Inherited rows written before migration 16 stay until their rule's corpus is
  rewritten: the rule-store rebuild of the upgrade notes above clears them.

#### Audit batch of 2026-11-06 (issues #376-#470)

An audit filed 95 issues; each was checked against the code before any fix.
Six were wrong and five repeated fixed issues: those are closed with the reason.
Most of the others were partly wrong, and only the real part is fixed; each
commit says which. The fixes change the bundles built from the same report
(`BUNDLE_AFFECTING`, extraction and mapping); stored bundles are not rebuilt
until finalized or run again, and the rule store changes at the next rebuild.
No configuration change. The schema migrations of the follow-up above (15, 16)
are the only schema changes.

- **Extraction.** Stage 3f no longer reads a preamble's `[]` as an abstention
  (#378), matches quotes past zero-width characters, counts the spotlighting
  markers in its budget and keeps Stage 2c's passage (#402); a `<think>` block
  after a prefix is removed (#379). Stage 3d grades a verified `gap` relation as
  `reported` and cuts quotes at a word (#398); `CONSENSUS_PROVIDER=none`
  disables consensus (#399). The gazetteer accepts one line break between a name
  and its id or type (#408), ends a URL at an unbalanced mark or dash (#407),
  checks case-distinctive forms against URLs and paths (#381) and lets an id
  stand between a name and its alias cue (#410). A technique name shared by MITRE
  domains resolves to Enterprise first (#377). BM25 keeps the `s` of `-ss` words
  and bm25 mode drops zero-score picks (#391, #392). GLiNER keeps its span's
  casing (#394); no-break spaces join name words (#393); lowercase countries and
  Active Directory are dropped (#396); an empty CIRCL answer is a miss (#395). An
  image wholly off the page is no figure, and a figure block gets one blank line
  (#376, #388). Stage 2c's corpus cache follows its domains and the model loaded
  (#389). A malformed MITRE index reads as empty and lookups strip their id
  (#404); only usable ATT&CK tracks are listed, once each (#405). Calibration
  skips non-finite confidences and empty filters (#401; #400's comment now
  matches the cumulative support the code and ADR-0058 use). Promotion skips
  null sources and recounts active promotions (#418).
  The analyst's deny rows apply to the LLM lists of the CLI bundle and
  to targeted countries and sectors (#382). The CLI ledger records Stage 2's
  type-conflict losers (#397; the API path is in the follow-up above).
- **Bundle.** An explicit `targets` row keeps its quote and confidence (#383).
  Long-distance completion links SDOs only (#417, #412). Payloads on gist,
  raw.github.com and Google Sites get Indicators, and `www.` is ignored in the
  benign check (#411). A blank Sigma or Suricata rule is refused (#434), and the
  copied Snort parser is patched so a bare option is no longer accepted
  (#422, ADR-0070). The re-issued baseline Report lists the stated objects
  (#413), inferred edges follow a merged premise (#414) and MITRE forms are read
  in the text (#415).
- **Detection.** Suricata rules keep every ATT&CK technique (#421); `pkt_data`
  closes the sticky buffer and modifiers leave the literal (#428). YARA rules
  with a regex after `matches` are split whole (#427); commented meta or strings
  lines and section keywords inside literals no longer cut a rule, and a
  trailing-dot FQDN is a domain (#425, #426); the YARA dedup key keeps blanks
  inside literals (#420); a meta string wrapped after a backslash is rejoined
  without a space (#435). Rule titles index `-` and
  `_` as word breaks, so `CVE_2024_3400` matches (#424); brand maximality runs
  after the rule filter (#423). The Sigma dedup key keeps base64 case and value
  spaces (#429); a batch repeating a rule id keeps one rule's atoms (#430);
  `also_in` follows the whole dedup chain (#431). A truncated tarball fails the
  sync cleanly (#433); a malformed registry or priority no longer stops a
  rebuild, and `rule_text` survives a failed one (#436, #384).
- **API.** A status change on a job a worker runs is refused with 409 (#385); a
  NUL byte in a path answers 404 (#386); the progress stream reads the database
  off the event loop (#387); empty relationship types and entity values are
  refused (#438); a report whose job fails to start is removed (#439);
  placeholders in SQL comments and dollar quotes stay literal (#440); requeue
  announces only the jobs it took (#442); a migration resets `lock_timeout`
  (#443).
- **Frontend.** Undoing the auto-accept marks the bundle outdated (#449);
  rejecting an entity shows no "not found in text" hint (#447); accepted links
  can be rejected in the graph (#452); evidence highlights survive paragraph
  breaks (#455); corpus remove and enable errors show (#446); J/K walk the
  visible entities and the Review page resets per job (#448, #450); hidden edges
  no longer bow visible ones (#453).
- **CLI, scripts and evaluation.** Disabling Stage 4 or 5 exits 0 (#457). The
  revoked-name index is built from Enterprise only (#464). `setup.sh` strips the
  CR of CRLF `.env` values (#468); `check_backup_restore` keeps `PGPASSWORD`
  (#467); the container escapes `.pgpass` (#469); `release.py` reads CRLF and
  opens groups on `### ` (#470). The provenance rebuild matches finalize (#465);
  the SQLite migration backfills after the copy (#466). Evaluation: long gold
  passages count (#460), general-only loads exclude every split's cyber reports
  and blank-only gold duplicates merge (#459, #458), unverified year repairs
  count (#461), revoked chains must end on an active id (#462), and `in_gold`
  lists every gold technique (#463).
- **Removed.** The unused `StageRegistry` (#403) and `SQLiteJobStorage` (#441).

#### Bug batch of 2026-11-06 (issues #359-#375)

Four fixes change the bundles built from the same report (`BUNDLE_AFFECTING`:
#359 and #360 in the gazetteer context policy's `apply` mode, #364 and #365 for
network-traffic observables and Indicators).
Stored bundles are not rebuilt until they are finalized or run again. The
detection-rule fixes apply at the next corpus rebuild. No configuration change;
the database schema is unchanged.

- **Extraction.** The gazetteer context policy reads a contracted negation
  (`isn't`, `wasn’t`, `can't`) before an alias cue as a negation, like `is not`
  (#359). An apposition whose type noun follows a preposition (`Judy, a report
  about malware,`) no longer types the name; a type noun heading the apposition
  (`Judy, a malware family,`) still does (#360).
- **Bundle.** A network-traffic and an IPv4 entity naming the same host share
  one `ipv4-addr`, whatever their order, instead of two objects with one id
  (#364). A flow's Indicator pattern names its transport protocol
  (`network-traffic:protocols[*] = 'tcp'`), so TCP and UDP flows to one host get
  two Indicators; two observables that still share a pattern share one Indicator
  (#365). Indicator ids of flows with a known protocol change.
- **Detection.** Brand evidence counts distinct full domains, so
  `frostledger.com`, `.net` and `.org` reach the threshold of three (#361). A
  rule-store rebuild rebuilds the `rule_text` title index after the dedup pass,
  so CVE and brand matches survive a Settings rebuild or an offline update
  (#363), and the title searches keep canonical rules only (#362). The Sigma
  adapter skips and reports a file that is not UTF-8 instead of aborting the
  rebuild (#372), keeps the documents read before a YAML error (#373), and gives
  each id-less rule of a file its own storage id, so two such rules no longer
  merge into one row; the first rule of a file keeps its id (#375). Each rule of
  a multi-document file still carries the whole file as its raw body, which a
  Sigma `action: global` collection needs. `rebuild_store` lists the files it could not
  fully read under `file_errors`, and `build_detection_index.py` prints them.
- **Corpus registry and sync.** Overlapping add/disable/remove requests no
  longer drop one another's update: the overlay is changed under a lock and
  replaced atomically (#371). An overlay that names a source (`git` or
  `tarball`) replaces the committed source instead of joining it (#368).
  Redownload refuses, with a 409, a folder that is not the clone of the
  configured remote instead of pulling the previous repository or a parent
  checkout; nothing is deleted (#367). A sync whose corpus the rebuild skipped
  (a missing `subdir` or `path`) answers 422 with the reason instead of a success,
  and keeps the rules indexed before; `rebuild_store` reports `skip_reasons` and
  the sync answer carries the corpus's `rules` and `file_errors` (#374).
- **API.** The rule-id detection export packages a canonical rule promoted from
  outside the report's coverage, marked `promoted` in `MANIFEST.json`, instead of
  dropping it (#366).
- **Frontend.** The Review page's Detection rules button and ZIP follow rules
  promoted or removed in its Detections panel without a reload (#366). Settings
  offers Redownload for public tarball corpora (#369) and shows why a
  Redownload, an add or a rebuild failed, clearing the previous success message
  (#370), and warns about skipped corpora and unread files after a Redownload or
  a rebuild (#374).

## [0.3.1] - 2026-11-06

A fix release: the issue batches of 2026-11-03 to 2026-11-05 (#283-#354) across
extraction, the STIX bundle, the detection store, the API, the air-gap scripts and
the web UI, and the web capture's refusal of NUL bytes that keeps CVE-2026-116566
unreachable. Several fixes change the bundles built from the same report
(`BUNDLE_AFFECTING`); stored bundles are not rebuilt until they are finalized or
run again. No configuration change; the database schema is unchanged.

### Fixed

#### Follow-up of the 2026-11-05 batch (#289, #333, #287, CVE-2026-116566)

- **Bundle.** Two observables of different types sharing a value (a file and a
  mutex named `svchost.exe`) are two SCOs with their own Indicators, and URLs
  whose paths differ only in case stay two observables, in Stage 2's
  deduplication as in Stage 4 (#289). Finalize no longer brings back an LLM
  technique whose row was deleted (#287).
- **Detection.** A full URL with a path on a shared hosting domain (S3, Azure,
  SharePoint, OneDrive, googleapis, DigitalOcean) is discriminating; a service
  domain such as gmail.com is still classified on its host (#333).
- **Security.** The web capture refuses a NUL byte in a URL or host before any
  resolution, which keeps CVE-2026-116566 (CPython < 3.16 truncates a
  `getaddrinfo` host at a NUL) unreachable; accepted for Python 3.14.10 in
  `.grype.yaml` and SECURITY.md.

#### Bug batch of 2026-11-05 (issues #285-#354)

- **Extraction.** The gazetteer's regex fallback checks word boundaries on the
  original text (`İAPT29` is no mention) (#350), and repeated mentions no longer
  cost a scan of every earlier claim (#351). `html_to_text` separates blocks only,
  so inline tags no longer cut URLs (#295); an oversized paragraph is cut on a
  space and its slices are rejoined without a paragraph break (#291). An
  impossible numeric date (`99/12/2024`, `31/04/2024`) no longer fixes the
  day/month order of another (#317). `locate()` finds quotes joined by `[...]`
  and quotes of Markdown-linked text (#326). Stage 3e keeps the primary result
  when the second provider gives no usable answer, instead of penalizing every
  relationship (#323).
- **Bundle.** Relationship descriptions collapse whitespace in names and name
  user-account and network-traffic objects instead of showing their ids (#338).
  The alias merge of Stage 4b keeps the dates of a duplicate edge (#305). The
  baseline merge compares rule literals (quoted strings, YARA regexes) exactly
  (#288). Finalize no longer brings back an LLM campaign whose row was deleted
  or renamed (#287; deleted LLM techniques still come back from the blob).
- **Detection.** Sigma atoms read Sigma escapes (`\\`, `\*`, `\?`), so a
  synthesized rule's path matches again; a synthesized image gets the colon check
  of a file; YAML scalars lose line breaks and sources are deduplicated (#335; the
  atoms of stored rules change at their corpus's next rebuild). A discriminating
  match is no longer replaced by a ubiquitous one of the same entity (#332).
  `also_in` lists the corpora of rules folded through `related:` (#330). A
  rebuild deletes the rules of a disabled or removed corpus (#302).
  `build_rule_atoms` backfills Sigma rules only and keeps the Suricata and YARA
  atoms (#310).
- **API.** `PUT /api/relationship-policy` refuses a lone UTF-16 surrogate with a
  400, and a stored one reads as the default (#352). A corpus name must be one URL
  path segment (letters, digits, `.`, `_`, `-`) (#353).
- **CLI and scripts.** `--input-dir` keeps reports that share a stem apart
  (`report_txt_bundle.json`, `report_md_bundle.json`) (#290). The offline restore
  and packager read `CTI_DB_USER` / `CTI_DB_NAME` from `.env` as compose does
  (#306). The bundle audit accepts every STIX comparison operator (#315); the
  web-capture harness reads its DOM reference with the capture's JavaScript
  setting (#316).
- **Frontend.** A lost progress stream and a failed run no longer read as a
  success, nor tick the failed stage (#293, #347); the PDF viewer recovers when
  its URL changes after an error (#347). Graph: switching to the review view
  closes the bundle panels and filters (#346), and baseline objects take their
  review rows and dropped edges (#345). Coverage: promoted rules count in the
  export panel (#344) and their exclusions survive a partial load (#285). A
  download waits for a rebuild already running (#292). Policy: close changes no
  longer overwrite each other and a change waiting for its debounce is saved when
  the page is left (#354, #294). Review: a refused decision is restored and
  reported (#286).

#### Bug batch of 2026-11-04 (issues #283-#343), extraction, detection store, queue, API

- **Stage 2.** `refang()` normalizes bracketed defanged schemes (`hxxps[:]//`,
  `hxxps[://]`, ...), so those URLs are extracted again (#283); a trailing `)` is
  kept when the URL's parentheses balance, so Wikipedia-style links are no longer
  truncated (#284); gazetteer mentions are all span-claimed and keyed by
  (canonical, type), ending false positives on repeated mentions and keeping
  ATT&CK group/malware homonyms apart, and spans are computed in original-text
  coordinates after a Unicode-aware `lower()` (#318, #319, #299).
- **Stage 3.** `validate_llm_result` filters relationship endpoints and IoC
  associations against the text and preserves `ttp_review`/`rel_review` (#320);
  short or blank names are no longer auto-accepted (#321); `normalize_ttps` merges
  the evidence quote and label as a pair (#322); a textual `"false"` verdict
  removes the TTP (#296).
- **Detection store.** Negated Sigma selections (`not filter-*`) are no longer
  indexed as positive atoms (#327); corpus rebuild runs in one transaction and
  survives a parse error (#328); CVE-dedicated and title-only rules reach
  `rank_rules`, and CVE text matches are whole-id bounded (#329, #297);
  `canonical_rule_bodies` batches and filters canonical rules (#331);
  `rule_bytes` counts UTF-8 octets (#312); Suricata ids include the GID (#311);
  YARA dedup keys include the condition (#301); the artifact name cap counts title
  matches only (#334); CVE observables accept 4-12 digits (#298).
- **Queue/API.** `terminate_and_requeue` requeues conditioned on `worker_id`
  before terminating the subprocess (#300, #336); heartbeat retries while the
  last stamp failed (#337); `PATCH /api/jobs/{id}` cannot mark a running or
  bundle-less job `completed` (#340); job deletion is transactional and refuses
  running jobs (#341); `PUT /api/relationship-policy` rejects NaN/Infinity
  instead of bricking the endpoint with 500s (#339); a custom corpus path cannot
  be the corpora root itself (#343); `POST /api/overrides` rejects NUL bytes and
  lone surrogates with a 4xx instead of a PostgreSQL DataError 500 (#342).  (#333
  is by design: `test_url_is_classified_on_its_host` pins URL classification on
  the host alone.)
- **Misc.** The figure cache fails soft when `DATABASE_URL` is unset (#325);
  network-traffic parsing keeps a bare IPv6 whole and ignores protocol words
  inside the host token (#304, #324); analyst date qualifiers are preserved and
  invalid UTC offsets rejected (#313, #314); the Ollama vision probe falls back
  to `/api/show` (#303); in-house evaluation counts false positives of types
  absent from the gold, scores negatives on shipped relations, and includes the
  LLM campaign in predictions (#307, #308, #309).
- **Follow-up after review of the batch.** Gazetteer homonyms of different
  types on the same span are both kept in every policy mode, not only `apply`
  (#319). The 3b endpoint filter keeps endpoints the text only carries defanged
  (whole token in the refanged text) and the document-relations pass validates
  against its known entities, so IoC, TTP and alias endpoints are no longer
  dropped (#320). `rank_rules` no longer proposes rules the title pre-filter
  found but no match backs (#329); artifact title evidence matches CVEs as whole
  ids (#297); YARA dedup keys carry identifiers and modifiers, multi-line hex
  included, comments excluded (#301; stored keys change at each corpus's next
  rebuild); facet byte totals count UTF-8 octets (#312); an overflowing
  number (`1e999`) in the policy body is a 400 (#339); a lone surrogate in any
  request body is a 422, and NUL bytes from a baseline are removed before the
  entity and relationship rows are written (#342); a corpus `subdir` must stay
  inside its own clone (no absolute path, no `..`) (#343); deleting a job checks
  its status in the DELETE itself; an Ollama `/api/show` failure is a failed
  probe, not a cached "no vision" (#303); the in-house `entities` layer scores
  only the four types it annotates (#307); network-traffic parsing removes every
  occurrence of the host token before looking for protocol words (#324).

#### The air-gap scripts, 2026-11-03

- **`setup.sh --offline` refuses a host without the `docker compose`
  plugin.** It accepted the standalone `docker-compose` binary, started
  postgres with it, then waited 90 s for a health status the restore reads
  through `docker compose`, and blamed postgres. It now stops before writing
  anything, as the bundle scripts already did. Without `--offline`, the
  standalone binary is still accepted, with a warning.
- **Clean-ups.** `check_offline_bundle_docker.sh`, which runs without
  `set -e`, stops when its `cd` fails; `check_clean_install.sh` derives the
  URL its stand-in replaces from `RELEASES` instead of a second copy; a
  comment in `update_offline_corpora.sh` said the tar check dropped its
  status, which it does not. shellcheck reports no warning on the offline
  scripts.
### Security

#### A corpus's git remote is checked for its host when it is fetched, 2026-11-03

- **The corpus sync refuses a git remote on a host that is not public**
  (#274). A remote created over the API already went through `validate_url`;
  one read from `detection_corpora.yaml` or the local overlay was only checked
  for https, so `https://169.254.169.254/...` or an intranet host was cloned as
  is, by `sync_corpora.py` and by the Settings "Redownload" button alike. Both
  now refuse a remote that carries credentials, uses a port other than 443,
  8443, 80 or 8080, or whose host is or resolves to a loopback, private,
  link-local or metadata address; the log says which. A repo on an internal
  server is cloned by hand and registered with its `path` only. DNS rebinding
  between the check and git's own lookup stays open, as for the tarball
  download.

### Fixed

#### A domain on an IDN TLD is extracted whole, 2026-11-03

- **Stage 2 reads an IDN TLD written as its A-label.** `test.xn--p1ai`
  (`.рф`) gave the domain `test.xn`, an indicator that names no host: the TLD
  branch stopped at the two letters before `--`. A TLD of the A-label's shape
  (`xn--`, letters and digits, at most one hyphen) now ends the domain, and
  `xn` followed by `--` no longer does. A TLD written in Unicode
  (`.vermögensberatung`) is still not extracted (#253).

## [0.3.0] - 2026-11-02

CTIParsor 0.3.0 is the release on the way to 1.0: it ships the checks 1.0
will rest on (ADR-0094, accepted) and changes three defaults.

- **What 1.0 promises.** `docs/support-policy.md` defines it: a stable
  contract, data that survives an upgrade and a restore, and published
  limits. `ROADMAP.md` says what comes after.
- **The checks 1.0 will rest on.**
  - In CI: a contract snapshot that fails a pull request breaking a stable
    surface; a migration check from the last release that compares every
    value; a backup restored into an empty install; the browser journey
    from import to download, offline.
  - Before each release, by hand: the OpenCTI import of the candidate image,
    and a clean install from the published image, followed as the docs
    write it.
- **The image `main` publishes is the image CI tested,** built once and
  pushed without a rebuild.
- **The quick start installs a release's archive and its image pinned by
  digest.** docs/upgrading.md gives the release-to-release upgrade, with a
  backup first.
- **Three defaults change:**
  - `WORKER_MAX_CONCURRENT` is 1 outside Compose too;
  - the two corpora with no licence are opt-in;
  - a PDF's figures are read by default, by the provider chosen for the
    text and never by another.
- **The image installs only Chromium's headless shell:** the full Chrome
  build it carried bundled Google's Widevine module, which may not be
  redistributed.
- **Fixed:** the defects reported as #252 to #276 (Stage 2 extraction, the
  API's input checks, the web UI, tooling), a URL capture that ran on its PDF
  archive instead of its DOM text, a PDF drawn as glyph outlines that gave an
  empty report; an unedited install no longer fails Stage 3 on every report, the
  backup no longer leaves `umask 077` in the shell, and the air-gapped install
  works again.

**Upgrading from 0.2.0:** follow docs/upgrading.md, *From one release to the
next*. Schema version 14 is applied at the first start (`worker_heartbeats`).
A `.env` copied from 0.2.0 keeps `VISION_PROVIDER=none` (figures off) and its
placeholder `ANTHROPIC_API_KEY`; empty that key unless you set a real one.

### Added

#### A clean install from the published image, as the documentation writes it (ADR-0094 item 9), 2026-11-01

The README installs a release:
- its archive from the Releases page, checked with `SHA256SUMS`;
- its image pinned by digest in `.env`;
- then `docker compose pull`, `up -d`, `bootstrap`.

Pinned by digest, the image is never built instead: Compose stops with
`build tag cannot contain a digest`. Building from source, at a release tag,
is the alternative. The host's prerequisites are written down: Linux x86-64
or WSL2 (the image is `linux/amd64` only), Docker Engine 24+ and Compose
v2.24+, bash, curl, tar, sha256sum.

- **Upgrade.** docs/upgrading.md opens with *From one release to the next*:
  back up, install the new release beside the old one, `pull`, `up -d`,
  `bootstrap`, check. Going back means restoring the backup. An install made
  from a clone, as the README had it until 0.2.0, renames the clone first:
  the Compose project stays `ctiparsor`, with its volumes. docs/docker.md no
  longer says `git pull && docker compose build`.
- **Restart.** docs/docker.md gives `docker compose restart app worker` and
  `down` / `up -d`, and says what happens to a report in progress: the worker
  gives it `WORKER_DRAIN_S` (60 s) to finish, then puts it back in the queue,
  and the next worker runs it again.
- **The check.** `scripts/check_clean_install.sh --candidate REF` runs those
  commands as written, read from the documents. It works in a new directory
  and two Compose projects of its own, under `env -i`, and goes through:
  1. the previous release installed;
  2. a report reviewed and exported;
  3. a restart with a report in flight;
  4. the upgrade to the candidate;
  5. the backup restored with the previous release.

  It is a release step (docs/releasing.md), not CI. On 2026-11-01, from 0.2.0
  to main's image at 248382c, with the models and corpora, every step passed
  in 14 minutes, the images already pulled. `tests/test_check_clean_install.py`
  binds it to the documents without Docker.

#### The OpenCTI import runs on the candidate image (ADR-0094 item 8), 2026-11-01

`scripts/check_opencti_candidate.sh` checks what a throwaway OpenCTI 7.260930.0
keeps of the bundles a candidate image produces, and ties its report to the
image's digest and commit. It is not in CI: it runs two Compose stacks in turn,
and OpenCTI takes about 4 GB.

- **The candidate** is given by digest (used as given), or by a tag resolved to
  its digest. Its commit is read from the image's label and checked against
  each job's `git_rev`; a job that recorded none fails.
  - It runs in a Compose project of its own, with the browser journey's offline
    profile and a password made for the run.
  - It makes three bundles through its API (`scripts/opencti_candidate_bundles.py`):
    a report reviewed (one row accepted, one rejected), an enrichment of
    `opencti_report.json`, and the same enrichment after WellMess is rejected.
    Each must be `validated`.
- **OpenCTI** runs from `docker/opencti-test/compose.yaml`, in a project of its
  own, with secrets made for the run. Neither stack reads the checkout's
  `.env`, `.secrets/` or `docker/opencti-test/.env`. Every `docker compose`
  call runs under `env -i`, so an exported `CTI_IMAGE` or `CTI_ENV_FILE` is not
  seen either. Both stacks are removed with their volumes on success, failure
  or Ctrl-C; a killed run's leftovers make the next run refuse, naming the
  command that removes them.
- **The expectations.** `scripts/opencti_import_check.py` keeps A4's 12, adds a
  bundle extracted from scratch (`--full`), and imports each bundle twice. Then
  it reads the whole platform back and checks:
  - nothing refused or added, and every object there once;
  - no second object by type and name, value or alias, and no second
    relationship between the same objects;
  - no two objects or relationships of a bundle merged into one OpenCTI
    object, and no Report reference merged into another;
  - relationships joined as named;
  - authors and markings (TLP, PAP) as the bundles set them;
  - no description of an object or relationship emptied;
  - the Report's references, description, attached file and confidence;
  - after the last import, every bundle's objects still there, each on its
    own, and every reading of the platform settled.

  One name held by two types (APT29 as the analyst's Intrusion-Set and
  CTIParsor's Threat Actor) is a WARN, not a failure. What OpenCTI holds
  differently is recorded field by field in `report.json`, with whole values
  and, for a list, what it lost and gained (`scripts/opencti_expectations.py`,
  tested without OpenCTI by `tests/test_opencti_expectations.py`).
- **The report**, `report.md` and `report.json` under `output/opencti-candidate/`.
  The check passed 83 of 83, with 1 WARN, on main's image at 4df5cbd, in about
  two minutes. The report also names where the bundles come from (`--bundles
  DIR` says they are an earlier run's) and the checkout that ran the check
  (commit, modified or not, and the sha256 of its scripts and fixtures).
- **Fixed in a test fixture.** `tests/fixtures/baselines/opencti_report.json` no
  longer gives WellMess the alias WellMail (ATT&CK S0514 and S0515 are two
  families). With it, OpenCTI merged the candidate's WellMess and WellMail and
  their relationships, and the first version of the check passed it.
- **pycti's own lock**, `requirements/requirements-opencti.lock.txt`, is written
  by `make lock` and installs the check's venv only, never the image or CI. It
  is not in CI's audit: pycti 7.260930.0 pins opentelemetry-api 1.35.0 and
  setuptools 82.0.1, whose known vulnerabilities `SECURITY.md` accepts for that
  venv.
- **Releases.** From 1.0, the check runs on the merge commit's image before the
  tag, and its report is posted on the release pull request
  ([docs/releasing.md](docs/releasing.md)).
#### An idle worker shows in the queue status, and an operations page (ADR-0094 item 7), 2026-11-01

`GET /api/queue/status` listed only the workers holding a running report, so an
empty list could mean "idle" as well as "down".

- **Every queue loop keeps a row** in a new table, `worker_heartbeats` (schema
  version 14, migrated at the first start, so the next release is a minor one).
  - The loop writes its row when it starts and every `WORKER_HEARTBEAT_S`,
    busy or idle, and deletes it when it stops cleanly.
  - A worker that crashed is listed `stale`, and any running worker deletes its
    row an hour after its last heartbeat.
- **`workers` lists every running worker**, with its `state` (`busy`, `idle`
  or `stale`) and its `role` (`worker`, or `all` for the API's own loop). It
  also gives `max_concurrent`, `app_version`, `started_at` and
  `heartbeat_seconds_ago`; `running_jobs` is still counted from the jobs.
  - A worker of an older version, which writes no row, is still listed while
    it holds a report.
  - A new `worker_summary` gives `alive`, `busy`, `idle`, `stale`, `capacity`
    and `idle_slots`.
  - What changes for a client of the earlier answer:
    - `workers` is no longer empty while no report runs; read
      `counts.processing` for "nothing running";
    - `stale` now compares the latest heartbeat of the worker's row or of its
      reports with the lease, where it read only the reports;
    - `oldest_heartbeat_seconds_ago` is `null` for a worker that runs no
      report.

    The other fields keep their name and meaning.
- **`docs/operations.md`** says what to watch and what each signal does not say:
  - health: what 200 and 503 mean, and the worker container's health;
  - the queue status: no live worker, and when that is expected;
  - failed reports, whose reason is in the last progress event and the worker
    log;
  - disk, sizing and logs.
- **The checks follow.**
  - `scripts/docker_smoke.sh` checks that an idle worker container is listed.
  - The Compose backup and restore check compares `worker_heartbeats` by name
    only: each stack's own worker writes its row, which is not data to restore.
  - The migration seed holds a crashed worker's row.

#### The journey from import to download runs in a browser, offline, in CI (ADR-0094 item 4), 2026-10-31

Playwright's Chromium drives the built interface against the real API, its
worker and PostgreSQL (`scripts/check_browser_e2e.sh`, `frontend/e2e/`). The CI
job `browser-e2e` runs it, and `publish-image` now waits for it.

- **The main journey.**
  - A report is imported through the file chooser with its markings and
    followed in the progress dialog through the run's events: a dead event
    stream fails the journey. The page is then reloaded and the report
    reviewed: one row accepted, one rejected, one retyped.
  - The review is completed and the bundle downloaded.
  - The file is checked as a STIX 2.1 bundle: every reference inside it
    resolves, and the decisions are applied (the rejected domain and its
    indicator are absent). `GET /bundle` answers `X-Bundle-Validation:
    validated`.
- **Enrichment** of `opencti_report.json`, read in the graph's Differences and
  "Against your bundle", with each match checked: the file and its SHA-256
  become the analyst's file, and APT29 the analyst's intrusion set.
- **A failed report** (a Report the schemas refuse) shows as failed on the
  dashboard, and its last progress event gives the reason: the Report's
  `lang` is not an RFC 5646 code.
- **A refused bundle** is answered with a 409, and the graph and its download
  show the refusal and its first error.
- **The keyboard alone** for import, decisions, completion and download, with
  the review page's shortcuts.
- **axe** (WCAG 2.1 A/AA) on each page and dialog. A serious or critical
  violation fails the job unless `frontend/e2e/a11y-allowlist.json` lists it by
  rule, page and element (axe's selector), and an entry that no longer matches
  fails it too. The list has one entry, the theme button's name
  (`.theme-toggle`).
- **Offline, and proven.**
  - The API runs under `env -i` with every model, LLM, vision and CVE stage
    disabled (`PIPELINE_DISABLED_STAGES`), and each report's stage report is
    checked.
  - In CI, an iptables owner match, first in `OUTPUT`, counts every packet the
    API and its worker send off loopback, and the job fails unless there is
    none. A DNS lookup through a resolver on loopback is not counted, but a
    connection made after it is.
  - Run as root (the guard, locally), the script builds the interface and runs
    the API as the checkout's owner. A chain left by a killed run stops it, and
    it prints the commands that remove the chain.
- `@playwright/test` 1.64.1 and `@axe-core/playwright` 4.14.0 are added as dev
  dependencies, pinned exactly.

The two dialogs the journey goes through now meet those checks:

- The progress dialog is a real dialog. Its Close button takes the focus when
  it opens, Tab and Shift+Tab stay inside it, and Escape closes it. The focus
  then goes back to what opened it, or to New report when the Create job
  button that opened it is gone.
- In the new-report dialog's markings band, the "required" badge and the line
  beside it now reach a 4.5:1 contrast (they were 3.6:1 and 4.2:1).

#### A backup restores into an empty install with everything in it, checked in CI (ADR-0094 item 3), 2026-10-31

The "Data and backups" section of `docs/docker.md` is now a procedure, and CI
runs it:

- **One moment for both stores.** `app` and `worker` stop, the database is
  dumped and `cti-state` archived, then they start again. The files are written
  under `umask 077`, since they hold every report at its TLP, and carry one
  date between them. `cti-state` is archived and restored with `tar` in a
  one-off `app` container
  (`docker compose run --rm --no-deps -T --entrypoint tar app ...`), so the
  commands work in any Compose project. The old `docker run ... alpine`
  commands named the `ctiparsor_` volume.
- **A check of the backup** (`pg_restore -l`, `tar tzf`).
- **A restore into an empty project** that cannot overwrite a live one.
  - `pg_restore --single-transaction` fails and writes nothing into a database
    that already holds tables. The old `--clean --if-exists` replaced it
    silently, so a restore aimed at the live project by mistake erased
    everything since the backup.
  - `tar --keep-old-files` refuses to overwrite an existing file.
  - The warning comes before the commands: the same `CTI_DB_USER` and
    `CTI_DB_NAME`, `.secrets/db_password` on another machine, and the database
    first (an app started on a restored `cti-state` first refuses to start).
  - The section also says how to check the restored install, remove a test
    project, and make a restore the live install.
- **`scripts/check_backup_restore.py`** (fast-tests) backs up the P05 seed
  with the documented `pg_dump`, `pg_restore` and `tar` flags, run in the
  PostgreSQL service's container. Without that container it runs the host's
  `pg_dump` and `pg_restore`, if their major matches the server's. It
  restores into an empty database and directory, then compares strictly:
  every row, column type, sequence state, schema object (tables, columns,
  constraints, indexes, triggers, functions) and file, with nothing extra. It
  then reads the restore back through the API.
- **`scripts/docker_smoke.sh --backup-restore`** (container-image) runs the
  documented commands as written on the smoke stack and restores into a second
  project with empty volumes.
  - It fails if the restore's `pg_restore` prints anything.
  - It starts the source's `app` and `worker` again if the backup stops
    partway.
  - A test fails when the script's copy of the commands differs from the docs.
- `docs/upgrading.md` §1, `docs/deployment.md`, `docs/configuration.md` and
  the volume list of `docs/docker.md`: a backup is the dump and the `cti-state`
  archive, not `pg_dump` alone.

Run against PostgreSQL 17 and 18: 688 values, 249 schema objects (346 on 18)
and the state files come back unchanged. Restored `review_revision` counters do
not drift, because the dump creates triggers after the data. Each of these is
caught: a deleted or changed row, an extra row (with or without a sequence), a
dropped trigger or index, a reset sequence, a rewritten or added file.

#### A pull request that breaks a stable surface fails: the contract snapshot (ADR-0094 item 1), 2026-10-31

`contract/` records the stable surfaces of `docs/support-policy.md` as the code
exposes them, and `tests/test_contract.py` runs `scripts/contract.py check` on
every pull request:

- **`openapi.json`:** each operation, its parameters, request body and
  responses, field by field, with their types, whether they are required, the
  values they allow and, on the request side, their limits, formats and
  patterns (321 entries). A path parameter is known by its position; FastAPI's
  own 422 is left out.
- **`cli.json`:** `main.py`'s arguments with their type and constant, the stage
  ids and which can be disabled, the container commands and `bootstrap`'s
  options, `make db-upgrade` (36 entries).
- **`config.json`:** the 139 variables of `.env.example` with the value it sets
  or shows, the Compose project name, services and volumes (151 entries).
- **`stix.json`:** the custom properties and their types, and the id of each
  object of the five Stage 4 reference scenarios that has a natural key,
  random ones recorded as `random` (91 entries).

Any difference fails the check. Breaking, and recorded by `make contract` only
with `ACCEPT_BREAKING=1`:

- a removal, a rename, a changed type or constant, a field or argument made
  required, a value removed from a list;
- a request limit, format or pattern added or changed;
- an argument that joins a mutually exclusive group;
- a renamed Compose project or volume, which would leave the data volume behind;
- a new id for the same STIX object, including one that becomes random or stops
  being random.

A changed default or an addition is recorded with `make contract` (or
`python scripts/contract.py write` from a venv). An extractor that fails exits
2, apart from a difference (1). `tests/test_cli_exit_codes.py` checks the CLI's
exit-code table, 20 cases.

Not covered: the fields of the 59 success responses whose schema declares none;
the 409 body, which the schema does not hold (`tests/test_jobs_routes.py`
checks it); the job statuses, SSE event names, `X-Bundle-Validation` values and
the export archive layout, which are strings in the code; a variable the code
stops reading, or a code default that drifts from `.env.example`; an argument
that moves from one exclusive group to another; `x_ctiparsor_enrichment`, which
no reference bundle carries. A new option alias, or a `case` label that joins
two commands, reads as a removal and needs `ACCEPT_BREAKING=1`.

#### Air-gapped installs: several Ollama models, the TLS proxy, and a corpora refresh that keeps the reports (ADR-0054), 2026-10-30

- **`package_offline_docker.sh --with-llm=MODEL[,MODEL...]`** bundles several
  Ollama models; the first is the text model. A second, vision-capable one lets
  Stage 1f read figures: `setup.sh --offline` prints the `VISION_PROVIDER` and
  `VISION_MODEL` lines to set. A name outside `[A-Za-z0-9._/:-]` is refused,
  because `bundle.env` is sourced on the target.
- **`--with-proxy`** bundles the `proxy` profile's nginx image (TLS and a
  password, `docs/docker.md`). The operator still creates the certificate and
  the `htpasswd` file.
- **A corpora-only bundle.** `scripts/package_offline_corpora.sh` packs the
  corpus clones of `cti-cache`; on the target, `scripts/update_offline_corpora.sh`
  checks it, replaces only `corpora/` in the volume and rebuilds the rule store
  from the clones, with no network. The job store and the NLP models are not
  touched. Until now newer rules meant a full bundle, whose `pg_restore --clean`
  replaces every report.

Measured on Docker 29.9.2, with the registry unreachable: a bundle with two
models restored both, and the proxy container was created with `--pull never`.
After a corpora update, a report row in the database and the model cache were
unchanged and the new clones were in place; the rule-store rebuild was a stand-in
for `scripts/build_detection_index.py`, which is unchanged.

#### Local LLM servers that require a key: `OLLAMA_API_KEY`, `LMSTUDIO_API_KEY`, `VLLM_API_KEY`, 2026-10-30

- **Three keys** for a local server started with one, such as
  `vllm serve --api-key`. The key is sent as a Bearer token. Stage 3 uses it for
  all three servers; `OLLAMA_API_KEY` and `VLLM_API_KEY` also apply to the
  vision provider (Stage 1f). Unset, Stage 3 sends the placeholder it always sent
  (`ollama`, `lmstudio`, `vllm`), and a vLLM figure request carries no
  `Authorization` header.
- **`.env.example` says what Ollama does with a long prompt**: it cuts it at its
  context window, with no error. The window is `OLLAMA_CONTEXT_LENGTH` on your
  own server, or `CTI_OLLAMA_CONTEXT_LENGTH` for the compose profile. A whole
  report needs a larger window or a lower `LLM_DOC_MAX_PROMPT_LENGTH`.

### Documentation

#### ADR-0094 accepted: figures read by default, MISP after 1.0, 2026-11-01

The maintainer accepted ADR-0094, *What 1.0 promises*:

- **Decision 11 (the stable surfaces)** and **decision 12** (breaking
  changes, version numbers, deprecation) are accepted as written.
- **Decision 14 is accepted with two changes:**
  - **Figure reading (Stage 1f) becomes supported and on by default.** When
    `VISION_PROVIDER` is left at its default, the provider chosen for the text
    reads a PDF's figures, provided its model passes the image probe; without
    one the stage is skipped. A figure never goes to another provider than
    the text's. The new work item 12 makes it so (below, under *Changed*).
  - **An import into MISP** stays unsupported in 1.0 and is a target after
    it.

`docs/support-policy.md`, `ROADMAP.md`, the ADR index and
`docs/releases/1.0-readiness.md` (a new gate, `figure_reading_default`)
follow.

#### How to report, propose and decide the 1.0 release: issue forms, a roadmap, a readiness checklist, 2026-11-01

- **Issue forms.** A bug report asks for:
  - the version, with the command that shows it;
  - the image digest and commit;
  - how it is installed, the Compose profiles, the host, and the LLM
    provider and model;
  - a redacted reproduction. The form says what not to paste (restricted
    report text, `.env`, keys) and how to reduce a private report to a
    synthetic text.

  A feature request points to the roadmap and the support policy first.
  Blank issues are off, and a vulnerability goes to the private advisory of
  SECURITY.md.
- **A pull request template.** It links to CONTRIBUTING.md and TESTING.md
  rather than copying them. It asks for the checks run, the CHANGELOG entry,
  the docs or ADR touched, `make contract` for a stable surface, and
  `BUNDLE_AFFECTING` for a bundle change. No rule assumes a team.
- **`ROADMAP.md`.** It sets out what 1.0 promises, what comes after it (what
  the support policy marks experimental) and what is not planned, with the
  reason the documents give. It promises no dates. README and CONTRIBUTING
  link to it.
- **`docs/releases/1.0-readiness.md`.** It holds the record the 1.0 release is
  decided on, still blank because no candidate is frozen. For each gate, it
  says what shows it, how it is re-run on the candidate, the evidence so far
  and what is still open. Its Delivery section lists the required checks, as
  read on 2026-11-01, and two settings still to set: "Browser journey" as a
  required check, and a ruleset on `v*` tags. It also lists the tasks after
  the release.
- **`tests/test_governance_files.py`** checks the forms' syntax, the advisory
  link and the roadmap's links.

#### What 1.0 will promise: a support policy and ADR-0094 (Proposed), 2026-10-31

`docs/support-policy.md` writes down the contract of a 1.0 for one analyst on a
self-hosted install: a stable contract, data that survives an upgrade and a
restore, and extraction limits measured on the exported bundle and published
with each release. No precision threshold blocks a release.

- **Stable surfaces:** the OpenAPI operations under `/api/` (no `/api/v1`), the
  SSE event names, the container commands and `main.py`'s arguments and exit
  codes, the variables of `.env.example`, the data kept through migrations, and
  the STIX mapping with its custom properties and identity rules. Development
  tools (`scripts/`, `python -m evaluation`) are outside it.
- **Breaking changes and deprecation**, a capability matrix (supported,
  experimental, not supported, each with its evidence or the plan item that will
  provide it), the release blockers, and what 1.x maintenance covers: fixes on
  the latest minor release only.
- **LLM providers:** a provider is supported once a run with it is recorded in
  `docs/eval/`. vLLM with Qwen3.8-27B has one; the default `anthropic` gets
  one before 1.0; the others are experimental.
- [ADR-0094](docs/adr/0094-what-1-0-promises.md) records the decisions, the
  options set aside (a blocking precision threshold, `/api/v1`, N/N-1
  maintenance, a PyPI package, authentication before 1.0) and the plan of the
  checks still to build. `releasing.md` and the README link to the page.

#### The pages that describe the latest release name v0.2.0 (ADR-0085), 2026-10-30

`SECURITY.md`, `docs/docker.md`, `docs/releasing.md`,
`docs/openssf-best-practices.md` and ADR-0085 named v0.1.0 as the latest
release. They now give what was read back on 2026-10-30, read-only, through the
API, `gh attestation verify`, `gh release verify` and the registry:

- **The Release.** "CTIParsor 0.2.0", published on 2026-10-29 and marked
  Latest, from the annotated tag `v0.2.0` on ce59cfb (PR #223). Its four files
  pass `sha256sum -c SHA256SUMS`, and the pinned verify commands of its notes
  pass. `0.2.0`, `0.2` and `sha-ce59cfb…` name one image digest, which
  `docs/docker.md` gives beside 0.1.0's, with a pointer to the backup an upgrade
  from 0.1.0 needs.
- **It is the first immutable Release**: `isImmutable` is true and
  `gh release verify v0.2.0` passes. ADR-0085 records it in a new amendment.
- **No tag ruleset exists yet**, so ADR-0085's item 2 stays open.
- `SECURITY.md`'s *Supported versions* names 0.2.0.

The upgrade notes of the 0.2.0 section said the API applies the two migrations;
the API or a worker does, whichever starts first (docs/upgrading.md). The
published Release notes keep the first wording.

#### The bootstrap command in the README and in docs/detection-coverage.md runs (ADR-0054), 2026-10-30

`docker compose --profile bootstrap run --rm bootstrap --no-models` made
`--no-models` the command, which the entrypoint tried to run as a program. Both
pages now give `run --rm bootstrap bootstrap --no-models`.

### Changed

#### Figures are read by default, by the provider chosen for the text (ADR-0094 item 12), 2026-11-02

`VISION_PROVIDER` now defaults to `auto`, in the code and in `.env.example`;
`contract/config.json` records it as a changed default.

- **`auto` is the provider of `LLM_PROVIDER`,** read as Stage 3 reads it
  (unset means `anthropic`). It covers `anthropic`, `mistral`, `ollama` and
  `vllm`, each with the model it would use if `VISION_PROVIDER` named it:
  - `claude-haiku-4-5` on `anthropic`;
  - `qwen3.8` on `ollama`, not `OLLAMA_MODEL`;
  - `VLLM_MODEL` on `vllm`;
  - `mistral` needs `VISION_MODEL`, and is skipped without it.

  `gemini`, `lmstudio` and any other value have no figure reader and are
  skipped. A figure never goes to another provider, and a provider named in
  `VISION_PROVIDER` still overrides `LLM_PROVIDER`.
- **Under `auto`, Stage 1f is skipped whenever Stage 3 is disabled**
  (`--no-llm`, `PIPELINE_DISABLED_STAGES=3`): no figure leaves the host when
  no text does.
- **The image probe runs before any figure is sent.** Under `auto` a skip logs
  at INFO; a named provider that cannot serve still warns. The 1f reason in
  the stage report now says why it was skipped, instead of "no vision backend
  configured", and a run that read figures records the provider and model.
  `python -m pipeline.vlm` prints `auto -> <provider>` and a `Why:` line.
- **Cost.** PDFs only, at most 40 figures per report, each read billed on
  `anthropic`. On a local model a read took about 40 s on one GPU
  (ADR-0032).
- **Upgrades.**
  - A `.env` copied from 0.1.0 or 0.2.0 says `VISION_PROVIDER=none` and
    keeps figures off until it says `auto`.
  - An empty `VISION_PROVIDER=`, a missing line, or a process started
    without a `.env` now reads figures: an empty value used to mean `none`.
- **To turn it off:** `VISION_PROVIDER=none`, or `PIPELINE_DISABLED_STAGES=1f`.

#### The image main publishes is the image CI tested, 2026-11-01

`publish-image` used to build the image a second time, from a cache
`container-image` never wrote. The image pushed, attested and later promoted
by a release was therefore not the one the scan and the smoke test ran.

- **`container-image` builds the image once,** into an OCI archive, with the
  published image's labels and BuildKit's SLSA v1 provenance stated in the
  workflow. It loads the archive as `ctiparsor:ci` and fails unless the
  loaded image is the archive's. The scan and the smoke test then run on that
  image.
- **On a push to main, the archive goes to `publish-image`,** which builds
  nothing. It loads the archive and pushes it with `docker push` as
  `sha-<commit>`. The job fails unless GHCR holds the digest
  `container-image` reported, and the SBOM and both attestations bind to that
  digest.
- **`latest` moves last,** after the attestations, and only while the commit
  is still main's head. An older run, or a re-run, no longer moves it back.
- **Both jobs run on `ubuntu-26.04`.** Its containerd image store loads and
  pushes the image index whole, attestation included. A runner with another
  image store fails the job with a message naming it. No third-party
  container runs in either job.
- **`release.yml` is unchanged,** and its "nothing was rebuilt" now holds back
  to the smoke test.
- **Tests and docs.** `tests/test_release.py` holds `ci.yml` to all of this,
  reading only the lines the scripts run. docs/releasing.md gives the commands
  that compare the digests after a run; the first push to main after this
  change is the first real proof. ADR-0047 and ADR-0085 are amended.

#### Licences: unlicensed corpora are opt-in, the image drops Chrome's full build, every third party named, 2026-11-01

- **Corpora with no licence are opt-in.** `russianpanda` and `mthcht` have no
  LICENSE upstream (all rights reserved). They are now `enabled: false` in
  `detection_corpora.yaml`, so `bootstrap` no longer clones them. An operator
  turns one on from Settings (**Enable**, then **Redownload**) or with
  `enabled: true` in `detection_corpora.local.yaml`
  ([docs/detection-coverage.md](docs/detection-coverage.md)). An existing
  store keeps their rules: a rebuild replaces the rules of enabled corpora
  only. `tests/test_corpus_licences.py` fails if a corpus with licence `none`,
  `unknown` or none at all is enabled in the committed file.
- **The image installs only Chromium's headless shell**
  (`playwright install --only-shell`). Captures launch headless, which runs
  the shell. The full Chrome for Testing build installed beside it (403 MB)
  bundles Google's Widevine module, whose licence forbids redistributing it;
  v0.2.0's image holds it too. The images built before this change are to
  be deleted from the registry once 1.0 is released. The startup probe now accepts the shell alone, which would otherwise log
  "Chromium is not installed". In the image at 4df5cbd with the full build
  removed, the probe passes and a headless launch renders a PDF.
  `tests/test_web_capture.py` fails if the `Dockerfile` installs the full
  build again.
- **`THIRD_PARTY_NOTICES.md`** names, each with its licence and the date it
  was read:
  - the three models `bootstrap` downloads, from their Hugging Face cards;
  - the container images;
  - the Debian packages the image installs;
  - Playwright and Chromium;
  - the corpora, with the redistribution obligations of the GPL and
    Elastic-2.0 ones (a rule export's `MANIFEST.json` names each rule's
    licence).

  A licence that could not be read from its source is marked "not verified".

#### The migration check starts from the last release and compares every value (ADR-0094 item 2), 2026-10-31

`scripts/check_migration_from.py` builds a database with an older release's own
code, seeds it, migrates it with the current code, and checks that nothing was
lost. Until now it seeded one job, three entities and one relationship and
compared row counts, and CI ran it only on pull requests, from their base.

- **From the last release too.** CI runs it from the highest `vX.Y.Z` tag on
  every pull request, push to `main` and weekly run, and also from the base
  commit on a pull request. The push CI that a release depends on
  (`docs/releasing.md`) now runs it.
- **A seed that covers what the policy keeps**
  (`scripts/migration_seed.py`):
  - four reports, with their uploaded files, decisions and decision journal,
    bundles, Stage 5 verdicts (one `invalid`), ledgers and a baseline;
  - entity overrides, thresholds, the relationship policy and a detection rule.

  It adapts to the older schema. Every table must hold a seeded row, and every
  column a non-NULL value in at least one, unless `NOT_SEEDED` gives the
  reason. Bundles, ledgers and report texts come from the release's own Stage 4
  reference builds when its tree has them (v0.2.0 does, v0.1.0 does not).
- **Content compared** (`scripts/migration_compare.py`): every row, value and
  column type, before and after the migration and again after the API's first
  start. Each identity column's sequence must stay above its highest value. A
  migration that rewrites or retypes data names it in `EXPECTED_CHANGES`.
- **Read back through the API** (`scripts/migration_readback.py`): jobs,
  decisions, the bundle served with its `X-Bundle-Validation` header, the 409 of
  the invalid one, the ledger, the baseline, the source file and the settings.
  The state directory's files must not change. A read-back that breaks fails
  with the end of its stderr.
- **Same result on a laptop and in CI.** Neither tree reads the developer's
  `.env`. A server it cannot create a database on exits 2. The CI step runs
  with `pipefail`.

From v0.2.0, 688 values compared and 347 read back; from v0.1.0, which applies
migrations 12 and 13, 618 and 326: nothing lost. A deliberately lossy test
migration, a retyped column and a restarted sequence are caught.

#### `WORKER_MAX_CONCURRENT` defaults to 1 outside compose too (ADR-0037), 2026-10-31

The code's default was 10; it is now 1, the value compose already gave the
`worker` service. Each report holds ~4.4 GB resident, mostly GLiNER, so ten
asked for ~44 GB, and below ~48 GB of RAM the OOM killer took the workers: under
WSL, four reports at once killed all of them.

- **The compose stack does not change.**
- **Everything else that ran reports with the variable unset now runs one
  report at a time** and queues the rest: `python run_api.py` (role `all`),
  `python -m api.queue_loop`, whose `--max-concurrent` takes the same default,
  and the image started without compose.
- **A host with the memory sets the value itself**, from
  `floor((RAM_GB - 4) / 4.4)` or what `scripts/measure_cold_start.py` suggests
  (`docs/deployment.md`, section 5). In the compose stack, raise
  `CTI_WORKER_MEMORY` by 4.4 GB per extra report.
- An invalid value still falls back to the default, now 1, with a warning.

#### `inhouse-score` names the reports it could not score, and exits non-zero, 2026-10-31

`python -m evaluation inhouse-score` skipped, without a word, a gold report the
run had recorded as an error, and one the run had no result for: the score then
covered fewer reports than the gold set, and nothing said so. `score` (AnnoCTR)
already listed its failures under `documents_failed`.

- **The report names them.** `score.json` gains `documents_failed`, the gold
  reports the run recorded as an error, and `documents_missing`, the gold
  reports with no file in the run's `docs/`. Both are sorted. A result for a
  report whose `gold.json` is not `status: gold` (a draft) is left out as
  before, and counts as neither.
- **The command fails.** When either list is not empty, or when no report was
  scored, it still writes and prints the report, then says why on stderr and
  exits with code 1. The scores and the other keys are unchanged.

`tests/test_evaluation_attack.py` covers a failed report, a missing one, no
report scored, a complete run and a draft.

#### STIX descriptions carry the context: why each link exists, the report's text and file (ADR-0093), 2026-10-30

- **Relationships** have a Markdown `description` that says why CTIParsor built
  the link, with the sentence the report quotes above it when the report states
  it. The quote moves from `description` to `x_evidence_text`.
- **The Report's `description`** is a Source document block, a table of the
  objects by type, then the extracted text, escaped so that it reads as written.
  It was the raw text. The source file is attached to the Report as
  `x_opencti_files`, next to the `artifact` of ADR-0043, so the bundle holds it
  twice.
- **Named objects** without a description of their own (malware, threat actors,
  intrusion sets, campaigns, tools, infrastructure) get up to three sentences of
  the report that name them, by name, alias or ATT&CK form ("Cozy Bear" for
  APT29).
- **Report text is escaped and defanged** in these descriptions (`hxxp://`,
  `www[.]`, `a[@]b.c`): no URL, domain or address in an IoC becomes a link in
  OpenCTI. A Markdown source file is made literal too.

Bundles stored before this change keep their descriptions until a finalize at a
revision that has it (`BUNDLE_AFFECTING`, scope `mapping`, ADR-0086).

#### An air-gapped bundle carries no reports, and its build and restore refuse what would fail later (ADR-0054), 2026-10-30

- **The bundle's database holds no reports.** The dump covers the `public`
  schema, without large objects. It has the schema of every table, but the data
  only of the six rule-store tables and of `schema_migrations`. The packager
  stops when `public` has no table, and checks the table of contents of the dump
  on any doubt: a data entry for another table, another schema or a large object,
  or a listing without the rule store's data. The sequence counters (`progress_events_id_seq`,
  `review_decisions_id_seq`) come with the schema, so the bundle carries the
  packaging machine's last ids, not its rows. Before, the dump carried the
  packaging machine's whole database to the target. A bundle built before this
  change still holds those reports. `tests/test_offline_bundle_rule_tables.py`
  keeps the list equal to the rule-store migrations.
- **The build is strict.** The packager runs `bootstrap --strict`
  (`docker/entrypoint.sh`) with `HF_HUB_OFFLINE=0` and `TRANSFORMERS_OFFLINE=0`,
  so it downloads even when `.env` says offline. Bootstrap exits 1 when a model
  does not download, when the models do not load from the cache with
  `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`, or when a corpus does not sync.
  The packager also stops when `detection_rules` is empty, and when Ollama does not
  answer before its models are pulled. Without `--strict`, bootstrap warns and
  goes on, as before.
- **Corpus sync reports its failures.** `scripts/sync_corpora.py` exits 1 when a
  clone or a tarball fails, which `make` and `scripts/package_offline_corpora.sh`
  see. A corpus that is managed by hand, or has no remote, is still skipped and
  is not a failure.
- **The restore does not erase reports.** `setup.sh --offline` refuses to restore
  over a database that holds a row outside the rule store and `schema_migrations`:
  a report, a review decision, an override or a cache. The refusal names the
  tables. `pg_restore --clean` drops and recreates every table, so
  `OFFLINE_FORCE_RESTORE=1` overrides the refusal. To refresh only the rules of an
  installation that has reports, use `scripts/update_offline_corpora.sh`. The
  `cti-cache` archive, and `ollama-models` when the bundle has a model, are now
  required: a missing one stops the install instead of being skipped. `docker load`
  runs with pipefail, so a corrupt image archive stops the install too. A failed
  `pg_restore` or volume extraction now stops `check_offline_bundle_docker.sh` as
  well, not only `setup.sh`.
- **No local model, no Stage 3 offline.** `setup.sh --offline` warns when the
  bundle has no model and `LLM_PROVIDER` is not `ollama`, `vllm` or `lmstudio`
  (unset means `anthropic`): Stage 3 cannot reach a hosted API from an
  air-gapped host.

### Fixed

#### Defects reported before the release (#252 to #276), and a PDF drawn as glyph outlines, 2026-11-02

- **A PDF whose text is drawn as glyph outlines is OCR'd.** "Microsoft Print
  to PDF" writes a page that way when it cannot embed its fonts: no
  character, no full-page image, only small filled paths. Such a page was
  read as text and gave nothing, so the job ran on an empty report. A page
  with almost no text and at least 100 glyph-sized filled paths is now a scan,
  OCR'd like one; a vector logo stays below that.
- **A URL capture runs on its DOM text again.** The worker re-derives a job's
  file from `uploads/`, and picked `{job}.pdf` before `{job}.txt` in
  alphabetical order, so every capture ran on the PDF archive: ADR-0029
  measured 72 % of the observables kept that way against 99.6 % from the DOM
  text. The text now wins when both exist (#259), and the finalize hashes the
  same file the run read.
- **Stage 2 extraction fixes.** A defanged dot beside an `@` no longer leaves
  an invalid address (`me@[.]evil[.]com` is `me@evil.com`, #252). A host name
  of 6 to 30 labels is kept whole instead of losing its first label and its
  TLD (#255); one over 253 characters is refused. A CVE sequence number of
  8 to 12 digits is kept whole, by the extraction and by the Stage 2f check,
  where 7 used to cut it (#256, #258), and a CVE glued to a word or to more
  digits (`XCVE-2024-3400`) is not extracted (#257).
- **The API checks what it was given.** `confidence` on a new entity or
  relationship must be a finite number between 0 and 1, the scale the store
  and the STIX export use; a NaN used to crash the bundle build (#264). This
  adds a minimum and a maximum to the OpenAPI contract, recorded with
  `--accept-breaking` as a fix that makes the route do what it documents.
  Listing the entities or relationships of an unknown job answers 404 instead
  of `[]` (#263). A write with `Origin: null` and no `Sec-Fetch-Site` header
  is refused as cross-site (#260). The relationship update reads its result
  back within its job (#266).
- **Web UI.** The Policy and Coverage exports no longer revoke their download
  before Firefox reads it (#267); a confidence that is not a finite number
  shows 0 % instead of `NaN%` (#268); an unreadable job date shows `—` instead
  of `NaNd ago` (#269); Review's single-key shortcuts ignore typing in an
  editable element (#270).
- **Tooling.** `.secrets/` is created mode 700: the password file inside stays
  644 for the containers' users, but another local account can no longer
  reach it (#271). `build_warninglists.py` refuses a `--commit` that is not a
  hex SHA, and `lock_pypi_hashes.py` quotes the name and version it puts in
  the PyPI URL (#272, #273). `sync_corpora.py` refuses a git remote that is
  not https, with the API's check, and counts it as a failure (#274).
- **Stage 2 finds two more forms.** A domain on a TLD of more than 12
  letters is extracted when IANA lists the TLD (`example.international`;
  8 such TLDs exist), where the 12-letter bound dropped it (#253). An
  ATT&CK id written in lower case (`t1059.001`, `ta0001`) is extracted in
  upper case when the bundled ATT&CK index holds it; an unknown one
  (`t1000`) is not, so prose does not turn into a technique (#254).

#### An unedited install skips Stage 3 instead of failing it, 2026-11-01

`.env.example` shipped `ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxxxxxxxxxx`, which
counts as a configured key. On an install whose `.env` was not edited, Stage 3
therefore ran and failed on every report, while the README said it was
skipped. The key now ships empty. `setup.sh` no longer says "API key
configured" for an empty key, and the container's start says Stage 3 is
skipped instead of saying it will fail. The contract records the new default
(`contract/config.json`).

#### The backup no longer leaves `umask 077` in the shell, 2026-11-01

docs/docker.md's backup block set `umask 077` for the rest of the shell. A
release unpacked in that shell afterwards, as an upgrade does, came out mode
600, and the capture proxy (uid 13) could not read `docker/squid/squid.conf`.
Each command that writes a backup file now sets the umask in a subshell of its
own.

#### Documentation corrected by the clean install, 2026-11-01

- **Restore command.** docs/docker.md's restore paragraph gave
  `run --rm bootstrap --no-corpora`, which the entrypoint stops on
  (`exec: --: invalid option`). The options follow the command:
  `run --rm bootstrap bootstrap --no-corpora`.
- **Who migrates the schema.** The first process to start on the new image
  applies the migration: `app`, `worker`, or the `bootstrap` that follows
  them. In the clean install it was `bootstrap`.
- **Versions and sizes.**
  - docs/docker.md says PostgreSQL 18, not 17.
  - `up -d` also starts `capture-proxy`.
  - GLiNER large is 1.8 GB, not 800 MB.
- **Measured times replace the old estimates.** The bootstrap takes about 6½
  minutes: 2½ for the models and corpora without an `HF_TOKEN`, 4 for the
  rule store. The volumes take nearly 5 GB. The docs used to say "10–20 min",
  "~36 kB/s per file" and 3.5 GB.
- **The CLI.** The README's `dev cli` and `make run-dir` build an unpublished
  image from the source tree. The README now says so and gives `app cli` for a
  release install.
- **Private paths.** No maintainer's path is left in TESTING.md or
  docs/releasing.md.

#### A technique no LLM listed keeps OpenCTI's standard id and its ATT&CK name (ADR-0066), 2026-11-01

A technique found in the text with no Stage 3 entry for it (every technique in
the offline profile, and any the LLM does not list) became an attack-pattern
under a random UUIDv4, named as the text writes it. A bare `T1059.001` was
exported as an attack-pattern named `T1059.001`. Imported into OpenCTI, it
reached the analyst's technique by its ATT&CK id and renamed it: PowerShell
became `T1059.001`. The id also changed at every export, against the identity
rules of `docs/support-policy.md`.

- The attack-pattern gets the id `pipeline/stix_ids.attack_pattern_id`
  computes, as for a technique Stage 3 lists: pycti's `generate_id`, from the
  ATT&CK id when there is one, else from the name (a CAPEC pattern is
  identified by its name, as in OpenCTI).
- A value that is a bare ATT&CK technique id is named after the technique, from
  the ATT&CK release in use (`ATTACK_RELEASE`). A row with no `mitre_id` takes
  the value as its id. The mapping ledger records the rename (reason
  `attack_id_named`, with the release), and the Graph page shows the row as
  renamed. A tactic (`TA0002`), a CAPEC pattern and an id the release does not
  hold keep their names. CAPEC and tactic references are routed as before.
- Two extracted technique rows that reach one id ship one object, and a bare id
  whose technique is already in the bundle by name merges into it: the
  relationships that name either row's value or ATT&CK id end on that object.

A new Stage 4 reference scenario, `offline`, exports techniques with no Stage 3
entry. `contract/stix.json` records their ids: seven additions, none breaking,
since none of the five existing scenarios held a technique with a random id.
`tests/stage4_reference.py` no longer treats an attack-pattern id as random.
Bundles stored before this change keep their random ids and T-number names until
a finalize at a revision that has it (`BUNDLE_AFFECTING`, scope `mapping`,
ADR-0086).

#### The worker container turns unhealthy when the job store does not answer, 2026-11-01

Every database call of the queue loop logged its error and returned, so the
loop kept touching its liveness file: the `worker` container stayed `healthy`
with PostgreSQL down.

- The loop now stops touching the file while its last heartbeat write fails
  (to `worker_heartbeats`, every `WORKER_HEARTBEAT_S`). The container turns
  `unhealthy` a few minutes into an outage, and `healthy` again after the
  first write that succeeds.
- A worker loop that was asked to stop no longer writes back the row that the
  stop deleted.

#### The smoke test can no longer delete an install's volumes, 2026-10-31

`scripts/docker_smoke.sh` sourced `.env` before choosing its Compose project.
With `COMPOSE_PROJECT_NAME=ctiparsor` in `.env`, `--clean` ran
`docker compose down -v` on the install itself. It also kept any
`COMPOSE_PROJECT_NAME` exported in the shell, such as the
`ctiparsor-restored` the restore procedure of `docs/docker.md` suggests.

- The smoke runs on its own project, `ctiparsor-smoke`. `.env` no longer
  chooses it, and cannot rewrite the choice: the variables are read-only
  before `.env` is sourced.
- A project the shell names exits 2 unless `SMOKE_ALLOW_PROJECT` names it as
  well. Even without `--clean`, the smoke would start that install on the image
  under test, migrating its database, write a report into it with `--job`, and
  stop it at the end. The offline-bundle check allows its restored `ctiparsor`.
- `--clean` and `--backup-restore` run only on `ctiparsor-smoke`, allowed
  project or not: one deletes the project's volumes, the other writes a test
  report into it.
- `scripts/check_backup_restore_docker.sh` runs only on `ctiparsor-smoke`. It
  checks that `ctiparsor-smoke-restored` is empty before it writes anything,
  and before its cleanup can remove that project. A project left from another
  run is never deleted. A listing that fails stops it, and an early exit of
  `grep -q` is no longer read as "empty".

`tests/test_smoke_project_guard.py` (16 tests) runs both scripts against a
fake `docker` that records each call's project.

#### The air-gapped install works again (ADR-0054), 2026-10-30

ADR-0054 records that the full air-gap round trip was never run, and nothing in
CI ran the offline scripts. Changes made after them broke the install, and
nobody noticed:

- **Postgres and the capture proxy came back without a name.** compose.yaml
  pins images by digest since 2026-10-03. `docker save` of a
  `name:tag@sha256:…` reference records no name, so after `docker load` the
  images were `<none>` and `docker compose up` tried to pull them:
  `setup.sh --offline` stopped at "Starting postgres". The packager now saves
  them under their plain tag (`offline_docker_save_images`). On Docker's
  containerd image store, the default of Engine 29 for a new install, the
  pinned reference then resolves. On the classic store (overlay2) `docker load`
  never restores a registry digest, so `setup.sh --offline` writes a
  `compose.override.yaml` that names the plain tag of each service whose pinned
  image came from the bundle (`offline_write_compose_override`). It never
  overwrites an override it did not write.
- **The dump and the restore had no password.** compose.yaml sets
  `--auth-local=scram-sha-256`, so `docker compose exec -T postgres pg_dump`
  failed with "fe_sendauth: no password supplied": the packager stopped at its
  step 6, and the restore would have failed the same way. Both now read the
  password inside the container from the mounted secret (`offline_pg_exec`, the
  shape of `in_pg` in `scripts/db_upgrade.sh`). The backup and restore commands
  of `docs/docker.md` had the same defect and are fixed.
- **A `--with-llm` bundle had no Ollama image.**
  `docker compose config --images --profile ollama` fails (`--profile` is a
  global flag), and the error was lost in a process substitution.
  `offline_bundle_images` builds the list now and stops on a compose error.
- **The replay check tested an empty stack.** Since 2026-10-04
  `scripts/docker_smoke.sh` runs in its own project, `ctiparsor-smoke`.
  `check_offline_bundle_docker.sh` restored the bundle into `ctiparsor`, then
  smoke-tested the other, empty stack, whose rule count read 0. It now sets
  `COMPOSE_PROJECT_NAME=ctiparsor` for the whole run; it never passes `--clean`.

Measured on Docker 29.9.2 with the registry unreachable: the packager built a
bundle (the application image build and `bootstrap` replaced by stand-ins), and
`setup.sh --offline` restored it on a wiped host on both image stores, the
database rows and the `cti-cache` volume included; the services started with
`--pull never`. The same bundle with the previous scripts failed on the classic
store when Compose tried to pull postgres. `check_offline_bundle_docker.sh` was
not run end to end: its smoke test needs the real application image.

- **CI.** A new step of the `container-image` job,
  `scripts/check_offline_images.sh`, saves the bundle's images, removes them,
  loads them back, writes the override where the store needs one, and checks
  that every image Compose asks for resolves with no pull. It passed on both
  stores before it was added.
- **Documentation.** The README and `docs/deployment.md` now say that the target
  needs the source tree at the bundle's revision (`BUNDLE_GIT_REV`), which
  nothing checks. The packager prints the install steps with the source tree.

#### An air-gapped install runs its bundled local LLM, and makes no request to the internet (ADR-0054), 2026-10-30

- **Stage 3 could not reach the bundled model.** `setup.sh --offline` set
  `LLM_PROVIDER=ollama` and `OLLAMA_MODEL` but left
  `OLLAMA_BASE_URL=http://localhost:11434`, which inside a container is the
  container itself. It now writes `OLLAMA_BASE_URL=http://ollama:11434`, with
  `LLM_PARALLELISM=1`, `LLM_TIMEOUT=600` and `WORKER_JOB_TIMEOUT=10800` as
  starting points, and `CTI_OLLAMA_CPUS` lowered to the host's CPUs when it has
  fewer than 8: Docker refuses a container with more CPUs than the host ("range
  of CPUs is from 0.01 to 4.00", measured). It changes no LLM key in a `.env` the
  operator wrote; it prints them instead.
- **The models looked for the Hub on every report.** The worker loads
  all-MiniLM-L6-v2 and GLiNER for each report. With no network and no
  `HF_HUB_OFFLINE`, loading them took 156 s when connections were refused, and
  had not finished after 15 minutes when packets were dropped; with
  `HF_HUB_OFFLINE=1`, 40 s (20 s online). ADR-0040's bundle set it; the Docker
  rewrite dropped it on the claim that nothing calls the Hub on the host, but the
  calls happen in the worker. `setup.sh --offline` sets `HF_HUB_OFFLINE=1` and
  `TRANSFORMERS_OFFLINE=1` when they are absent.
- **Ollama cut the prompt.** The pipeline calls Ollama's OpenAI-compatible
  endpoint, which takes no `num_ctx`. On a host with no GPU, ollama 0.40.8 uses a
  4,096-token window: a 14,322-token prompt was cut to 2,050 tokens and the answer
  was wrong. The `ollama` service now sets `OLLAMA_CONTEXT_LENGTH` from
  `CTI_OLLAMA_CONTEXT_LENGTH` (default 16384): the whole prompt was kept and the
  answer was right. An Ollama run by the operator needs `OLLAMA_CONTEXT_LENGTH`
  on its own server.
- **The web UI asked Google for its fonts** on every page load: render-blocking
  when unreachable, and each analyst's address sent to Google when online. Inter,
  Source Serif 4 and JetBrains Mono (OFL-1.1, from the Fontsource packages) are
  now served from the image. In headless Chromium with every non-local request
  blocked, the page made none and the three families loaded, Latin and Cyrillic.
- **The bundle's `.sha256` failed next to the bundle.** It recorded
  `dist/<name>.tar`, so `sha256sum -c` failed after the transfer; it records the
  bare name now.
- **The archive guard passed a truncated archive.** `offline_check_tar_safe`
  dropped tar's exit status; it fails closed now.
- `setup.sh --offline` no longer asks for a hosted-API key: those APIs are
  unreachable from an air-gapped host.

Measured end to end on Docker 29.9.2 with the registry unreachable: after
`setup.sh --offline`, the worker container reached the bundled Ollama at the
`OLLAMA_BASE_URL` of the written `.env`, with a 16,384-token window.

#### The air-gap check fails when the pipeline did not run (ADR-0054), 2026-10-30

`scripts/docker_smoke.sh --job` passed as soon as the job did not end `failed`
and the bundle was not empty, so a job whose LLM or models had been skipped
passed too.

- **The stage report decides.** The check reads the job's stage report
  (ADR-0059), and `scripts/smoke_stage_report.py` judges it. It fails when a stage
  is `failed`, or when a stage in `SMOKE_REQUIRED_STAGES` (default `2c 2d 2e 3`)
  did not run. A stage that the configuration turned off is accepted. A job that
  times out is no longer a pass, and the worker's log is searched for tracebacks
  as well as the app's. The judge uses the standard library only, and
  `tests/test_smoke_stage_report.py` covers it.
- **The verifier reads `.env` before it starts anything.**
  `scripts/check_offline_bundle_docker.sh` requires an LLM the air-gapped stack
  can reach. With a model in the bundle, `.env` must name it
  (`LLM_PROVIDER=ollama`, `OLLAMA_MODEL`, `OLLAMA_BASE_URL=http://ollama:11434`).
  Without one, `LLM_PROVIDER` must be `ollama`, `vllm` or `lmstudio`, unless
  `--allow-no-llm` is given: `--job` then requires 2c, 2d and 2e only. It reads
  `.env` as compose does (quotes, an inline comment, CRLF, the last line of a key
  wins), and warns, without failing, when a local server's URL is `localhost` or
  empty: inside a container that is the container itself. The verifier starts the
  `ollama` service and checks that each bundled model is in it. It sets
  `HF_HUB_OFFLINE` and `TRANSFORMERS_OFFLINE` in `.env` when they are absent.
- **A check with `--job` leaves a job behind.** The second run on the same host
  stops at the restore, which refuses a database that holds rows outside the rule
  store (the job is one). Set `OFFLINE_FORCE_RESTORE=1`, or run
  `docker compose down -v`, first.

Not run in this session: the packager and the verifier under Docker, and an
air-gap round trip on an isolated machine. The shell functions and the Python
changes have tests outside a container (`tests/test_offline_bundle_rule_tables.py`,
`tests/test_sync_corpora.py`, `tests/test_local_llm_providers.py`,
`tests/test_jobs_routes.py`, `tests/test_smoke_stage_report.py`):
113 passed on 2026-10-30, and the full suite 4344 passed, 9 skipped.

#### A reasoning block is not read as the Stage 3 answer, 2026-10-30

A reasoning model writes `<think>...</think>` before its answer. Stage 3 took
the first JSON object of a reply, so a brace inside the reasoning was read as
the answer, and the real JSON after it was lost. The block is now removed before
the JSON is read, for every provider that goes through the OpenAI-compatible
call: Gemini, Mistral, Ollama, LM Studio and vLLM. A reply that starts with `{`,
`[` or a code fence is an answer: a `</think>` inside its JSON is data, and it is
not cut. A block with no closing tag, cut at the output limit before any answer,
is an empty answer that is still flagged as at the limit.

### Security

#### The UI's lint tools on fixed `minimatch` and `zod`; a CPython `http.client` flaw reviewed, 2026-10-31

- **`minimatch` 11.0.3** (Dependabot alert #7, medium). 10.2.6 lets a glob
  pattern multiply its own parts, then compares them pairwise, so CPU and
  memory grow with the pattern. ESLint 10 and typescript-eslint 8 still ask
  for `^10`, even in their latest releases, so `frontend/package.json` gains
  an `"overrides"` entry, `minimatch` `^11.0.1`. Lint, type check and the 311
  UI tests pass with it. These are dev dependencies: the built UI ships none
  of them.
- **`zod` 4.6.7**, which `npm audit` reported (high, below 4.6.6: memory
  exhaustion validating oversized collections). It comes in through
  `eslint-plugin-react-hooks`, also at dev time only. `npm audit` now reports
  nothing.
- **CVE-2026-103995** (Grype, low): CPython's `http.client` misreads a
  negative or non-hexadecimal chunk size. It is fixed in 3.16 only, and
  accepted for 3.14.10 in `SECURITY.md` and `.grype.yaml`. Only the server
  that answers can trigger it, and that server already chooses the body it
  sends. CTIParsor's `urllib.request` calls (corpus downloads, the NVD
  lookup, the vision provider) are the only ones that use it.

#### The image's Python and Playwright's Node carry the fixes Grype reported, 2026-10-31

The image scan had ten open alerts with a fix, all in two binaries.

- **Python 3.14.8 → 3.14.10.** The base image moves to the
  `python:3.14-slim-bookworm` digest that carries 3.14.10, which fixes
  CVE-2026-115557 (critical: the `ssl` module's denylist of compromised
  certificates) and CVE-2026-114583 (medium), and CVE-2026-87910, accepted
  until now. The bundled pip is 26.2.2.
- **Node 24.21.0 → 24.22.1.** Playwright's Python package ships its own Node
  for the driver; `playwright` 1.64.1 brings 24.22.1, which fixes the other
  eight (CVE-2026-111497 critical, a Brotli decoder overflow; CVE-2026-105482,
  CVE-2026-105483 and CVE-2026-106069 high; four medium or low). Only that pin
  moves in `requirements.lock.txt`; `make lock` re-hashed it from PyPI. The
  image's Chromium follows the package: 153.0.8010.12 → 156.0.8078.4.
- **Known limitation of that Playwright.** Its driver was built a few minutes
  before the fix for microsoft/playwright#43242: from Chromium 155, a
  credentialed, preflighted cross-origin request that is redirected is aborted
  when a route is registered, and URL capture always registers one. With
  JavaScript enabled, a page whose content comes from such a request can come
  back empty. A capture without JavaScript, the default, sends no such request.
  The next `playwright` release that ships the fixed driver removes it.
- **The accepted ones were reviewed again for 3.14.10.** CVE-2025-15367
  (`poplib`, never imported) and CVE-2026-12345
  (`tempfile.TemporaryDirectory`, which needs write access to the container's
  `/tmp` or model cache) are fixed in 3.15 only and stay out of reach:
  `.grype.yaml` now names 3.14.10, and SECURITY.md gives the new reason. The
  CVE-2026-87910 rule and row are gone.

#### An imported report's HTML and SVG source loads nothing from the network, 2026-10-30

`GET /api/jobs/{id}/source` now sends `Content-Security-Policy: default-src
'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; base-uri
'none'; form-action 'none'` for the html, xhtml, svg and xml types. The source is
shown in a sandboxed frame. The sandbox stops scripts but not image, style or
font requests: a tracking pixel in an imported page would report the analyst's
address to its author, and on an air-gapped host those requests would hang. PDFs
get no policy. The Markdown preview shows an image only when it is a
`data:image/` URI; any other image shows as "external image not loaded".

## [0.2.0] - 2026-10-29

CTIParsor 0.2.0 adds enrich mode and fixes much of what 0.1.0 shipped. An
analyst can now give a report together with a STIX 2.1 bundle that already
describes it (an OpenCTI or MISP export, or an earlier CTIParsor bundle) and get
one bundle back: the objects as received, plus what the report adds, attached to
their ids (ADR-0090). It was measured on 7 real reports and on OpenCTI- and
MISP-shaped fixtures, and imported into OpenCTI with nothing refused and no
baseline object duplicated; no live export was used. A run can select an ATT&CK
release, and a v20.0 track ships beside the default 19.2 (ADR-0087). Entity
precision improves: a CyNER threat actor or a spaCy place must look like a name
(ADR-0088), and a name typed several ways no longer lands on the wrong object
(ADR-0091, ADR-0092). Graph completion, IoC associations, the `targets` product
and pinned rules no longer build a relationship the analyst rejected or held
(ADR-0013). A code audit fixed 51 defects across the worker, the API, every
stage, the detection parsers and the frontend. Security: a YARA rule's `include`
no longer reads a file on the server, the web capture no longer takes
100.64.0.0/10 for a public range, a DOCX zip bomb is refused, and request bodies
are bounded as they arrive (uploads to their limit, every other body to 1 MB).

Upgrading from 0.1.0: back up the database first. At its first start the API or
a worker, whichever starts first, applies two migrations (docs/upgrading.md),
v0012 (the build record of a finalize, ADR-0086) and v0013 (enrich
mode); both only add columns and a table, and once they ran a 0.1.0 image
refuses the database (ADR-0077). Enrich mode is on by default;
`STIX_ENRICHMENT_ENABLED=false` turns it off. Rebuild the detection-rule index
once (`scripts/build_detection_index.py`) so the corrected Suricata and Sigma
parsing reaches it. A request body over 1 MB now gets a 413, except on the
routes that take a report or a STIX bundle and on the detection export, which
have budgets of their own. The known limits of 0.1.0 stand: there is no
authentication, a bundle is a draft for an analyst, and before 1.0 a minor
version may change the API, the bundle output or the configuration.

### Added

#### Enriching an existing STIX 2.1 bundle, lot 7: measured, checked in OpenCTI, and on by default (ADR-0090 accepted), 2026-10-25

An analyst can give CTIParsor a report and a STIX 2.1 bundle that already
describes it (an OpenCTI or MISP export, or an earlier CTIParsor bundle), and get
one bundle: the analyst's objects as received, plus what the report adds, attached
to their ids. The review shows what the bundle already holds and what is new.
**ADR-0090 is Accepted, and the feature is on by default**;
`STIX_ENRICHMENT_ENABLED=false` turns it off.

- **Measurements** (ADR-0090 A2 and A3; `scripts/baseline_ablation.py` and
  `scripts/baseline_round_trip.py`, read only, 7 real reports). Round trip: 0
  duplicate rows, 596 rows matched, 21 `new` (19 locations the bundle never held,
  2 ambiguous ledger keys). Object level: 6 of 7 enriched bundles pass Stage 5;
  the 7th has a `url` that Stage 4 builds invalid, a defect that predates the
  feature (its stored bundle already had it). 11 objects duplicate a baseline
  object by name: the CTIParsor author identity in each job, and two
  attack-patterns in two jobs. Ablation: 30 % of the 601 candidate entries removed
  (179), 175 recovered as `new` (97.8 %), 196 `new` rows, 0 duplicates (0.0 %,
  target at most 1 %). External control, the OpenCTI- and MISP-shaped fixtures
  over 5 seeds: 5 of 5 recovered each, 0 duplicates (one removed entry per seed:
  a small sample).
- **OpenCTI** (A4; `scripts/opencti_import_check.py`, `docker/opencti-test/`):
  OpenCTI 7.260930.0, 12 of 12 expectations hold. Nothing refused; one Report under
  the baseline's id, holding its references and the additions; no baseline object
  duplicated; a user whose maximum confidence is below the Report's adds nothing,
  with no error; a rejected object stays referenced by the Report.
- **Rejection and real-shaped baselines** (A5, A6): rejection checked end to end
  (`tests/test_baseline_e2e.py`) and in the browser. The repository's OpenCTI-shaped
  and MISP-shaped fixtures, and its YARA, Sigma and Suricata rules, go through
  Stage 5 and OpenCTI (MISP-shaped: audit 16/16, OpenCTI import 10/10). The
  fixtures stand for real exports; no live export was used.
- **Matcher fixes** (`pipeline/baseline_stix.py`): a file row with no hash
  matches through its name when one baseline entry carries that name, and that
  entry holds a file object (Stage 3r); a name-only Indicator joins the observable
  its `based-on` names when exactly one such observable is named; a name-only
  file merges onto the one baseline file of its name (Stage 4); a name-only
  `[file:name = …]` Indicator becomes the kept Indicator of that file's entry.
  Stage 4 also merges a course of action and a detection-rule Indicator with a
  kept baseline object of the same content (two such objects: no merge). Before
  the first three the same runs gave 35 duplicates on the ablation and 45 on the
  round trip, all `file`; the course-of-action and rule duplicates were found by
  the round trip (119 and 6) and are merged now.
- **File names, decision reversed**: a file known by its name alone merges into
  the baseline's file when exactly one baseline file carries that name. With two
  carriers nothing merges and the row stays `new`; a name carried only by a
  name-only Indicator, with no file object, matches nothing. The A4 run had held a second
  `svchost_update.dll` beside the baseline's, and the review badge and the bundle
  disagreed. A file with a hash of its own is never merged on its name.
- **Audit**: `scripts/audit_bundle_invariants.py` no longer flags an Indicator whose
  `pattern_type` is a detection-rule type (yara, sigma, suricata, snort, pcre) as
  a malformed STIX pattern. Such rules ship since ADR-0067 and ADR-0070.
- **Flag**: `STIX_ENRICHMENT_ENABLED` defaults to `true` (`.env.example`,
  `docs/configuration.md`).
- **Scripts and stack**: `scripts/baseline_ablation.py` and
  `scripts/baseline_round_trip.py` (both read only, no LLM);
  `scripts/opencti_import_check.py` (runs with pycti in its own venv, never a
  project requirement, and creates a role, a group, a user and an unlimited token
  it never revokes: a throwaway instance only); `docker/opencti-test/compose.yaml`
  and its `.env.example` (every secret is required, RabbitMQ pinned to
  `4.3.7-management`). How to run them again: `TESTING.md`, "Measuring baseline
  reconciliation and the OpenCTI import".
- **Tests**: `tests/test_baseline_ablation.py` (25), `tests/test_baseline_round_trip.py`
  (8) and `tests/test_audit_bundle_patterns.py` (2) are new; `test_baseline_stix.py`
  (452), `test_baseline_reconcile.py` (31) and `test_baseline_merge.py` (30)
  gain cases.
- **Docs**: ADR-0090 (Accepted, the figures, the file-name decision, the OpenCTI
  findings), `docs/stix-output.md` (OpenCTI capabilities, the A4 result, the
  file-name rule), `docs/api.md`, `docs/web-ui.md`, `docs/configuration.md`,
  `TESTING.md`, the ADR index.

#### Enriching an existing STIX 2.1 bundle, lot 6: the graph, the panel, the badge and the drop (ADR-0090), 2026-10-25

On an `enrich` job the Graph page shows what the analyst's bundle supplied and
what CTIParsor added to it. **A full job's graph is as before**, and the feature
stays behind `STIX_ENRICHMENT_ENABLED`, off by default. Still to do: lot 7
(measures, OpenCTI test, activation). Frontend only.

- **Bundle view**: objects from the analyst's bundle get a thin outer ring, and
  the legend counts them: "From your STIX bundle" and "Added by CTIParsor". The
  bundle's relationships are a link kind, "From your STIX bundle".
- **Against your bundle** (enrich jobs, bundle view) opens
  `components/graph/BaselinePanel.tsx`: Added by CTIParsor; Matched to your
  objects (CTIParsor's object, and yours, which ships in its place); Left out of
  your bundle (rejected objects, and objects whose reference left, named; the
  report when it is not re-issued; the intake exclusions, with "and N more"; a
  note that OpenCTI's upsert never removes a reference); Your report, re-issued
  (references added and removed).
- **Imported rows** join their bundle object by its STIX id, so a freshly built
  enrich bundle no longer reads "out of date" and draws no hollow ghosts for
  them. A row rejected after the build is listed as stale.
- **Relationships from the bundle** cannot be deleted on the Graph page: the
  button is disabled with the reason, and a refused delete shows "Not deleted:"
  with the server's reason.
- **Dashboard**: an "Enrich" badge on enrich jobs.
- **Drop**: a report and a STIX bundle dropped together, on the dashboard or in
  the New report modal, open the modal in enrich mode with both. A bundle alone
  keeps the pasted text. The modal names each `.json` it does not use (not a
  STIX bundle, or a second bundle); with the flag off, or the status unreadable,
  it says the bundle was not used. Bundles are recognised from their first
  64 KB and last 4 KB, in UTF-8 or UTF-16 with a byte-order mark.
- **Review**: "Change type" is disabled on imported rows in the hover chip, as on
  the margin card.
- **Types**: `LedgerRemoval.kind` takes `'baseline'`; `LedgerObjectInfo` gains
  `added_refs` and `removed_refs`; `EdgeKind` gains `'baseline'`.
- **Tests**: `components/graph/BaselinePanel.test.tsx` (7), `components/dropFiles.test.ts`
  (12), `pages/Graph.test.tsx` (6) and `components/review/InlineHoverChip.test.tsx`
  (3) are new; `NewReportModal.test.tsx` (31 in the file), `buildBundleGraph.test.ts`
  (22), `provenance.test.ts` (10) and `pages/Dashboard.test.tsx` (7) gain cases.
  The frontend has 27 Vitest files and 285 tests on 2026-10-25.
- **Docs**: `docs/web-ui.md` (enrich mode: graph, panel, badge, drop), `TESTING.md`.

#### Enriching an existing STIX 2.1 bundle, lot 5: the New report modal and the Review screen (ADR-0090), 2026-10-25

The analyst can start an `enrich` job from the New report modal and see on the
Review page what the bundle already holds. **A full job looks as before.** The
mode choice shows only when the server has `STIX_ENRICHMENT_ENABLED` on
(`GET /api/baselines/status`), which stays off by default. Still to do: lot 6
(graph legend and panels, dashboard badge, PDF and JSON dropped together,
delete on imported graph rows) and lot 7 (measures, OpenCTI test, activation).

- **New report modal**: "Full extraction" or "Enrich an existing STIX 2.1
  bundle". In enrich mode a `.json` bundle is dropped or browsed, and
  `POST /api/baselines/inspect` previews it: the objects kept by type, the
  objects outside the report's scope, the dangling references, the excluded
  objects with their reason, the warnings, and a note that the STIX schemas run
  when the job starts. Nothing is stored. A bundle over the size the status
  reports is refused before it is read. A bundle with several reports asks which
  one to enrich (ADR-0090 D4) and is previewed again for that report. Submit
  waits until the bundle is read for its scope.
- **Markings** (D2): the bundle's minimum TLP and PAP are preselected and the
  weaker levels are disabled. Switching back to full mode drops the bundle, and
  a level the bundle set (not one the analyst picked) returns to unset.
- **Job request**: the bundle goes with it, as `baseline_stix` on upload and
  `baseline_bundle` on pasted text or a URL, with `baseline_report_id`.
- **Review screen, enrich job**: the ribbon counts against the bundle (in STIX =
  matched + found in text, STIX only, + New). A filter "Any source · + New · In
  STIX · STIX only" sits in the margin notes and in the relationships rail. A row
  an analyst adds by hand counts as + New. In the margin it combines with the page's
  type filter; in the rail, with the tabs. Cards carry "+ new", "in STIX" or
  "STIX only" badges. Focusing a STIX-only card says it comes from the bundle
  and is not in the report text. A matched relationship whose two ends are
  STIX-only says its ends were matched through the bundle's names, in the
  badge's tooltip. A banner shows when no row is new.
- **Imported rows** can be accepted or rejected. Their type (entities) and verb
  and dates (relationships) are disabled, because the server answers 409 to an
  edit.
- **Types and client**: `PipelineMode`, `EnrichmentStatus`, `EnrichmentView`,
  `BaselineIntake`, `BaselineStatus` and `JobEnrichment` in
  `frontend/src/types/index.ts`; `inspectBaseline`, `fetchBaselineStatus` and
  `fetchBaselineIntake` in `frontend/src/api/client.ts`.
- **Tests**: `NewReportModal.test.tsx` (18), `review/Marginalia.test.tsx` (9) and
  `review/PipelineRibbon.test.tsx` (4) are new; `api/client.test.ts` (18),
  `review/RelationshipRail.test.tsx` (22) and `pages/Review.test.tsx` (16) gain
  ADR-0090 cases. The frontend has 23 Vitest files and 224 tests on 2026-10-25
  (`npm test`).
- **Docs**: `docs/web-ui.md` (enrich mode in the New report modal and on the
  Review page), `TESTING.md` (the frontend counts).

#### Enriching an existing STIX 2.1 bundle, lot 4: the merge into the baseline and the re-issued Report (ADR-0090), 2026-10-25

An `enrich` job now ships the analyst's bundle merged with CTIParsor's. Stage 4
merges the two after Stage 4b. When the baseline has a chosen Report, it is
re-issued under its own id and CTIParsor builds no Report of its own. **A `full`
job is built as before**, and the feature stays behind `STIX_ENRICHMENT_ENABLED`,
default off. The known limit of lot 3 is resolved: a finalize no longer rebuilds
a `baseline_only` entity or an imported relationship as CTIParsor's own object.

- **`merge_baseline`** (`pipeline/baseline_stix.py`) folds Stage 4's objects into
  the baseline. A CTIParsor object that a kept baseline entry matches is replaced
  by the baseline object, and every reference to it is rewritten. A CTIParsor
  object with the same id as a baseline object is that object. A CTIParsor
  relationship that becomes a self-loop, or a duplicate of a baseline
  relationship, is dropped. Baseline objects are never modified: they are written
  back as received (`serialize_bundle`, the parsed JSON, not a stix2 round trip),
  and they keep their own markings and author.
- **Rejection closure**: a baseline object leaves the bundle when all its rows are
  rejected (a pending row keeps it), and so does everything that references it.
  Each one is recorded in the mapping ledger as `removed`, kind `baseline`.
- **`reissue_report`** (ADR-0090 D1, an OpenCTI-style upsert). The chosen Report
  keeps its `id`, `confidence`, `created`, `created_by_ref` and markings. Its
  `object_refs` keep the references to kept objects and gain what CTIParsor adds
  and the document states: its new objects and relationships, and the baseline
  relationships the Report does not list that CTIParsor built too. An ATT&CK or
  composed edge is not stated and is not added. `modified` is the build time, or the Report's
  `modified` + 1 ms when the clock is behind. `external_references` gain
  CTIParsor's `original_document` once. `x_ctiparsor_enrichment` records the
  baseline's `baseline_sha256`, its bundle id, the build time and the counts.
- **Stage 5** validates only what CTIParsor built or re-issued
  (`validation_json`). The baseline objects were validated once at intake
  (lot 2), so a 10 000-object baseline is not checked again at every finalize.
  Lot 1 measured the intake with the JSON schemas at about 47 s for 10 000 objects.
- **Finalize** (`re_run_final_stages`) does not rebuild the baseline's share:
  `baseline_only` entity rows and imported relationship rows (`baseline_in_text`
  and `baseline_only`) are not Stage 4 inputs. A `baseline_in_text` entity row is
  still read, and the merge replaces it by the object it matches.
- **Scope**: every relationship between two in-scope objects is in scope, even
  one the Report does not list. A CTIParsor bundle given back as its own baseline
  therefore round-trips with the same ids.
- **Build record**: `jobs.bundle_build_json` names the baseline's SHA-256
  (`baseline_sha256`) for an `enrich` job, on a run and on a finalize.
- **`apply_baseline_merge`** (`pipeline/bundle_ledger.py`) records the matches
  (`baseline_match`), the dropped relationships and the baseline objects left
  out. It never writes `changes`, which the Graph page reads as a rewrite.
- **Not yet checked on a running OpenCTI**: the upsert and the confidence rule in
  `docs/stix-output.md` rest on the reading of OpenCTI's source in ADR-0090. The
  throwaway-instance import is lot 7.
- **Edge cases**: an id the baseline gives twice ships in the version the intake
  indexed (the latest `modified`), not the last one in the file. A lone surrogate a
  baseline carries as a JSON escape is written back as that escape, so the bundle
  stays UTF-8. A chosen Report whose references all leave is not re-issued (STIX
  wants one reference): a WARNING and the ledger (`baseline_report_empty`) say so;
  with nothing the document states, the bundle has no Report. A kept object the
  re-issued Report lists is not marked `outside_report`.
- **Tests**: `tests/test_baseline_merge.py` (24), `tests/test_stage4_baseline.py`
  (6), `tests/test_baseline_finalize.py` (20), `tests/test_run_baseline.py` (7),
  `tests/test_baseline_e2e.py` (16: the real merge end to end, a round trip, the
  verbatim objects, the upsert and a finalize with a rejection). The five files
  hold 73 tests, collected on 2026-10-25. `tests/test_baseline_stix.py` gains one
  test for the scope and is 448 on the same day.
- **Docs**: `docs/stix-output.md` (Enriched bundle: what ships, the upsert, the
  confidence rule, the rejection), `docs/pipeline.md` (the merge after 4b, Stage 5,
  the finalize).

#### Enriching an existing STIX 2.1 bundle, lot 3: Stage 3r, the baseline reconciliation (ADR-0090), 2026-10-25

An `enrich` job (lot 2) now runs Stage 3r. After the extraction, the run's
entities and relationships are matched against the analyst's bundle, and the
worker stores each row's status. **A `full` job runs as before**, and the
feature stays behind `STIX_ENRICHMENT_ENABLED`, default off. Stage 4 does not
read the baseline yet (lot 4).

- **`reconcile`** (`pipeline/baseline_stix.py`) is pure and runs in four
  passes: the extracted entities (the rows the run writes, the LLM's names and
  TTPs, held TTPs included) by match key; the baseline entries no extraction
  found, searched in the report text as whole words (`baseline_in_text` when
  found, `baseline_only` when not); the extracted relationships, held ones
  included, whose two ends and verb are a baseline relation (`matched`); and the
  baseline relations no extraction found, imported. It returns a
  `Reconciliation`, whose counts go into the stage's outcome.
- **Stage 3r** (`pipeline/orchestrator.py`) follows `3doc` in `STAGES`. In full
  mode it is skipped with the reason `no baseline`. An error fails the run: there
  is no fall back to full mode, and no entity or relationship is written. The
  `baseline_reconciled` hook receives the result before `extraction_ready`.
- **Stored rows** (`api/worker.py`): every entity and relationship row carries
  `enrichment_status` (`new`, `matched`, `baseline_in_text`, `baseline_only`) and
  `baseline_stix_id`. A matched row is accepted at once, with `decision_origin`
  `baseline_stix` and a `decided_at` (ADR-0090 D5). The rows the baseline adds
  are stored accepted, with origin `baseline_stix`; an entity's `source` is
  `baseline_stix`. A full job stores these columns NULL, as before.
- **Learning and grounding**: `load_decisions` (`pipeline/promotion.py`) never
  reads a `baseline_stix` row: an imported one by its source, a matched one by
  its origin, which is not a human origin. The grounding harness
  (`tests/eval_pipeline.py`) reads full jobs only.
- **`load_index`** (`api/baseline_store.py`) returns the validated index of an
  `enrich` job, and `None` for a full job or a job with no baseline row.
- **Known limit, for lot 4**: a Finalize rebuilds the bundle from the rows that
  ship (`re_run_final_stages` reads `accepted` or pending rows), so an accepted
  imported row is read by the rebuild and can reach the rebuilt bundle. The run's
  own Stage 4 does not see it, and no test covers the rebuild with such a row.
- **API**: the `enrichment` counts of an `enrich` job (`GET /api/jobs/{id}`) now
  hold the rows' statuses, which lot 2 left empty.
- **Docs**: `docs/pipeline.md` (Stage 3r and its place in the order),
  `docs/database-schema.md` (the `baseline_stix` origin and source values).
- **Tests**: `tests/test_baseline_reconcile.py` (28), `tests/test_orchestrator_baseline.py`
  (5), `tests/test_baseline_persistence.py` (11) and `tests/test_baseline_exclusions.py`
  (3): 47 collected on 2026-10-25. `tests/test_orchestrator.py` now expects 3r
  in the stage order.

#### Enriching an existing STIX 2.1 bundle, lot 2: storage, the flag and the API (ADR-0090), 2026-10-24

The third of ADR-0090's eight lots lets a job carry a baseline: the three
ingestion routes accept the bundle, check it with lot 1's module, and the job
stores it. **Jobs still run in full mode**: nothing reads the baseline to
extract or ship anything yet (lot 3 wires the pipeline), so no bundle changes.
The one effect on a job is the worker's schema check below, which fails an
`enrich` job whose chosen Report fails the JSON schemas.
The whole feature is behind `STIX_ENRICHMENT_ENABLED`, default off.

- **Migration v0013** (`api/migrations/v0013_stix_baseline.py`): `jobs.pipeline_mode`
  (`full` by default, `enrich` for a job with a baseline); the table
  `job_baselines` (one row per job, deleted with it: `sha256`, `size_bytes`,
  `report_id`, the bundle as received in `bundle_json`, its `index_json`, its
  `intake_json`, `validated`); `enrichment_status` and `baseline_stix_id` on
  `entities` and `relationships`, NULL in full mode. Every addition is nullable
  or defaulted and nothing is backfilled, so a worker of the previous revision
  keeps inserting.
- **`STIX_ENRICHMENT_ENABLED`** (`.env.example`), default `false`, read at each
  request. While it is off, a request that carries a baseline and
  `POST /api/baselines/inspect` answer **400** `STIX enrichment is not enabled on
  this server`; a request without a baseline is unchanged.
- **`GET /api/baselines/status`** returns `enabled`, `max_bytes` and
  `max_objects`. **`POST /api/baselines/inspect`** (multipart `file`, optional
  `report_id`, 10 requests a minute) returns the intake of lot 1 for a bundle
  without creating a job: counts by type, the objects left out and why, the
  reports, `needs_report_choice`, the minimum TLP and PAP. It stores and logs
  nothing and does not run the JSON schemas.
- **The three ingestion routes** take the baseline: `baseline_stix` (a file) and
  `baseline_report_id` on `/api/upload`; `baseline_bundle` (the TEXT of the
  file, since the `sha256` is of the bytes received) and `baseline_report_id`
  on `/api/ingest/text` and `/api/ingest/url`. Order of the checks: the flag
  and a `baseline_report_id` without a baseline (**400**, before a byte of the
  bundle is read), then the cheap checks on the report (pasted text: its
  length; upload: its size, streamed to disk; URL: its validation), then the
  baseline (size, **413** over 20 MB; UTF-8; the intake), **before the
  Playwright capture** for a URL, which can take up to its capture deadline. A
  refused baseline leaves no row, and an upload's report file is removed. An
  empty or blank `baseline_bundle` or `baseline_report_id` is no baseline. The
  job row and its `job_baselines` row are written in one transaction, before
  the worker can start; `job_baselines.job_id` is a foreign key to `jobs` with
  `ON DELETE CASCADE`. The `async` ingest routes run `start_job` off the event
  loop.
- **At most two baselines are read at once** per server process, whichever
  route they come by (a read is CPU and memory, and the four routes have
  independent rate limits): a request waits up to 30 s for a slot, then
  answers **503** `Busy reading another STIX bundle, retry in a moment.`
  Declared in the OpenAPI schema with the 400 and 413, as are the 404 of the
  baseline routes and the 409 of the entity and relationship routes.
- **A job that never runs keeps nothing.** When the queue is full and the job
  is marked failed (503), its `job_baselines` row is deleted with it. An
  upload that fails for any reason before the job is handed over removes the
  report file it wrote. A baseline is read on its own four threads, not in
  asyncio's default executor, which creates the jobs.
- **Choice of the Report (D4)**: with several Reports and no
  `baseline_report_id` the request is a 400 that lists them; an id the bundle
  does not hold is a 400; a bundle with no Report is taken whole.
- **TLP and PAP minimum (D2)**: a `tlp_level` or `pap_level` lower than the
  most restrictive marking the baseline carries is a 400, checked before
  anything is stored or captured. With no `tlp_level` the job gets the more
  restrictive of that minimum and the server's `STIX_TLP` default (AMBER when
  unset), never less than a job without a baseline; with no `pap_level`, the
  baseline's minimum (PAP has no default).
- **WARNING logs (D3)**: one line per object the baseline leaves out
  (`[baseline] job <id>: dropped invalid STIX object <id> (<type>): <reason> —
  <detail>`), written once the job is stored, for the first 200; then one line,
  `… and K more excluded object(s), listed in the job's intake`. The worker's
  step caps its lines the same way. `/inspect` logs none.
- **The JSON schemas run in the worker**, not in the request
  (`api/baseline_store.py`, `validate_in_worker`, called at the start of
  `_run_pipeline`). The request runs the stix2 checks only. Lot 1 measured
  intake at 1.9 s for 10 000 objects without the schemas and about 47 s with
  them (49.0 s with 1 invalid object); a request cannot wait that long. The
  worker re-runs the intake with the schemas, stores the index and the report,
  sets `validated` to 1 and logs one WARNING per object the schemas exclude
  that the request had not. A job already `validated` (a requeue, a lease
  reclaimed, a crash-resume) is not validated again.
- **A `BaselineError` at the worker fails the job** with its message (the chosen
  Report itself fails the schemas, or an `enrich` job holds no baseline); it
  does not fall back to full mode. It is logged as a WARNING with the message,
  without a traceback: the analyst's bundle is at fault, not the code. A `full`
  job is not touched.
- **`GET /api/jobs` and `GET /api/jobs/{id}`** carry `pipeline_mode`; an
  `enrich` job's `GET` adds `enrichment`: the intake, `validated`, and the
  number of entities and relationships by `enrichment_status` (empty until
  lot 3). The entity and relationship rows carry `enrichment_status` and
  `baseline_stix_id`. The bundle is never in these responses, and `excluded`
  lists the first 200 objects left out with `excluded_total` (a bundle can
  exclude thousands); **`GET /api/jobs/{id}/baseline/intake`** returns the
  whole stored intake, 404 for a job with none.
- **`GET /api/jobs/{id}/baseline`** downloads the bundle as received
  (`<job_id>_baseline.json`); 404 for a job with none. Deleting a job, and the
  retention sweep, delete its baseline.
- **Imported rows are decided, not edited.** A row whose `enrichment_status` is
  `baseline_in_text` or `baseline_only` answers **409** to a `PATCH` that
  changes an entity's `entity_type`, `value` or `mitre_id`, or a relationship's
  endpoints, verb or dates (a date counts as soon as it is sent), and to a
  `DELETE` (reject it instead: a deleted row could no longer say whether the
  object leaves the bundle). Accepting and rejecting, one by one or in bulk,
  work as before. `decisions.BASELINE_STIX` (`baseline_stix`) is a new decision
  origin that only the server writes: a client sending it gets a 400.
- **nginx** (`docker/nginx/default.conf`): `client_max_body_size` goes from 50m
  to **72m**, that is 50 MB of report plus a 20 MB baseline in one multipart,
  and a little for the form (72m is because of this feature). `/api/upload`
  accepts a `Content-Length` up to those 70 MB only while the mode is on; the
  report keeps its own 50 MB limit, checked on the bytes read.
- **Hostile text.** The bundle's strings come from outside. A baseline sent as
  text that is not valid UTF-8 (a lone surrogate) or a file that is not UTF-8
  is a 400, not a 500. A lone surrogate in what the intake returns or stores is
  replaced by U+FFFD (a JSON response could not encode it); a NUL stays, stored
  as the escape `\u0000`. In a log line, every character that does not print (a
  line break, a control character) is replaced by U+FFFD, so a bundle cannot
  forge a log line.
- **Docs**: `docs/api.md`, `docs/configuration.md`, `docs/database-schema.md`,
  `docs/architecture.md`.
- **Tests**: `tests/test_baseline_api.py` (66 collected on 2026-10-24) and
  `tests/test_baseline_worker.py` (8), a v0013 test in
  `tests/test_migrations.py`, `pipeline_mode` in `tests/test_jobs_routes.py`.
  `tests/test_api_schema.py` now covers 60 operations in the schema, 56
  exercised (56 and 52 before).

#### Enriching an existing STIX 2.1 bundle, lot 1: the module that reads the baseline (ADR-0090), 2026-10-24

The second of ADR-0090's eight lots adds the module that reads the bundle the
analyst already has (the baseline) and computes the keys the next lots match
on. It is not wired into the pipeline, the API or the UI yet (lots 2 to 5), and
the feature will stay behind `STIX_ENRICHMENT_ENABLED` (lot 2): this lot changes
no output.

- **`pipeline/baseline_stix.py`**, a pure module: no store, no network.
  `intake(raw, *, report_id=None, preview=False, validate=True)` returns
  `(BaselineIndex | None, Intake, parsed bundle)` and raises only
  `BaselineError`, whose message is meant for the analyst. In order:
  - **Limits**: 20 MB, 10 000 objects, 500 000 JSON objects however nested
    (a guard on memory, checked while the JSON is read).
  - **STIX 2.1 only**: a 2.0 bundle or an object without
    `"spec_version": "2.1"` (an observable may omit it) is refused. A
    malformed id is excluded, and so is every version of an id but the one
    modified last.
  - **Scope** (ADR-0090 D4): the chosen Report and what it references,
    transitively. With several Reports and none chosen, `preview=True` answers
    `needs_report_choice` and `preview=False` raises.
  - **Checks**: each object is parsed by stix2, then the bundle goes through
    the JSON schemas **once**; the validator's `<id>: ` prefix attributes each
    error to its object, and each object so named is validated alone to
    confirm it. The validator also reports, under its own id, a dict nested in
    another object, so an object could otherwise get an innocent one excluded
    in its place. When an error is not reproduced by the object it names, or
    names no object, the rest of the bundle is validated again and searched by
    halves, within a budget of three times the bytes searched. A STIX pattern
    of more than 64 KB, 64 nested brackets or 256 `AND`/`OR`/`FOLLOWEDBY`
    reaches no parser (stix2patterns is recursive: on CI, a 4 000-term `OR`
    killed the test process): its Indicator is excluded. A quoted
    detection rule is checked (`check_pattern` for Sigma, Suricata and Snort;
    the compile status for YARA) and one that is refused is excluded.
    An object that takes the id of CTIParsor's own author identity or of one of
    its markings, for something else, is excluded.
  - **Closure**: whatever references an excluded object is excluded in turn,
    whole and never pruned, except the chosen Report.
  - **TLP and PAP**: the minimum over every marking form, that is TLP 1.0 ids,
    CTIParsor's ids (the TLP 2.0 AMBER+STRICT among them), OpenCTI's markings
    that carry a name and no `definition`, granular markings, and a `tlp_2_0`
    extension property. A marking that looks like a level and states none
    earns a warning.
  - **Index**: one entry per observable together with its Indicators and the
    `based-on` between them, one per named SDO, the relations, and the rest
    copied (`passthrough_ids`). It serialises to JSON and refuses another
    `INDEX_VERSION`.
- **Match keys.** `keys_for_row` (a job-store row), `keys_for_object` (a STIX
  object) and `pattern_keys` (the `=` comparisons of a STIX 2.1 pattern, read by
  stix2patterns) reduce all three to one key space by one normalisation, so a
  baseline object and an extracted row meet. A threat-actor and an
  intrusion-set share a family, and so do a malware and a tool; two names meet
  only inside a family. `resolve` and `BaselineIndex.lookup` return the
  candidate, `None`, or `AMBIGUOUS` when several fit and none has the exact
  STIX type; a weak key (a file name) never merges.
- **Measured** on a synthetic bundle of 10 000 objects and 4.4 MB (WSL, on
  `/mnt/c`): intake takes 1.9 s without the schema validation and about 47 s
  with it. The whole bundle is validated once whatever the number of invalid
  objects, plus one small validation per object named: 1 and 10 invalid
  objects took 49.0 and 48.9 s.
- **`validate_bundle(..., quiet=False)`** (`pipeline/stage5_validation.py`):
  `quiet=True` returns the same verdict without printing or logging. The
  default is unchanged, so Stage 5 behaves as before.
- **Fuzz target `baseline_intake`** (`fuzz/fuzz_baseline_intake.py`): intake as
  `/inspect` reads it (preview) and as job creation reads it, the preview
  without the schema validation, and `pattern_keys`. It checks that nothing but
  `BaselineError` escapes, that every exclusion has four string fields, and
  that an index survives `to_json` / `from_json`. Its 14 seeds are in
  `fuzz/corpus/baseline_intake/`. The `Fuzzing` workflow runs it with
  `-max_len=65536`, the other targets keeping 16384: the largest seed is
  16.6 KB, and cut short it would no longer be JSON.
- **Tests**: `tests/test_baseline_stix.py` (447 collected on 2026-10-24),
  including the `quiet` verdict.

#### Enriching an existing STIX 2.1 bundle: ADR-0090 proposed, reference bundles and baseline fixtures, 2026-10-24

ADR-0090 proposes a second mode at report creation: the analyst gives the
report **and** a STIX 2.1 bundle that already describes part of it, and
CTIParsor shows what the bundle has, what is new and what only the bundle
says. It then ships the bundle unchanged plus its additions, the chosen Report
re-issued the way OpenCTI upserts it. Decisions D1–D5 are taken; nothing of the
feature is implemented yet (eight lots, one PR each).

This first lot adds only tests:

- **Stage 4 reference bundles** (`tests/test_stage4_reference.py`). Five
  synthetic scenarios (`tests/fixtures/stage4_reference/`): an APT report
  (with its source file, publication date and CVE data), a policy pin, rules
  quoted in the text, a long-distance edge, a minimal one. They are built
  through `build_bundle` and compared to a frozen canonical form of the bundle
  and its ledger. The canonical form ignores build-time timestamps, the names of the
  ids stix2 draws at random (relationships, the Report, an attack-pattern
  built from a legacy technique row) and object order, none of which means
  anything in a bundle; every other change to the full-mode output fails a
  test. `UPDATE_STAGE4_REFERENCE=1` regenerates the
  references, for a deliberate change that also comes with a
  `BUNDLE_AFFECTING` entry. The canonical form is the same under two
  `PYTHONHASHSEED` values.
- **Baseline fixtures** (`tests/fixtures/baselines/`), checked by
  `tests/test_baseline_fixtures.py`: an OpenCTI 2.1 export shaped after
  OpenCTI's converters (property extensions, a TLP marking with `name` and no
  `definition`), a MISP-style export with indicators only, detection rules (one
  Sigma rule `check_pattern` refuses), invalid objects, a STIX 2.0 bundle, two
  Reports, a Report with a confidence, references to objects outside the bundle.

#### The malware lead, measured once on AnnoCTR test and not adopted (ADR-0089), 2026-10-19

ADR-0088 left malware precision unchanged: three leads each stayed under the
+5-point gate alone. They were registered as one lead (CyNER's malware written
as ordinary language dropped; "Ryuk ransomware" and "hacking group TA505"
reduced to the name; spaCy's PRODUCT label no longer proposing malware),
frozen at `ccb9edf`, and measured once on the AnnoCTR test split against
criteria fixed before the runs (`docs/eval/ner-malware-2026-10.md`).

- **Malware precision doubled**: 0.194 → 0.389, +19.5 points [+14.5, +24.9],
  with three gold entities gained and none lost.
- **Locations lost** 4.2 points of precision and 4.5 of recall. In one report,
  the LLM, given other CyNER names, listed countries where it had listed the
  nationality adjectives AnnoCTR annotates. The lead is therefore not adopted,
  and the pipeline is unchanged.
- **ADR-0088's first test figures** come from the baseline run: threat-actor
  precision 0.259, location 0.505.

New: `scripts/measure_ner_precision.py`, the harness:

- `run`: records what spaCy and CyNER returned, with the commit, settings and
  models, and refuses a run that would measure nothing;
- `status`: lists the documents to run again after a server failure;
- `replay`: re-runs Stage 2 on recorded model outputs;
- `compare` and `gates`: the paired comparison and the registered decision
  rule.

The decision rule is tested in `tests/test_measure_ner_precision.py`.
#### An ATT&CK release is a track a run selects, and a v20.0 track ships (ADR-0087), 2026-10-18

ATT&CK v20.0 came out on 2026-10-13. No shipped file said which release it came
from (the retrieval corpus's manifest read `attack_version: null`), and
`scripts/download_attack.py` without an option now fetches 20.0 from the
mitre/cti master, which would have changed the evaluation's gold mapping while
the pipeline's index stayed on 19.2. The audit of 2026-10-17 asked for a v20
track that does not replace the experimental snapshots.

- **The shipped files are 19.2, except two.** Each was rebuilt from the
  official v19.2 assets and compared. `mitre_index.json`, `attack_revoked.json`,
  the retrieval corpus (17,350 entries) and both embedding sets match
  (`attack_retrieval_embeddings.npy` and `mitre_embeddings_meta.json` byte for
  byte, `mitre_embeddings.npy` to within 2e-7). `gazetteer.json` lacks the 14
  name variants 19.2 added, and
  `attack_relationships.json` lacks 237 pairs of 19.2 and keeps 1 it no longer
  has. The 615 CAPEC entries come from a bundle whose version was not recorded.
  `pipeline/data/attack_manifest.json` records all of it.
- **`ATTACK_RELEASE` selects the track**, per process. Unset (or `19.2`,
  `v19.2`, `default`) is the files of `pipeline/data/`; `20.0` reads
  `pipeline/data/attack/20.0/`. An unknown value raises `UnknownAttackRelease`:
  `run_document` checks it before Stage 1, `build_stix_bundle` before Stage 4
  (a finalize reaches it without `run_document`) and `build_manifest`. There is no
  fallback (ADR-0073's rule for TLP). A `v` is a prefix only before a digit, and
  digits are ASCII.
- **One release per process.** The first `attack_data.current()` that resolves
  fixes the release: `.env` is loaded when `stage3_llm` or `api.db` is imported,
  and a process could otherwise read the default track for Stages 2b and 2c and
  `ATTACK_RELEASE`'s after that. A later call that resolves another version
  raises `UnknownAttackRelease`. The API, the worker and the evaluation's `run`
  commands resolve it when they start, so a typo stops them there.
- **The run manifest records the release.** A new `attack` block (release,
  `requested`, directory, the manifest's and the source bundles' hashes, the
  documented `exceptions`, `built_with`, and `modified_files`: files whose hash no
  longer matches the track's manifest, or that it does not know). `data` hashes
  the files actually loaded.
  `ATTACK_RELEASE` is in the captured environment, and `stage3_settings`
  carries it: the Stage 3 checkpoints that exist are invalidated once.
- **The v20.0 track** is 39.9 MB in nine files: 706 Enterprise, 125 Mobile, 104
  ICS and 615 CAPEC entries in `mitre_index.json`, a retrieval corpus of 17,845
  entries, 20,849 curated pairs, 1,866 gazetteer name variants (1,827 on the
  default track). It differs from the default track by ATT&CK only, but for the default
  track's gazetteer and curated relationships, which predate 19.2: the CAPEC
  entries are carried over, the revoked table and the corpus are Enterprise-only,
  the embedding model is the same. The default does not change; moving it
  asks for ADR-0060's paired comparison on dev.
- **Tools.** `scripts/download_attack.py --release X.Y` downloads the release's
  three bundles from mitre-attack/attack-stix-data and checks each against the
  sha256 GitHub publishes (it refuses an asset without a digest, an unexpected
  URL, a size that differs from the published one and a published digest that
  differs from the track's manifest). Without `--release` it still fetches the mitre/cti master,
  and now says that this may not be the default track's release. `scripts/build_attack_release.py --release X.Y` builds
  a track from those bundles into a neighbouring directory and renames it
  (`--force` to replace one); another `TTP_EMBEDDING_MODEL` than MiniLM gives the
  track an embeddings manifest. `scripts/build_indexes.py` takes `--out-dir` and
  `--capec-index`.
- **Evaluation.** The gold is mapped against one release: a run's own by
  default, `--attack-release` on `prepare`, `score`, `ttp-errors`, `compare`,
  `release-effect` and `retrieval` to name another. `attack-mapping.json` is the
  default track's mapping, `attack-mapping-<X.Y>.json` another's. `compare`
  refuses two runs of different releases unless the option names the mapping.
  A run (`run`, `inhouse-run`) resumes only on the release it began with, and an
  unknown `ATTACK_RELEASE` stops it before any document; `inhouse-score` follows
  the run's release. A run whose manifest lists `modified_files` is scored with
  a warning on stderr and `attack_modified_files` in the report.
  `Catalogue.for_release` finds the release's Enterprise bundle by sha256, never
  by file name. `python -m evaluation attack-diff --old 19.2 --new 20.0` writes
  what changed between two releases (Enterprise 697 → 706 active techniques, none
  revoked, deprecated or renamed; ICS deprecates T0807 and T0853). `release-effect --a --b` (`--old` and
  `--new` default to the releases the runs ran on)
  classes each parent technique on which two runs differ (`new_technique`,
  `new_subtechnique`, `status_changed`, `content_changed`, `unchanged`), with
  ΔTP, ΔFP, ΔFN and a hybrid F1 per class.
- The interface keeps reading `frontend/public/mitre_index.json`, whatever the
  track. (Since 2026-10-19 it reads the selected track's index from the API:
  see "The interface reads the index of the selected ATT&CK track" under
  Changed.)
- **Measured on AnnoCTR dev, at one commit** (docs/eval/attack-v20-2026-10.md).
  - **The reference reproduces exactly.** The 19.2 run, `sel-dev-a19.2-5b98a49`,
    gives the same techniques and the same candidates as the historical
    `sel-dev-revoked-5d1bbe4` on all 16 reports: nothing between the two commits
    moved the TTP outputs on dev.
  - **Retrieval alone is unchanged.** The selector's candidate ceiling stays at
    0.884 and 0.954 on both tracks.
  - **20.0 against 19.2**: F1 0.584 → 0.609, +0.025 [−0.019, +0.076], not
    significant. Precision +0.026, recall +0.023.
  - **The taxonomy effect on ids is nil.** The gold maps the same under both
    releases, and no technique new in v20 reaches a candidate list.
  - **Every difference goes through the new descriptions and procedure
    examples.** About half of the F1 gain (0.011 of 0.025) goes with the one
    selection answer per run that did not parse, which moved from DarkSide (2 → 8 correct) to TA505.
    Without those two reports: +0.014 [−0.026, +0.042], and precision
    +0.041 [−0.015, +0.078].
  - **The default stays 19.2.** ADR-0060's rule is not met.
  - **Re-run on 2026-10-21 at `01aeea6`**, which has the Stage 3f cut-off
    salvage (ADR-0072): no selection answer is cut off, refused or salvaged on
    either track. 20.0 against 19.2: F1 0.609 → 0.612, +0.003
    [−0.028, +0.028], precision −0.001. The earlier gain does not survive, and
    the default stays 19.2 (addendum to docs/eval/attack-v20-2026-10.md).

#### The store audit checks the build's revision; a script measures the revision trigger (ADR-0086), 2026-10-18

`scripts/audit_store_invariants.py` gains `job.bundle_revision` (severity
`error`): no job has a `bundle_review_revision` above its `review_revision`. The
revision only grows and a build stores the one it read, so a bundle ahead of its
job means a revision written by hand, or restored without its rows; every later
finalize of that job would be refused until enough writes overtook it.
`tests/test_audit_store_invariants.py` holds it (3 tests).

`scripts/measure_review_revision_trigger.py` times the same writes under no
trigger, v12's row trigger and a statement trigger with transition tables, in a
throwaway schema. On 5,000 entity rows (PostgreSQL 17.11, median of 5 rounds)
the statement trigger is slower than the row trigger on the run's `executemany`
write: 1.03 s against 0.78 s, and 0.21 s with no trigger. It is faster only
where one statement writes many rows: an `UPDATE` of every row took 0.030 s
against 0.421 s. The row trigger stays and there is no new migration; ADR-0086
has an amendment with the whole table.

### Documentation

#### An enriched bundle can hold the baseline's TLP beside the job's (ADR-0090), 2026-10-29

`docs/stix-output.md` said every bundle holds exactly one TLP
`marking-definition`. That holds for a `full` bundle only. An enriched bundle
also ships the baseline's own marking-definitions, which the objects it keeps
and the re-issued Report still reference (invariant I2), so a TLP:GREEN
baseline in a TLP:AMBER job ships both: GREEN on the baseline's objects, AMBER
on CTIParsor's. The *Sharing markings* row now says so, and that the job's TLP
is at least as restrictive as every TLP a baseline object carries (D2). No code
or bundle changes. `tests/test_baseline_e2e.py` gains the case, on the OpenCTI
fixture with its marking turned to TLP:GREEN.
#### Seven small gaps the documentation audit left, 2026-10-29

- **`make ci`** does not run `reuse lint` nor the migration check from the base
  commit: `TESTING.md` and the `Makefile`'s comment no longer say it runs
  everything the pull-request CI runs, as `CONTRIBUTING.md` already does.
- **ADR-0023**'s header said Phases 3–6 were open; its status review of
  2026-10-03 records Phases 4–6 as implemented by ADR-0072, as the index said.
- **`docs/releasing.md`** no longer speaks of 0.1.0 as not yet released.
- **`docs/docker.md`**: schema migrations run at the first start of the API or
  of a worker, not of the API only.
- **`docs/development.md`**'s project tree gains the modules and data files it
  lacked: `api/migrate.py`, `api/db_identity.py`, `api/baseline_store.py`,
  `api/routes/baselines.py`, `pipeline/gazetteer_policy.py`,
  `pipeline/gazetteer_context.py`, `pipeline/named_entities.py`,
  `pipeline/benign.py`, `gazetteer_context_rules.json`, `warninglists.json`
  and `attack_revoked.json`.
- **`docs/eval/README.md`** gives `hard-docs` and points to the in-house set's
  commands (`preannotate`, `inhouse-run`, `inhouse-score`, `agreement`).
- **`docs/api.md`**: entity and relationship rows carry `held_reason`
  (ADR-0082); a held row is skipped by the bulk and accept-pending routes, and
  an accepting `PATCH` labelled `human_bulk` gets a 409.

#### The diagrams show both workflows, full extraction and enrich mode (ADR-0090), 2026-10-29

The Mermaid diagrams drew only the full extraction: none showed the STIX 2.1
bundle an analyst can give, Stage 3r or the merge.

- **`docs/pipeline.md`** opens its *Stages* section with a flowchart of the two
  workflows: the baseline intake (the preview, `job_baselines`, the worker's
  second intake with the JSON schemas), the stages both share, Stage 3r for an
  enrich job only, then CTIParsor's own Report or the merge into the baseline
  with the chosen Report re-issued, and Stage 5.
- **`README.md`**: the component map gains Baseline Reconciliation
  (`baseline_stix.py`) and the Baseline Store (`baseline_store.py`), joined by
  edges labelled *enrich*; the stage table gains the row for **3r**, which it
  lacked.
- **`docs/architecture.md`**: *The life of a report* marks with `opt` blocks
  what an enrich job adds (the preview, the `job_baselines` row written in the
  `jobs` row's transaction, the second intake, Stage 3r's rows), and the `jobs`
  row is shown inserted as `uploaded`, then queued, as the code does.

All five Mermaid blocks of these files render with mermaid 11.4.1.

#### The reference pages catch up with two weeks of changes, 2026-10-26

Nine read-only audits compared the reference pages with the code merged since
2026-10-11 (#166 to #215), and each finding was checked against the code before
it was written. The CHANGELOG and the ADRs had kept up; the pages they point to
had not always. What the pages now say:

- **Configuration** (`docs/configuration.md`, `.env.example`). Every variable
  added in the period was documented. Seven older ones were not, although the
  page says it lists every setting: `CTIPARSOR_CAPTURE_UNSANDBOXED`,
  `CTIPARSOR_CAPTURE_PROXY`, `CTIPARSOR_UPLOADS_DIR`, `CTIPARSOR_OUTPUT_DIR`,
  `CTIPARSOR_STATE_DIR`, `ENV` and `CTI_GIT_REV`. `CTI_DEV_IMAGE` joins
  `.env.example`, and `LLM_MODEL` joins the variables that have no effect.
- **API and schema** (`docs/api.md`, `docs/database-schema.md`). Every route was
  documented. Added: the rows' `enrichment_status` and `baseline_stix_id`; the
  503 of the two ingest routes when the queue is full, and what it removes; the
  400s of `PUT /api/relationship-policy`; the `queued` and `partial_graph`
  progress events; the JSON 404 of an unknown `/api/` path. In the schema:
  `job_baselines` in the table list, the `baseline_sha256` and `error` forms of
  `bundle_build_json`, how imported rows are written, and which writer the
  `bundle_review_revision` guard applies to.
- **Pipeline** (`docs/pipeline.md`). Stage 2b's ordinary-word policy; one type
  per name and resolution by the verb (ADR-0091, ADR-0092); a new section on
  rejected and held relationships (ADR-0013, amendment of 2026-10-26); Stage 3f's
  cut and ceiling counts; invalid LLM items and the cancelled chunks of an
  aborted Stage 3; the CIRCL stop; every stage that reads the ATT&CK track.
- **STIX output** (`docs/stix-output.md`). A section on the mapping ledger's new
  reasons (`not_a_uri`, `outranked_type`, `ambiguous_name`, the IoC-association
  reasons, `refused`), what the baseline intake leaves out, the enrich-mode
  ledger entries, and the YARA `include` rule. Corrected: the markings, the
  author and `x_synthesis_stats` are on what CTIParsor builds, not on baseline
  objects; a CTIParsor Report is built when the chosen Report is rejected;
  attack-pattern ids are computed except for hand-annotated techniques; a quoted
  rule ships unchecked when its checker is not installed.
- **Interface** (`docs/web-ui.md`). The Coverage page's ATT&CK release and its
  Other column; the New report modal's submit labels and bundle card; the
  Review page's `STIX` chip, hints and ribbon lines.
- **Operations** (`docs/upgrading.md`, `docs/deployment.md`, `docs/docker.md`,
  `SECURITY.md`, `README.md`). Upgrading from v0.1.0: schema versions 12 and 13,
  enrichment on by default, the shipped 20.0 track. The proxy's 72 MB body
  limit; reference bundles and request budgets as a threat surface; the
  baseline fuzzer. Corrected: the nginx config is `docker/nginx/default.conf`;
  only a job whose lease expired is requeued at start; the dev frontend runs on
  node 26.
- **Contributors** (`CONTRIBUTING.md`, `docs/development.md`, `TESTING.md`,
  `docs/eval/README.md`). Four of the five fuzzers are required checks; what
  `make ci` leaves to CI; the gazetteer policy is rebuilt after any edit to its
  document; the new scripts in the tree; an index of the measurement notes.
- **Registers** (`docs/adr/README.md`, ADR headers). The statuses of ADR-0040
  and ADR-0075 agree with their files; the index gives the latest amendments of
  ADR-0049 and ADR-0082; ADR-0058, 0065, 0069, 0072, 0088 and 0091 gain their
  `Amended by` line, ADR-0086's `Amends` gains ADR-0084, and ADR-0021 and
  ADR-0061 no longer call ADR-0091 proposed.

`docs/releasing.md` said, as the entry of 2026-10-24 below does, that the
release's four files pass `sha256sum -c SHA256SUMS`; `SHA256SUMS` lists the
archive and the SBOM. Comments in `scripts/check_migration_from.py` and
`.github/workflows/ci.yml` no longer say there are no release tags.

Left as found: `docs/gazetteer-ordinary-words.md` still says "not implemented",
because its SHA-256 is the policy version every run records; and
`PIPELINE_DISABLED_STAGES=3r` is accepted and then ignored, which is code.

#### The pages that said no release existed describe v0.1.0 (ADR-0085), 2026-10-24

`SECURITY.md`, `docs/docker.md`, `docs/releasing.md`,
`docs/openssf-best-practices.md` and ADR-0085 still said, as of 2026-10-17,
that no release had been published. They now give what was read back on
2026-10-23 and 2026-10-24, read-only, through the API, `gh attestation verify`,
the registry and Scorecard:

- **The Release.** "CTIParsor 0.1.0", published on 2026-10-17 and marked Latest,
  from the annotated tag `v0.1.0` on 4bdfa8f. Its four files pass
  `sha256sum -c SHA256SUMS`, and the pinned verify commands of its notes pass.
  `0.1.0`, `0.1` and `sha-4bdfa8f…` name one image digest.
- **The OpenSSF criteria** `version_unique`, `version_semver`, `version_tags`
  and `release_notes` are Met, with the Release, the tag and the notes as
  evidence. The answers are not entered on bestpractices.dev yet (new action
  item 6 of ADR-0085).
- **Release immutability is on**, but it was turned on after v0.1.0 was
  published: v0.1.0 is not immutable. ADR-0085's action item 3 is done, item 4
  too.
- **No tag ruleset exists.** The only ruleset targets the branch, so item 2
  stays open.
- **Scorecard's Signed-Releases check scores 10**, from the
  `ctiparsor-0.1.0.intoto.jsonl` asset.

`SECURITY.md`'s *Supported versions* no longer says `main` is the only supported
version.

#### A Stage 3f prompt that asks for the answer once, measured on AnnoCTR dev and not adopted (ADR-0072), 2026-10-24

One sentence was added to the selection prompt and measured: "Write that
object once, then stop: nothing goes after its closing brace." It restates the
"write the answer once" of the prompt rejected on 2026-10-20, without that
prompt's decide-first step or 25-word `reason`. On AnnoCTR dev at `7867cd3`, against a baseline
at the same commit that reproduces the earlier reference on 16 of 16 reports:

- **Rules 1 and 2 of ADR-0060 broken.** Technique F1 fell from 0.609 to
  0.587 (−0.022) and precision from 0.571 to 0.515 (−0.057).
- **It did not do its job either.** Answers restarted after a complete
  answer went from 3 to 4, and 3 answers reached the 4,096 ceiling, against
  none with the shipped prompt.
- **The prompt is unchanged.** The train stress test was not run, as fixed
  before the runs.

The model also chose more (272 choices against 239, 21 parent-and-sub-technique
pairs against 9), as with the earlier prompt, though `reason` was left alone.

Two findings concern code already merged; neither is changed here:

- A selection answer written as a bare list and cut at the ceiling keeps none
  of its complete choices: the salvage reads only `{"selected": [...]}`.
- A genuine train answer closes at 4,011 tokens, above the 3,167 that set the
  4,096 default.

Detail: `docs/eval/selection-once-2026-10.md`.

#### CONTRIBUTING.md points to the versioned migrations, 2026-10-18

Two passages still described a schema change as an addition to
`_JOB_STORE_DDL_POSTGRES` or `_RULE_STORE_DDL_POSTGRES`. They now point to a new
`api/migrations/vNNNN_<name>.py` (ADR-0077) and to
`docs/development.md#database-migrations`, and say the two constants are only
the history kept for the SQLite import scripts.

### Changed

#### The interface reads the index of the selected ATT&CK track (ADR-0087, amended), 2026-10-19

The Coverage page took technique names and tactics from
`frontend/public/mitre_index.json`, whatever `ATTACK_RELEASE` said. That file was
not one of a track's. It came with the initial commit and no script writes it.
It had the default track's 1,533 techniques, but 39 tactics instead of 41: the
two missing are mobile, `TA0038` Network Effects and `TA0039` Remote Service
Effects. It also spelled the domains `enterprise`, `mobile` and `ics`, had no
technique `shortname`, and cut descriptions at 161 characters.

- **`GET /api/attack/index`** serves the `mitre_index.json` of the track the API
  runs, unmodified, with the release in `X-Attack-Release`. The ETag is the
  file's sha256 and `Cache-Control` is `no-cache`, so a reload gets a 304 while
  the file is unchanged. After a restart on another track, the browser gets the
  new index, never the cached one. A track without the file answers 404, not
  with the default track's file.
- **The Coverage page and `useMitreSearch` read it** through one query
  (`useAttackIndex`). The page shows the release (`ATT&CK 20.0`) next to the
  report's name. On 20.0 the search finds `T1698` Indirect Prompt Injection.
  `useMitreSearch` still has no caller: nothing has imported it since the initial
  commit.
- **The static file is removed**, along with its entries in `REUSE.toml` and
  `THIRD_PARTY_NOTICES.md`. The index weighs about 750 KB instead of 440 KB
  (749,660 bytes on 19.2, 758,174 on 20.0). A browser downloads it once per
  index; later loads get a 304.
- **The column check covers every track.**
  `test_every_enterprise_tactic_in_the_index_has_a_column` reads the index of
  each track `attack_data.available()` lists, not only the one the process
  selects. The page's columns moved to `frontend/src/components/coverage/tactics.ts`,
  and `tactics.test.ts` holds them to the same rule. Both tracks have the same
  fifteen enterprise tactics, so no column changes.
- **ADR-0087's Consequences said the API's ATT&CK search follows the track.** No
  route calls `mitre_db.search`. The amendment corrects that sentence, and
  `docs/configuration.md` no longer repeats it.

#### A CyNER threat actor and a spaCy place must look like a name (ADR-0088), 2026-10-18

The audit of 2026-10-17 named entity precision as the main quality defect of the
shipped bundle. On AnnoCTR dev, CyNER gave 87 of the 97 threat-actor false
positives ("cybercriminals", "underground forums", "Chinese threat actors",
"Iran"), and spaCy's `GPE` label gave most of the location ones ("C&C", "XSS",
"GitHub"). It also returned "the United States" with its article, which Stage
4's ISO country table does not know. Two filters in the new
`pipeline/ner_precision.py` now run in Stages 2d and 2:

- **CyNER `Threat_group` only.** A fragment is dropped when it has no capital
  letter and no digit in a report written with capitals, when it is a country
  ("United States", "Hong Kong"), or when every word of 3 or more letters is a
  category word, a software name, a nationality or a country. The words are
  ADR-0050's 141 plus 178 read in the AnnoCTR train false positives, Stage 2's
  93 software names (with six added), 21 nationality words and the countries of
  Stage 4's table. Words that form real names (agent, crew, circles, miner) stay
  out; "Agent", "Crew" and "Miner" alone are dropped. The capital-letter test is
  skipped for a text with fewer than 0.5% capital letters. Malware is untouched.
- **spaCy `GPE` → location.** The value is put on one line, a leading "the" and
  a trailing apostrophe are dropped ("the United States" is now "United
  States"), and it is kept only if it can be a place name: a country or a known
  abbreviation, or letters (accented ones too), spaces, periods, hyphens and
  apostrophes, with a capital first letter, not an acronym of five capitals or
  fewer (XSS, SCADA), not camel case (GitHub, DocuSign; McLean is kept), not
  made only of category or software words (Payload, Linux). Two-letter values
  stay dropped, "the US" included.

Both filters run before the case-insensitive dedup, so a capitalised spelling
outlives a lowercase one. They are on by default. `NER_PRECISION_FILTERS=false`
restores the previous output exactly: replayed on recorded model outputs, Stage
2 gives the same entities on 70 of 70 train and 16 of 16 dev documents. Stages 2
and 2d record "precision filters on (ADR-0088)" in the stage report, and
`NER_PRECISION_FILTERS` joins the captured environment of the run config (it
appears only when set). The CLI's stage table (`main.py`) now prints a stage's
note and its counts together; it printed the note instead of the counts.

Measured on AnnoCTR dev, strict, in a real run with the LLM against a baseline of
the same commit (10,000-resample paired bootstrap; criteria fixed before any dev
figure; test split not read). Threat actors: precision 0.134 → 0.326 (+19.2
points, 95% interval [+11.4, +30.9]), recall 0.938 unchanged, 15 TP / 97 FP →
15 / 31, F1 0.234 → 0.484. Locations: precision 0.406 → 0.526 (+12.0 [+5.1,
+18.9]), recall 0.402 → 0.412 (one gold entity gained, none lost), 39 / 57 →
40 / 36, F1 0.404 → 0.462. Malware and identity are unchanged; tool precision
+1.1. On train (no LLM): threat actors 0.132 → 0.320 with none of 63 true
positives lost, locations 0.440 → 0.602 with 1 of 143 lost ("The United States",
annotated with a capital "The").

Not adopted, each under the +5-point gate on its own and losing nothing on dev:
the same rule for CyNER's malware (+2.6 points), reducing "Ryuk ransomware" or
"hacking group TA505" to the name and splitting on brackets (+1.2 actors, +3.0
malware), and dropping spaCy's PRODUCT → malware (+3.5). With all four leads in
place malware precision rose by 13.2 points offline, but that was read after the
measurement: it would have to be registered as one lead and measured on data this
study has not read. Malware precision stays 0.205. Known losses: an actor
written only in lowercase in a report written with capitals, "Iranian Cyber
Army", "Pakistan Cyber Army"; vendor names that look like towns remain places.

The bundle gets fewer Threat Actor objects named after ordinary language, and
Locations such as "United States" that Stage 4 now finds in its ISO table. A
follow-up commit lists this change in `BUNDLE_AFFECTING` with the `extraction`
scope (ADR-0086). Measurement:
[docs/eval/ner-precision-2026-10.md](docs/eval/ner-precision-2026-10.md).
ADR-0050 gets a dated amendment.

#### A freshness entry names its scope: a finalize clears a Stage 4/5 fix, only a new run clears an earlier one (ADR-0086), 2026-10-17

Each `BUNDLE_AFFECTING` entry (`pipeline/bundle_revisions.py`) gains a fourth
field. `mapping`: the fix changes Stages 4 and 5 only, and is judged on the
revision that built the stored bundle, so a finalize at a revision that has it
clears it. `extraction`: the fix changes Stages 1 to 3, maybe 4 too, and is
judged on the run's revision and the build's; a finalize rereads the rows a run
wrote and cannot add what the run never extracted, so only a new run clears it.
`eaee534` (the self-edge guard) is `mapping`; `3a25f45` (ADR-0063's dates) is
`extraction`.

`stale_entries(rev, repo_root, *, build_rev=None)` and `audit_staleness` take
and return the build's revision (`build_rev`); `unknown` is true only when
neither revision is known. `scripts/audit_bundle_invariants.py` prints the
run's and the build's revisions when they differ, and the remedy for each scope: `POST /api/jobs/{id}/finalize`
for a `mapping` fix, a new run for an `extraction` fix. `CONTRIBUTING.md`
carries the rule for choosing the scope: when in doubt, `extraction`. ADR-0035
gets a dated amendment.

### Fixed

#### The capture proxy starts without warnings it could have turned into an outage, 2026-10-26

`docker/squid/squid.conf` listed `::ffff:0:0/96` in `blocked_dst`. Squid stores
every IPv4 address as an IPv4-mapped IPv6 one, so to Squid that range is
`0.0.0.0/0`. Listed last, it was dropped with six "'240.0.0.0/4' is a subnetwork
of '0.0.0.0/0'" warnings at each start. Moved to the top of the list, it drops
every IPv4 line instead and blocks every IPv4 site (measured on the pinned
image). The line is gone. A mapped destination is still refused through the
IPv4 lines: `[::ffff:127.0.0.1]` and `[::ffff:10.0.0.1]` answer 403. The config
also sets `pinger_enable off`: under `cap_drop: [ALL]` the ICMP pinger had no
raw socket and logged `FATAL: Unable to open any ICMP sockets` at every start.
What the proxy lets through is unchanged.

#### The capture proxy no longer reports `unhealthy` while it works, 2026-10-27

`capture-proxy`'s health check ran `echo > /dev/tcp/127.0.0.1/3128` as
`CMD-SHELL`, that is through `/bin/sh`, which is dash in the Squid image. Dash
has no `/dev/tcp`, so the check exited 2 ("Directory nonexistent") on every run
since the proxy was added (2026-09-19), and `docker ps` showed the proxy
`unhealthy` while it served requests. The check now runs the same line through
`bash`: healthy at the first check, and it still fails against a closed port.
Nothing waited on that status (`app` depends on the proxy with
`service_started`).

#### Stages 1 and 3r can no longer be "disabled" to no effect, 2026-10-26

`PIPELINE_DISABLED_STAGES`, the CLI's `--disable-stage` and `RunOptions(disabled=…)`
accepted every known stage id, but Stage 1 (ingestion) and Stage 3r (baseline
reconciliation) never read the switch: `PIPELINE_DISABLED_STAGES=3r` was taken
without an error and both stages still ran. The two ids are now refused with a
message that says why: Stage 1 makes the text every stage reads, and Stage 4
merges an enrich job's baseline through Stage 3r's matches (ADR-0090). A worker
or CLI whose setting names one fails the run, as an unknown id already did.
`--require-stage` still accepts both. Bundles are unchanged.

#### A name two lists share no longer puts a claim on the wrong object (ADR-0091), 2026-10-26

Stage 4 kept one object per lower-cased name, so a name in two of the LLM's
lists (or in a list and a technique) kept the last object written, and every
relationship that named it hung on that object. With `Carbanak` as threat actor
and malware, the `targets` edge left the malware and none left the actor. With
`Mimikatz` as malware and tool, "Mimikatz uses OS Credential Dumping" resolved
on the Tool, and `tool uses attack-pattern` shipped as `related-to`.

`_NameIndex` now keeps one object per name and STIX type. Each end of a row
resolves to the type its verb expects. When several pairs fit, or none, the row
is dropped with the ledger reason `ambiguous_name` and the ids of the candidates,
which the Graph page shows. The `targets` product, raw entities, raw techniques
(no longer "merged" into a tool of the same name), IoC associations and
embedded-rule titles read the type they mean. Measured on 7 real reports
(150 rows): 10 names carry two or three types and touch 75 rows; 55 rows change
(51 shipped rows now dropped, 3 dropped rows change reason, 1 row now ships with
its verb); relationship SROs 1,390 → 1,361; 118 `targets` edges move from a
malware to the actor of the same name; object counts unchanged. The cost is
recall on reports whose detectors type one name two ways. It lands with ADR-0092,
which chooses one type per name by source rank before Stage 4.

#### A name typed several ways keeps the type of its best-ranked source (ADR-0092), 2026-10-26

Stage 2 already kept, for a name two detectors typed differently, the type of
the better-ranked one (ADR-0055). The LLM's names, its campaign name and the
analyst's rows come later, so a name could still reach Stage 4 under several
types, and ADR-0091 dropped its rows as `ambiguous_name`. The same ranking,
extended, is now applied where the named lists are built, on a run, a finalize
and `scripts/baseline_round_trip.py`: the analyst (a row added in review, a row
accepted on its own, a name the baseline holds under that type, whatever found
it), then the IoC regexes and the gazetteer, then
the LLM, then CyNER and GLiNER, then spaCy and the alias list. A campaign ranks
last unless the analyst gave it: the LLM's `campaign_name` reused a malware's or
an actor's name in all three cases measured. Equal ranks all stay, and ADR-0091
resolves each row by its verb. Each type left out is recorded in the ledger as
`dropped / outranked_type`, which the Graph page explains. Measured on the 7
real reports: of the 54 rows ADR-0091 drops, 13 ship again on main's object
types, 3 go back to main's `benign_observable`, and 38 stay dropped (37 are
CyNER typing one name as both malware and threat actor). Four Campaign objects
named like a malware or an actor leave their bundles. This reverses in practice
the audit's "A campaign named like a malware" fix below (Stage 4 still builds
such a Campaign, but it rarely reaches Stage 4 now); unlike before the audit, the
drop is recorded, and the analyst's accept of the campaign row brings the
Campaign back. Stage 4 is not changed.

#### IoC associations no longer build a rejected or held relationship (ADR-0013, amended), 2026-10-26

Stage 3 links IoCs to malware families in its JSON (`ioc_associations`), and
Stage 4 builds each IoC's Indicator `indicates` that malware from the link. No
review row stands for a link, and finalize reads them unfiltered: a rejected
"185.220.101.5 indicates ZetaLoader" row, which lands on that IP's Indicator,
came back from its association, and a held one shipped before anyone decided
it.

Each association now skips the edge a refused row names, with the same rules as
the targets product and pinned rules (entry below). The rows that do not ship
are resolved through each observable's Indicator, and the associations build
those Indicators: so each association, once its Indicator is in place, resolves
the refused rows that name its IoC. The Indicator and its `based-on` still ship:
the analyst refused the link, not the IoC. The mapping ledger lists the skipped
edge under `refused` with origin `ioc_association`, the IoC and the malware. A
build with no rejection is unchanged. The `BUNDLE_AFFECTING` entry follows in a
separate commit (scope `mapping`).

#### The targets product and pinned rules no longer build a rejected or held relationship (ADR-0013, amended), 2026-10-26

Stage 4 builds an edge from every threat actor to every country and sector the
LLM lists as targeted, and a pinned policy rule builds one for every pair of
its two types. Neither has a review row, and neither looked at the rows an
analyst rejected: the product filtered rejected locations and sectors, not
rejected relationships, so a rejected "APT29 targets France" came back from the
LLM's lists, and a pinned rule could build a rejected row's edge too. A claim
held for review (ADR-0082) shipped the same way before anyone decided it.

Both now skip the triples graph completion skips (entry below): Stage 4
resolves the rows that do not ship once, before the product, and the product,
the pin pass and Stage 4b read the same set, with graph completion on or off.
A country or sector named only by the LLM's list is found too, and a triple an
accepted row also names is not refused (the job store can hold both). A refused
pinned pair takes no `max_pinned_edges` budget. The mapping ledger lists each one
under `refused` with the origin that would have built it (`targeted_location`,
`policy_pin`), and every `refused` entry now carries that `origin`, the graph
completion ones included. A build with no rejection is unchanged. IoC
associations (`indicator indicates malware` from the LLM's JSON) are covered by
the entry above. The `BUNDLE_AFFECTING` entry follows in a separate commit
(scope `mapping`).

#### Graph completion no longer adds back a rejected or held relationship (ADR-0013, amended), 2026-10-26

Finalize gave Stage 4 only the relationships that ship, and Stage 4b skipped a
triple only when it was already in the bundle. A relationship the analyst had
rejected came back: two accepted edges "A uses B" and "B uses C" composed
"A uses C" (`transitive:uses+uses`), and ATT&CK reference grounding re-added a
rejected edge MITRE also states. A claim held for review (ADR-0082) shipped the
same way before anyone decided it. Both engines are on by default.

The maintainer decided that a rejection says the relationship is false for this
report, and that a held claim waits for its analyst. Finalize now also reads the
rows that do not ship (`decisions.WITHHELD`), Stage 4 resolves them as it
resolves the rows that ship, and no engine adds their triples back: not the
transitive step, not reference grounding, not long distance (which may not
turn a rejected `related-to` around either). A pipeline run
refuses Stage 3d's held claims the same way. The mapping ledger lists each
refused edge under `refused`, with the rule it would have carried and the
reason (`rejected_by_analyst`, `held_for_review`); a build with no rejection
keeps its ledger unchanged. Other edges Stage 4 builds with no review row (the
targeted-location product, pinned edges) are covered by the entry above. The
`BUNDLE_AFFECTING` entry follows in a separate commit (scope `mapping`).

#### A code audit's fixes: a web-capture range, a DOCX zip bomb, doubled rows after a requeue, lost detection rules, 2026-10-26

A code audit read the repository by zone (worker and API, Stage 1 to 4, the
ADR-0090 enrichment, the detection parsers, the frontend). Each finding was
read again in the code before it was fixed, and each fix has a test. The audit's
other findings are not fixed here.

**Security**

- **Web capture, carrier-grade NAT**: `_ip_is_public` (`pipeline/web_capture.py`)
  took 100.64.0.0/10 (RFC 6598) for a public range. `ipaddress` counts it as
  neither private nor global, and Alibaba Cloud's metadata endpoint,
  100.100.100.200, sits in it. The compose deployment's Squid filter already
  refused the range (`docker/squid/squid.conf`), so a deployment without that
  proxy was the exposed one. The range is refused now, and
  `http://100.64.0.1/` and `http://100.100.100.200/` are in the test.
- **DOCX zip bomb**: `_read_docx` and the creation-date reader opened any
  `.docx` and inflated it whole. Both now add up the members' declared
  uncompressed sizes first, and refuse the file with a `ValueError` above
  512 MiB (`_MAX_DOCX_UNCOMPRESSED_BYTES`).

**Worker and API**

- **A requeued job doubled its rows**: a job put back in the queue after
  Stage 3 (lease expired, worker drained) runs again from Stage 1, and
  `_save_entities` inserted its entities and relationships a second time under
  new ids. It now deletes the job's rows and inserts the new ones in one
  transaction. The write used to run in autocommit, behind a `commit()` that
  did nothing, so a failure could leave it half done.
- **`PATCH /api/jobs/{id}` took `processing` and `uploaded`**: a job set to
  `processing` with an old heartbeat was requeued, and ran the whole pipeline
  over a report under review. Only `for_review`, `reviewing`, `completed` and
  `failed` are accepted now; any other value is a 400. The client only sends
  `reviewing`.
- **The worker's owner**: `_run_pipeline` read the job's owner from the
  database instead of using the one captured when the subprocess was spawned.
  It is passed as an argument.
- **A job timeout in Stage 3 cancels the chunks still queued**: the timeout was
  raised inside a `with ThreadPoolExecutor` block, whose exit waited for every
  queued chunk to run. The queued chunks are cancelled now; the calls already
  running still finish (at most `llm_parallelism`).
- **The crash message** told the operator to reduce `WORKER_MAX_MEMORY_MB`,
  which nothing reads. It says to lower `WORKER_MAX_CONCURRENT` or raise the
  container's memory limit.
- **A full queue left the file behind**: the 503 left the uploaded file on
  disk. `start_job` removes it; for a URL capture, the PDF archive and its
  metadata go too. The job row stays, `failed`, as before.
- **Pasted text**: `POST /api/ingest/text` answered 500 and left an empty file
  for a text with a lone surrogate, and failed the job at Stage 1 for a NUL
  character. Both are a 400 before anything is written.
- **Unknown ids**: `POST /api/jobs/{id}/entities/accept-pending` on an unknown
  job and `DELETE /api/settings/corpora/{name}` on an unknown corpus answered
  200. Both are a 404.
- **Relationship policy**: a list or an object as a rule's `src`, `tgt` or
  `verb` raised a `TypeError` (500) in `value not in frozenset`. It is a 400
  that names the rule.
- **Malformed `Origin`**: `Origin: http://[` made `urlsplit` raise inside the
  cross-site guard, a 500. It is a 403.
- **Unknown `/api` path**: the SPA fallback answered `index.html` with a 200 for
  `/api/unknown`. A path under `api/` stays a JSON 404.
- **A baseline saved with a byte-order mark**: the stored text keeps the BOM
  (its sha256 matches the file), and `json.loads` refused it when the enrich job
  loaded the baseline, so the job failed. The BOM is dropped when the text is
  read; the stored text and its hash are unchanged.

**Stage 1 and 2**

- **OCR**: one page that Tesseract failed on dropped the whole scan, though
  `_ocr_page` already caught such a failure. A failing page is logged and the
  others are kept.
- **Figures**: an answer with a null `content` raised an `AttributeError`. It
  is an empty answer now, and one cut at `max_tokens` is reported as such
  (`finish_reason=length`); the figure reads as `unread` with that error.
- **Figure edges** were not refanged with the figure's text (Stage 2 caught
  them later). `map_verbatim` applies the refang to each edge's source,
  destination and label.
- **CVE enrichment (Stage 2f)**: a CIRCL timeout, connection error, 5xx or
  unreadable reply was saved in `cve_cache` as an absence, so the CVE was never
  asked again. Only a definite answer is saved (CIRCL's 404, or a reply that
  is not a JSON object). On an outage the report's lookups stop, a warning
  counts the CVEs left, and the next run asks again.
- **Registry keys**: `...\Run. It then...` was read as one key. The key ends at
  a full stop and a blank in its last segment; a vendor name before a backslash
  (`Acme Corp. Ltd\Run`) is kept.
- **Unix paths**: `/tmp/x.sh.` and `/usr/bin/updater,` kept the punctuation
  that follows them. A path that starts with `/` loses trailing `.,:;!?`.
- **TTP candidates (Stage 2c)**: with between 201 and 399 candidate sentences
  the cap's stride was 1, so the first 200 were kept and the end of the
  document was never seen. The cap takes `TTP_MAX_CANDIDATES` (200) sentences
  evenly spaced across the list.
- **GLiNER chunks (Stage 2e)**: a long unbroken token pulled each cut back to
  an early space, one character further on every time (about 70 chunks of a
  few characters on the test text). A cut is not walked back into the first
  quarter of the chunk (400 characters at the default `GLINER_CHUNK_CHARS` of
  1,600), as for CyNER.

**Stage 3**

- **A malformed value lost the whole chunk**: one TTP with `evidence_label`
  `"Observed"` or a null `description` failed validation of the answer, and
  every entity and relationship of the chunk went with it. A TTP's label is
  lower-cased and anything outside observed, reported, assessed, inferred and
  gap becomes `reported`, as for relationships. When validation still fails, the
  list items it points at (or a top-level field of the wrong type, which takes
  its default) are dropped and the answer is validated again, in at most five
  passes; a warning counts what was dropped.
- **Prose before the answer**: a `{}` written in the prose before the real
  object made the result empty. An empty object is skipped.
- **Verification answers (Stage 3d and 3f)**: a `[]` or `[1]` in the prose
  before the real array made the whole call unparseable, so every claim went to
  review. `parse_numbered_claims` goes on to the next array when one holds no
  numbered claim.
- **Dates**: a UTC offset of 24 hours or more (`+25:00`) raised a `ValueError`
  that stopped Stage 3, and a count of days or weeks past the calendar
  (`1000000 days ago`) an `OverflowError`. Both are `unresolved`, with the
  reasons `invalid_date` and `implausible_year`. A span of months or years past
  the calendar (`last 2000 years`) is `unresolved` as well. An analyst entry
  with such an offset is refused, and page metadata with one is no publication
  candidate.
- **Stage 3f proposals**: an ATT&CK-shaped id the index does not hold (`T9999`)
  became a candidate. It must be in the loaded index.
- **Stage 3f, a second copy of an id**: a copy with no valid quote put the id in
  review, and a later copy with a valid one was ignored. The valid copy replaces
  the review entry.

**Stage 4 and the ADR-0090 enrichment**

- **Stage 4c quotes**: any non-empty `quote` was accepted, one the model wrote
  itself included. It must be found in the report text (`stated_in`), the bar
  Stage 3d applies. `related` must be the JSON `true`: the string `"false"`
  passed.
- **A campaign named like a malware**: a `campaign_name` equal to a malware or
  an actor name built no Campaign, and the ledger recorded a merge into the
  malware (`same_value`). The Campaign is built and found by its own id, and a
  raw Campaign entity of that name is still the one Campaign.
- **Indicators of IoC associations** were built on the LLM's spelling of the
  value: the pattern differed from its observable, and the Indicator's id from
  the one `verify_ioc_coverage` computes. They use the value of the extracted
  entity.
- **Dropped associations left no trace**: an association abandoned because its
  observable or its malware is not in the bundle, or because no pattern could
  be built, has a ledger entry now: `dropped`, with the reason
  `ioc_not_in_bundle`, `malware_not_in_bundle` or `no_pattern`, which the
  Graph page explains.
- **IoC coverage**: `verify_ioc_coverage` counted a URL left out on purpose
  (`not_a_uri`, the entry below) as a missing observable, and a run logged
  "IoC coverage gaps". The URL is listed under a new `skipped` key, and counts
  neither in the total nor in the gaps.
- **Confidence**: `int(confidence * 100)` truncated, so 0.57 shipped as 56. It
  is rounded: 57.
- **A blank `mitre_id`**: `"  "` gave `x_mitre_id` `""`, and two different
  techniques shared one attack-pattern id. The id is built on the stripped value
  (on the name when it is blank), and a blank id gets no external reference.
- **A baseline object with a CTIParsor object's id**: the ledger kept Stage 4's
  origin for it, so the baseline panel listed it under "Added by CTIParsor" and
  the entity rows stayed `emitted`. The ledger records the origin `baseline`,
  keeping the object's annotations, and the rows that produced the object are
  `merged` with the reason `baseline_match`.
- **An invalid copy of a valid id**: the intake put the id in `excluded_ids`
  though a valid copy was kept. It does so only when no valid copy holds the id,
  and `newest_versions` skips a copy the intake refuses instead of choosing it
  for its later `modified`.

**Detection**

- **YARA regex literals**: a `//` or `/*` inside a regex (`= /…\/…/`) was read
  as a comment, which lost six rules in `corpora/`, among them
  `SUSP_JDNIExploit_Indicators_Dec21` and `RCS_Scout`. A regex opened by `/`
  after `=` is copied as it is, and a comment beside it is still blanked.
- **YARA tags on the next line**: `rule X :` with its tags on the lines that
  follow (allowed by YARA; `MALW_TrickBot.yar`) did not match the rule header,
  and the rule was ignored. Tags may wrap.
- **`private global rule`** was read as not private, the repeated prefix group
  keeping only its last word. The prefix is read whole.
- **`split_rules` was quadratic** on a text with many headers that never close
  (a report's text in Stage 4): each header searched for its closing brace to
  the end of the text, on a copy of it. The search stops at the next header.
- **Coverage facets**: `rule_facets_for_job` left out the rules reached by
  evidence, which `rule_bodies_for_job` (the export) includes, so the facets
  counted fewer rules than the packages. Both add them.
- **Suricata hex segments**: `|2e|` in a `content` became a space (`/gate.php`
  read `/gate php`) and DNS rules lost their domain. A segment of letters, digits,
  `.`, `-` and `_` is decoded; any other stays one space, as before, so
  `seed.nkn.org|3a|` keeps its domain. A leading `../` that decoding produces
  still yields the path's last segment.
- **Suricata ports**: `isdigit()` accepts `²`, `int()` then raised, and one such
  rule stopped the corpus. It is `isdecimal()`, and a rule that fails to convert
  is logged and skipped.
- **Sigma**: a `logsource` that is not a mapping, or a YAML date in a detection
  (not JSON-serialisable), raised and stopped the corpus. The first reads as
  empty, the dedup key serialises with `default=str`, and a document that fails
  is logged and skipped.
- **Sigma dedup keys** folded the case of every value, so `Foo.*bar` and
  `foo.*bar` under `|re` or `|cased` were one rule. They keep their case; `|re|i`
  still folds it.
- **A corpus with no `path`** ran `git -C . pull` and walked the working
  directory. `rebuild_store`, `iter_rules`, `sync_corpus` and
  `scripts/sync_corpora.py` skip it.

**Frontend**

- **Review shortcuts** ignored Ctrl, Cmd and Alt: Ctrl+C opened the Coverage
  page and Ctrl+F finalized the report. A key pressed with one of them held is
  left alone.
- **Leaving Review** dropped a pending auto-finalize, so the last edits were
  missing from the bundle. A pending rebuild now runs when the page unmounts, as
  `useDebouncedFinalize` does. The timer is cleared once it has fired or a
  manual finalize has run, so leaving after those rebuilds nothing.
- **A hash value that is not hexadecimal**: `buildRanges` built a `RegExp` from
  it, and a character such as `(` threw a `SyntaxError` that took the page
  down. Each character is escaped.
- **Group accept (✓ N)** sent the held rows (ADR-0082), which the server refuses
  with a 409, and left the local state wrong. It skips them. The count and the
  tooltip count the rows it accepts, and the button is hidden at zero.

**Checks**: the full suite 4121 passed, 0 failed, 9 skipped; ruff clean; mypy,
141 files; the parser tests on Python 3.12 with re2, 230 passed; the frontend
289 passed, then two Marginalia tests were added (11 of 11 in that file pass).
**Docs**: `docs/api.md`, `docs/web-ui.md`, `docs/database-schema.md`,
`docs/configuration.md` and `docs/pipeline.md` follow the changed statuses,
keys, cache rule and Stage 4c quote bar.

**To do after this change**: rebuild the detection index
(`scripts/build_detection_index.py`) so that the corrected Suricata atoms and
Sigma dedup keys enter it. The `BUNDLE_AFFECTING` entry follows in a separate
commit (scope `extraction`).

#### A URL that is not a valid URI no longer makes the bundle invalid, 2026-10-25

Stage 4 built a `url` observable, and its Indicator, from any URL in the
report, but the STIX schema requires `url.value` to be a URI (RFC 3986). One
redacted URL such as `https://[REDACTED]/socktz_v8.exe` made Stage 5 reject the
whole bundle, and finalize raised `BundleInvalidError`, in full mode as in
enrich mode. It was the one Stage 5 failure of the ADR-0090 lot 7 round trip
on the measurement reports.

Stage 4 now checks the value with the same `uri` format check Stage 5 runs. A
value that fails it gets no `url`, no Indicator and no relationship, and the
mapping ledger records it as dropped with the reason `not_a_uri`, which the
Graph page explains. The value is not repaired: a redaction has no URL to
recover, and a rewritten one would be another IoC. Stage 2 keeps extracting
it, so the Review screen still shows the mention. Defanged URLs are unchanged:
Stage 1 refangs `hxxp://` and `[.]` before the URL regex runs, so they ship.
The round trip now validates 7 of 7 bundles.

#### An upload error shows the server's message, 2026-10-25

`uploadFile` (`frontend/src/api/client.ts`) threw `Upload failed: <statusText>`,
which hid the server's detail. It now throws the status and the server's body,
which `errorDetail` reads, so the New report modal shows the server's message.

#### filelock and setuptools move past four new advisories, 2026-10-24

The dependency audit failed on 2026-10-24 on four advisories published since
its last pass:

- **filelock**: three (CVE-2026-112940, -112913, -112907), fixed in 4.2.1.
  filelock comes in through huggingface-hub and torch in the image lock, and
  through cachecontrol in the audit lock. It is now at 4.2.4 in both.
- **setuptools**: one (GHSA-xmj3-9gf7-h52w), fixed in 84.1.0. setuptools
  comes in through spacy, thinc and torch in the image lock. It is now at
  84.2.1.

The locks were rewritten by `scripts/lock.sh` with `--upgrade-package
filelock --upgrade-package setuptools`, so no other pin moved; the torch, CI
and uv locks are unchanged. pip-audit finds nothing in the four locks.

#### pillow moves past eight new advisories, 2026-10-23

The dependency audit has failed every run since 2026-10-21, on both open PRs
and on any new run of main: eight advisories against pillow 12.3.0
(CVE-2026-112395, -112397, -112400, -112404, -112895, -112896, -112897,
-112899), all fixed in 13.0.0. pillow comes in through pdfplumber, pdf2image
and pytesseract, in the image and CI locks. It is now at 13.0.0. The locks were
rewritten by `scripts/lock.sh` with `--upgrade-package pillow`, so no other
pin moved; the torch lock is unchanged. pip-audit finds nothing in the four
locks.

#### The Coverage page files only enterprise techniques under a tactic (ADR-0025), 2026-10-20

The page put a technique in a tactic column on its tactic shortnames alone, so
T1660 Phishing (`mobile-attack`, `initial-access`) sat in the enterprise
Initial Access column. The backend's phase band puts mobile, ICS and CAPEC
techniques off-matrix (`ENTERPRISE_DOMAIN` in `pipeline/detection/phases.py`).
The page now reads each technique's `domain` from `GET /api/attack/index` and
files a technique that is not `enterprise-attack` under Other, through
`techniqueColumns` in `components/coverage/tactics.ts`. Enterprise techniques
keep their columns: `tactics.test.ts` checks every technique of every committed
track.

#### A looping Stage 3f selection call stops at 4,096 tokens and the stage report says so (ADR-0072), 2026-10-20

About one Stage 3f selection call in 65 loops until `LLM_MAX_OUTPUT_TOKENS`
(8,192) cuts it, after about 320 seconds. The selection call now has its own
output-token ceiling, `TTP_SELECT_MAX_OUTPUT_TOKENS`, never above
`LLM_MAX_OUTPUT_TOKENS`. Unset, it is 4,096 on vLLM with thinking off
(`VLLM_ENABLE_THINKING` false), the setup it was measured on; every other
provider keeps `LLM_MAX_OUTPUT_TOKENS`, because a model that reasons before it
answers (Gemini 2.5, vLLM with thinking) spends an unmeasured share of its
budget first. The ceiling follows the provider of the call (Stage 3e's second
provider too), is part of the Stage 3 checkpoint fingerprint (a select-mode
checkpoint saved before this change does not resume), and is among the
variables the API records with a job.

The provider's finish reason (`length`, or Anthropic's `max_tokens`) is now
recorded for every call, also when the answer has no content. The Stage 3
counts gain `provider_at_ceiling`; Stage 3f gains `at_ceiling`, the selection
answers the provider stopped at the ceiling, cut inside a list or not (a
closed answer repeated until the cut, as on Kaseya, counts), with a note in
its reason, also when 3f fails; the evaluation's LLM health gains
`provider_at_ceiling` and `3f_at_ceiling`. The salvage still infers the cut
from the open list, so it works on the text alone; the counter states the
provider's word beside it.

With only `max_tokens` changed, the three logged loops took 322, 330 and 322
seconds and now take 165, 172 and 165, with the same complete choices (at
temperature 0 each answer is the exact prefix of the logged one). On AnnoCTR
dev at `01aeea6` (`sel-dev-ceiling-01aeea6p`, run at 2,048, against
`sel-dev-a19.2-01aeea6`), 16 of 16 reports are identical, technique F1 is
0.609 in both and time per report goes from 359.7 to 359.3 seconds (−0.1%).
No dev answer reaches the ceiling (the longest took 1,550 tokens): since
ADR-0088 changed the DarkSide prompt the loop no longer occurs there at this
commit, so the replays show the time saved and dev does not. The ceiling was
first 2,048. The selection call alone on AnnoCTR train (255 calls) stopped 12
answers there, 11 after a complete first object; the twelfth reasoned in prose
before any JSON and, sent again at 8,192, ended by itself at 3,167 tokens with
6 choices. 4,096 is 1.25 times that answer, rounded up, a rule fixed before
the train results were read.

A prompt asking for the decision first, the answer once, and a `reason` of at
most 25 words was measured and is not in this change. It stopped the three
loops and answers restarted after a complete object went from 3 to 0, but
dev precision fell from 0.571 to 0.545 (−0.027; ADR-0060 allows 0.02) and
technique F1 from 0.609 to 0.597. The loop itself still happens, and one that
starts in the first choice still loses its chunk. Detail:
`docs/eval/selection-loop-2026-10.md`; `tests/test_stage3_calls.py` and
`tests/test_ttp_select.py` hold the cases. ADR-0072 gets a dated amendment.

#### certifi and uv move past two new advisories, 2026-10-20

The dependency audit failed every run once two advisories were published:
certifi 2026.7.22 (GHSA-6q48-6c7w-9gw2, fixed in 2026.10.19), in the image,
CI and audit locks, and uv 0.12.23 (GHSA-hq85-5cpj-mr62, fixed in 0.13.4), the
uv `make lock` runs. Both are now at the fixed release. The locks were
rewritten by `scripts/lock.sh` with `--upgrade-package certifi --upgrade-package uv`,
so no other pin moved. pip-audit finds nothing in the four locks.

#### A Stage 3f selection answer cut off at the token limit keeps its checked choices (ADR-0072), 2026-10-19

The selection answer that "did not parse" in five of the eight select-mode
dev runs (DarkSide, TA505, TA544; one per run) was cut off, not malformed.
Reproduced with every vLLM call logged, the DarkSide and TA505 answers stop
at `finish_reason` "length" after 8,192 tokens (`LLM_MAX_OUTPUT_TOKENS`) and
about 325 seconds. The model wrote five and six complete choices, then
deliberated inside the next one's `reason` ("So T1498 is the correct one. But
T1499 is also a candidate...") until the ceiling. The list never closed, so
the whole chunk shipped nothing and its 36 to 41 candidates went to review.

`stage3f_ttp_select.salvage_selection` keeps the complete choices of an
answer cut inside its `selected` list. Each is validated as before (an id
among the candidates, a quote found verbatim, once per id), and every
candidate the answer did not reach goes to review ("selection answer cut off
before a choice for it"). An answer cut before its first choice, or one that
closes but does not parse, is still unparseable. An answer that closes and is
then repeated until the cut (the Kaseya report) is read from its first
object, as before. The salvage runs before `parse_selection`, which would read
a "[]" written inside a looping reason as an empty selection. The stage
report counts these answers as 3f `truncated`, apart from `unparsed`.

On AnnoCTR dev at `5b98a49` (`sel-dev-salvage-5b98a49p` against
`sel-dev-a19.2-5b98a49`), 15 of 16 reports are identical; DarkSide gains five
techniques, all in the gold (TP 2 → 7, FP 1 → 1). Technique F1 0.584 →
0.610, +0.026 [+0.000, +0.098]; precision 0.565 → 0.580, recall 0.605 →
0.643, time per report −1%. The loop itself is not addressed and still costs
its 320 seconds. Detail: `docs/eval/selection-cut-off-2026-10.md`;
`tests/test_ttp_select.py` holds the cases.

#### A no-break space is a space in production too (ADR-0049), 2026-10-18

google-re2 (CI, the container image) reads `\s` as ASCII whitespace only; the
stdlib `re` that `compile_pattern` falls back to without it (a dev venv) reads
it as `str.isspace()`. PDF extraction and HTML pages put no-break (U+00A0),
thin (U+2009) and narrow no-break (U+202F) spaces between words, so wherever a
pattern relied on `\s` the container extracted less than a local run:

- Stage 2: `AS\xa015169` gave no ASN; `evil\xa0[.]\xa0com` was refanged to
  `evil\xa0.\xa0com` and lost its domain; a Windows path ran across a no-break
  space (`C:\Program\xa0Files\…`). Stage 2g found no alias list whose marker
  sits next to one (`Static Tundra (aka\xa0Berserk Bear)`).
- Stage 2c and the retrieval passages joined a `1.\xa0` list item to the line
  before as a hard wrap and kept `Table\xa03` captions as candidates; passage
  and ATT&CK text kept the no-break spaces their blank collapse removes.
- Stage 3f did not find an evidence quote in a report that writes
  `spear\xa0phishing`, and sent the technique to review.
- Stage 4: an `import\xa0"pe"` outside a quoted YARA rule was not added to it,
  so the rule did not compile and was left out (ADR-0067); a rule with a
  no-break space before its brace was not found, so the ledger did not say why
  it was missing. A quoted Sigma rule followed by one that opens with
  `title\xa0:` shipped with the next rule inside its pattern. A port after
  `port\xa0` in a network-traffic value was lost.
- ADR-0050's generic-vocabulary test kept `malware\xa0family` as one token, so
  ADR-0052's promote gate let it through.

The 21 patterns write `regex_safety.PY_WHITESPACE` in their classes, or the code
splits with `str.split()`; without re2 they match what they matched. The 51
other module-level patterns that use `\s` are left, each with its reason (dates
are `fold()`ed first, lookbehinds always run on `re`, HTML and CommonMark blanks
are ASCII). Stage 2g's alias cleanup also strips every `str.isspace()` now,
under both engines: `Berserk Bear\xa0and\xa0Dragonfly` gave `Berserk Bear\xa0`
and lost `Dragonfly`. `tests/test_unicode_whitespace.py` runs 42 cases that pass
with re2 and without it (under RE2 all of them failed before the fix), and fails
on a new module-level `\s` pattern that is not listed.

#### Only a build that publishes writes the export file (ADR-0086), 2026-10-18

`re_run_final_stages` called `validate_and_export`, which writes
`output/{report}_{job_id}_bundle.json` (`..._bundle_invalid.json` when the
schemas refuse the bundle), before the conditional `UPDATE`. A refused build
therefore overwrote the file of the newer build that had published, and a
finalize that ended after `_delete_job` wrote again a file the deletion had just
removed. Two tests reproduced it and failed on the previous code:
`test_a_refused_build_writes_no_export_file` and the extended
`test_a_job_deleted_while_it_is_built_is_not_an_error`.

- Stage 5 is split: `validate_bundle(bundle_json)` returns the verdict and
  writes nothing; `export_path(output_path, result)` names the file (an
  `_invalid` suffix on an `invalid` verdict); `export_bundle(bundle_json,
  output_path, result)` writes it. `validate_and_export` composes them, so the
  CLI and the run are unchanged.
- A finalize validates, then in one transaction runs the conditional `UPDATE`
  and, only if it published, writes the file before the commit. The `UPDATE`
  holds the job's row until then: concurrent publications write the file in the
  order they publish, and a refused build or a job deleted meanwhile writes none.
  A write that fails (`OSError`) rolls the publication back and the finalize
  fails, as a failed export did before. The file is written in place, so a
  write that fails part-way leaves it truncated, as before.
- If the commit fails after the write, the file holds a build that was not
  stored; it is never served.
- Not changed: the run's own Stage 5 (the subprocess) still writes its file
  before `_finalize_job`'s write, which depends on the lease, so a run whose
  lease was taken over has written its file.

Tests: `test_an_export_that_cannot_be_written_publishes_nothing` and
`test_a_published_invalid_build_writes_only_the_invalid_file` in
`tests/test_bundle_builds.py` (30 to 33 tests); `TestValidateBundle` and
`TestExport` in `tests/test_stage5.py` (19 to 23). ADR-0086 gets a dated
amendment, which also corrects its decision 4 and its consequences.

#### `\d`, `\w` and `\b` read the same with RE2 or without (ADR-0049), 2026-10-18

google-re2 reads `\d`, `\w` and `\b` as ASCII; the stdlib `re` that
`compile_pattern` falls back to without it reads them as Unicode. 73
module-level patterns that RE2 compiles used them, so a letter or a digit of
another script split production from local runs:

- In production, a letter glued to a match had cut it out of a word:
  `joão@evil.com` gave the address `o@evil.com`, another mailbox, and
  `josé.perez@evil.com` gave `perez@evil.com`; `ÚLTIMOS DÍAS 2024` gave the ASN
  `AS2024`; `…\relatório.comunicação` gave the Windows path
  `…\relatório.comunica`; `téléport 443` in a network-traffic value gave port
  443. A match glued to a letter of a script with case (Latin, Greek,
  Cyrillic…) or to a digit is dropped now (`regex_safety.glued_to_a_word`), and
  the address's domain is still extracted. Chinese, Japanese, Korean and Thai
  write no spaces between words, so an IoC glued to them is kept, as RE2 kept
  it: `该IP属于AS4134网络` gives `AS4134`.
- In production, Stage 2g gave `Müller Group (aka Berserk Bear)` the anchor
  `Group`, lost the alias `Ghøst Blizzard`, and split `Cléand Bear` at `and`.
  Its patterns now read the text with every non-ASCII word character masked to
  `z`, a letter none of its words holds, and cut the names from the text itself.
- In production, a YARA rule named with a non-ASCII letter (`rule café`) was not
  found. It is now, and Stage 4 leaves it out with `rule_does_not_compile` in
  the ledger (ADR-0067). A spaCy span of other digits (`١.٢.٣`) was not taken
  for a version number and could be kept as a name; both version filters read
  every script's digits now (`regex_safety.PY_DIGIT`).
- Without re2, IoCs and dates took every script's digits: `T١٠٥٩` and `T１０５９`
  shipped as ATT&CK ids, `CVE-٢٠٢١-٤٤٢٢٨` as a CVE, `８.８.８.８` as an IPv4
  address, `AS١٥١٦٩` as an ASN, and `٢٠٢٤-٠٣-١٢` was a date. An IoC glued to
  Chinese text (`使用T1059技术`, `该IP属于AS4134网络`) was not found. 56 patterns
  now say `[0-9]` or `[A-Za-z0-9_]`, and the 11 that say `\b` pass `re.ASCII`,
  which `compile_pattern` now maps to RE2's own reading.
- The corpus settings refuse every transport helper git reads (`a-b::`,
  `a.b::`, `x+y::`), not only `\w+::`.

On AnnoCTR's 400 texts (44 hold a letter or a digit outside ASCII), Stage 2's
entities, the alias lists, the header dates and the YARA rule names are the
same before and after, under both engines. `tests/test_unicode_word_digit.py`
runs 68 cases that pass with re2 and without it; before the fix 47 failed under
`re` and 20 under RE2, and only helper tests, positive controls and three alias
cases (which guard the mask's letter) passed under both. It also fails on a
new module-level pattern that says `\w`, `\d` or `\b` without being reviewed.

#### A finalize records the build it made, and a rebuild clears a Stage 4/5 staleness (ADR-0086), 2026-10-17

A finalize (`POST /api/jobs/{id}/finalize`, quick or full) rebuilds Stages 4 and
5 with the current policy, data and code, but `jobs.run_config_json` kept
describing the initial run (audit of 2026-10-17, lot L1). The staleness check
(ADR-0035) judged the bundle on the run's `git_rev`, so a rebuild never cleared
a Stage 4 staleness, although `scripts/audit_bundle_invariants.py` told people
to rebuild. Entity overrides were recorded only as counts.

Migration v12 adds `jobs.bundle_build_json`, written in the same `UPDATE` as the
bundle, its ledger and its verdict:

- A finalize records its `kind` (`finalize` for the button, `quick` for the
  auto-finalize), `built_at`, `git_rev`, the policy it passed to `build_bundle`
  (read once), `env` and `manifest`. `env` is the `_CAPTURED_ENV` allow-list,
  never a scan of the environment, so no key can appear. It records no
  overrides: Stages 4 and 5 never read them. A record that cannot be built
  never fails the finalize: it is stored as `kind`, `built_at` and the `error`,
  without `git_rev`, and freshness falls back to the run's revision.
- A run writes its own record (`run`), copied from its run config. Stage 4 ran
  in the run's subprocess with the code and data that run config captured.
- `api/storage.py::save_bundle` clears the record, as it clears the ledger and
  the verdict.
- `entity_overrides` in the run config gains `fingerprint`: 16 hex characters of
  the SHA-256 of the canonical JSON of the active deny and promote rows,
  independent of their order. It says whether the same rows applied, not which.
- `NULL` means the bundle was built before v12, and `run_config_json` describes
  it. There is no backfill.

ADR-0059 and ADR-0035 get dated amendments.

#### A slower finalize no longer overwrites a newer one (ADR-0086), 2026-10-17

`re_run_final_stages` read the job's rows under `_lock`, released it for the
mapping, then wrote the bundle unconditionally (audit of 2026-10-17, lot L1).
The review page schedules a quick finalize 4 s after each edit and the Finalize
button starts another, so a slow finalize A and a fast B, started after one more
decision, could publish in the reverse order of their reads. A test reproduced it
first: `test_a_slow_finalize_does_not_publish_over_a_newer_one` failed on the old
code, the stored bundle being A's, without the entity the analyst had just
added. `_lock` is per process, so holding it longer would not have covered
several API processes or the workers.

Migration v12 adds `jobs.review_revision`, `jobs.bundle_review_revision` and
the trigger that links them:

- `review_revision` counts the writes to a job's `entities` and `relationships`
  rows. A row-level `AFTER INSERT OR UPDATE OR DELETE` trigger
  (`bump_review_revision()`) bumps it in the transaction of each write, whichever
  route, worker step or script writes; a row moved to another job bumps both.
  Every job starts at 0.
- A finalize reads the job row, the shipped entities, the relationships and the
  rejected entities in one `REPEATABLE READ READ ONLY` transaction
  (`api.db.transaction(conn, snapshot=True)`), so the rows match the revision read
  with them. The rejected rows used to be read in a second, separate block.
- One conditional `UPDATE` publishes the bundle, ledger, Stage 5 verdict, build
  record, revision and status together, `WHERE bundle_review_revision IS NULL OR
  bundle_review_revision <= R`. A build never replaces a bundle built from newer
  rows; an equal or newer one publishes (equal: the same rows, the last writer
  wins). The run's own write sets `bundle_review_revision` to the job's current
  revision, so a finalize that read the rows before the run's write is refused.
- A refused build publishes nothing and returns the stored bundle. A full
  finalize then completes the job with that bundle unless its verdict is
  `invalid`; if it is, the call raises `BundleInvalidError` with the stored
  errors (409, as in ADR-0084). The refused build's own verdict acts on nothing.
  The HTTP contract of `/finalize` is unchanged.

Limits. Every entity or relationship write now also updates its job row, about
0.1 ms per row: 5,000 entity `INSERT`s took 0.66 s with the trigger and 0.16 s
without, on a throwaway schema. Policy, data and code changes are not decisions
and do not bump the revision: two builds from the same rows under different
policies both publish, and the last to finish wins until the next finalize.
During a rolling restart, a finalize by an old-image process leaves
`bundle_build_json` describing the previous build. The export file in `output/`
was written by every build, including a refused one; since 2026-10-18 only a
build that publishes writes it ("Only a build that publishes writes the export
file", above).

### Security

#### Every other request body is held to 1 MB as it arrives, 2026-10-26

Outside the upload routes (next entry), a request body was read whole with
nothing to bound it: `PUT /api/relationship-policy` through `request.json()`,
and every POST, PUT or PATCH with a pydantic body (entities, relationships,
overrides, thresholds, settings, jobs) through FastAPI. Without the nginx
`proxy` profile in front, one chunked body of several GB on any of them used up
the API's memory. Every request without a budget of its own is now held to
1 MB the same way: a 413 on the `Content-Length`, or as soon as a body sent
without one passes it. The largest body the UI sends there is the relationship
policy with a rule for each of the 1,369 pairs of STIX types, 177 KB. The
detection export (`POST /api/jobs/{id}/detections/export`) sends rule ids, which
grow with the rule store: the tag join, the rules reached by evidence alone and
the promotions, at most every rule. On the 15 corpora on disk that is 0.94 MB
for the 38,059 ATT&CK-tagged rules and 2.1 MB for all 87,407. It gets 8 MB of
its own
([docs/api.md](docs/api.md#how-large-a-request-may-be)).

The budgets are now looked up the way the router matches a path. The table
compared paths exactly, while a Starlette route's pattern ends in `$`, which
also matches before a trailing newline. So `POST /api/upload%0A` reached the
upload route without a budget, and its whole form was spooled before the
route's own 413. It now gets the upload's budget, and a path that matches no
budget gets the 1 MB rather than nothing. The path in the `[body-limit]` log
line and in the 413 is quoted, as in uvicorn's access log.

#### An upload is held to its size limit while it arrives, chunked or not, 2026-10-26

`POST /api/upload` checked its size in the handler, and FastAPI runs the
handler only once it has read the whole multipart form and spooled its files
to disk. The `Content-Length` check therefore came after the body was on disk,
and a body sent without `Content-Length` (chunked) was bounded by nothing:
without the nginx `proxy` profile in front, the API wrote whatever it was sent
to its temporary directory. (uvicorn refuses a `Content-Length` that is not a
number itself; one that reached the handler made it fail with a 500.)

A middleware (`api/body_limit.py`, pure ASGI, so the SSE stream passes as it
is) now holds each route that takes a report or a STIX bundle to a budget. A
`Content-Length` over it gets a 413 before a byte is read; a body without one
gets a 413 as soon as it passes the budget, and the application never receives
the rest, and the refusal is logged (`[body-limit]`). A `Content-Length` that
is not a number is a 400. The budgets
([docs/api.md](docs/api.md#how-large-a-request-may-be)): `/api/upload` 70 MB,
the 50 MB report and the 20 MB bundle (50 MB with `STIX_ENRICHMENT_ENABLED=false`);
`/api/ingest/text` 51.5 MB (11.5 MB); `/api/ingest/url` 40 MB (64 KB);
`/api/baselines/inspect` 20 MB; each with 64 KB for the form. Within them the
routes keep their own limits. nginx's 72m lets the largest through, and a test
keeps it so. Checked against uvicorn, httptools and h11, with curl: a 113 MB
upload declared in `Content-Length` gets its 413 with nothing sent (curl waits
on `Expect: 100-continue`), a 2 GB chunked stream is cut after 77 MB in half a
second, nothing reaches `uploads/`, and the connection then serves the next
request.

#### A YARA rule's `include` no longer makes the server read a file, 2026-10-24

Before a quoted YARA rule ships as an Indicator, `compile_status`
(`pipeline/detection/yara_check.py`) compiles it, as OpenCTI does (ADR-0067).
It compiled with `include` directives enabled. A report could therefore quote
`include "/etc/passwd"`, and libyara would read that file on the server. The
compiler's message went into the mapping ledger, where the Graph page shows
it: "/etc/passwd(2): unterminated regular expression" for an existing file,
"can't open include file" for a missing one. Any path could be probed that
way, and for a readable file the message told the line and the kind of the
first lexer error in it.

The rule now compiles with `includes=False`. A rule with an `include` is
refused with the same message whether the file exists or not, and the file is
never opened. Such a rule is not self-contained, so nothing a reader could use
is lost.

## [0.1.0] - 2026-10-17

CTIParsor 0.1.0 is the first release. It reads a threat-intelligence report
(PDF, DOCX, HTML, TXT, Markdown, pasted text or a URL) and produces a validated
STIX 2.1 bundle ready for OpenCTI, MISP or a SIEM. Regex and NER extract the
indicators and names; an optional LLM stage adds actors, malware, relationships
and ATT&CK techniques, each backed by a verbatim quote from the report. Bundles
carry TLP markings that are never guessed and OpenCTI's standard ids, and a
bundle that fails validation is not served. Analysts review and edit the result
in a web UI, which also matches the report against local Sigma, Suricata and
YARA rules. It runs as a Docker Compose stack (API, workers, PostgreSQL), with a
hosted or local LLM, and installs air-gapped. Known limits: there is no
authentication, so everyone who reaches the port shares one workspace
(docs/deployment.md); on AnnoCTR's test split, technique F1 is 0.690 and named
entities have high recall but low precision (docs/eval/baseline-2026-10.md), so
a bundle is a draft for an analyst; and before 1.0 a minor version may change
the API, the bundle output or the configuration.

### Added

#### Releases: a tag vX.Y.Z publishes the image main built, with its provenance, 2026-10-17

ADR-0085. A release is a tag `vX.Y.Z` on a commit of `main` whose CI passed.
`.github/workflows/release.yml` rebuilds nothing: it gives the image main's CI
already built and attested for that commit the name `X.Y.Z` (and `X.Y`), from its
digest, and checks the digest is unchanged. It signs an SLSA provenance of the
source archive and of the image's SBOM, then publishes the GitHub Release
(draft, files, public) with the CHANGELOG section as its notes. A section longer
than 100 000 characters is replaced by its opening paragraph and the list of
its entry titles; that is the case for 0.1.0. `scripts/release.py` prepares the release pull request (`prepare`),
checks the tag against the version files and the CHANGELOG (`check`) and writes
the notes. `scripts/release_files.sh` finds the image and verifies its
attestations against `ci.yml` on `main` before anything is written. The verify
commands in the notes, SECURITY.md and `docs/releasing.md` pin the signer
workflow and the source ref: with `-R` alone, an attestation signed by any
workflow of the repository would pass. A pull request that changes this
machinery, and a weekly run, get a dry run with a read-only token, and publish
nothing. The workflow's checks catch mistakes, not a person who can push a tag;
a tag ruleset on `v*` does, and `docs/releasing.md` gives the clicks. No release
has been cut yet.

The version has one source, `pipeline.__version__`, `0.0.0` until the first
release. FastAPI's `version` and `frontend/package.json` said `1.0.0`, which
nothing backed; both now follow it (`0.0.0`), and `tests/test_release.py` fails
if the files disagree or the first `##` heading of this file is not
`## [Unreleased]`. `ci.yml` loses the two `type=semver` lines of
`publish-image`, which never applied (that workflow never runs on a tag).
SECURITY.md gains a "Supported versions" section, and
`docs/openssf-best-practices.md` says the four criteria that wait for a release
(`version_unique`, `version_semver`, `version_tags`, `release_notes`) are met
once v0.1.0 is published, not before.

#### The ordinary-word policy recognises naming constructions, 2026-10-12

Step 2 of `docs/gazetteer-ordinary-words.md`. A CONTEXT form ("page",
"route", "joker") or a form naming two ATT&CK objects ("snake", "play") is
resolved when its sentence names the object: an attached ATT&CK ID
("Machete (S0409)"), an explicit alias of another name of the same object,
itself identified ("Elise malware, also known as Page"), a typed apposition
with the nouns the form's rule allows ("Cuba ransomware"; none resolves
"Play ransomware", which does not say actor or software), or a command line
or executable for `ping`, `route` and `expand`. An occurrence inside a URL
or a file name ("landing_page.png") or inside a conflicting sense the rule
names ("Google Play", "Joker's Stash") is excluded, and a sentence that
names the other object of an ambiguous form excludes this one. A list item,
table row or heading is its own unit. The rules per form are in
`pipeline/data/gazetteer_context_rules.json`, versioned beside the
document's decisions; every example of the document's acceptance table
passes, on both matcher paths.

Measured on AnnoCTR train + dev: the whole policy now loses one valid
mention instead of two (`ping.exe` is back; "using ping and curl" names no
construction), and passes the precision and recall gates (+17.6 points of
precision on the affected documents, recall −0.5, CI low −1.7). It still
fails the per-type gate — that one `ping` is 6 points of 16 gold tool
triples — so it stays in shadow mode. On the 366 texts outside the test
split, the constructions resolve 9 occurrences, each one the object it is
mapped to (`docs/eval/gazetteer-policy-2026-10.md`).

#### The gazetteer's ordinary-word policy, in shadow mode, 2026-10-11

Step 1 of `docs/gazetteer-ordinary-words.md` (audit B 8.3.2). Stage 2b now
judges every occurrence of a reviewed form before it claims a span, on both
matcher paths: a CASE form in lowercase is `excluded` ("a barium meal"), a
CONTEXT form is `unresolved` until its naming construction is recognised
(step 2), and so is any of the 23 forms that name two ATT&CK objects ("Snake":
Turla and Uroburos; "Machete": the group and the malware), so that no
identity is chosen by the order of the index. An analyst's promotion is not
judged. `GAZETTEER_POLICY=shadow`, the default, changes no output: the stage
report counts what the policy would withhold (`policy_case_mismatch`,
`policy_missing_context`, `policy_ambiguous_identity`) with the policy
version. `apply` withholds it, for measurement. The decisions are built from
the document (`scripts/build_gazetteer_policy.py`; a test fails when they
drift).

Measured on AnnoCTR train + dev (86 documents, Stage 2b alone, distinct
document/type/ATT&CK-ID triples, `scripts/measure_gazetteer_policy.py`,
`docs/eval/gazetteer-policy-2026-10.md`): the whole policy raises precision
from 0.543 to 0.677 (+13.4 points, 95 % CI [10.1, 17.5]) for 1.0 point of
recall (CI [-2.5, 0]): two `ping` tools written in prose. CASE and the
ambiguous forms alone lose nothing (+2.5 points of precision, recall
unchanged) but stay under the document's +5-point gate. No subset passes
every gate, and AnnoCTR cannot supply adjudicated negatives, so the policy
stays in shadow mode.

### Documentation

#### The gazetteer's ordinary-word forms, reviewed one by one, 2026-10-11

`docs/gazetteer-ordinary-words.md` is the maintainer's review of the
gazetteer forms that are also ordinary words (audit B 8.3.2): "page" is a
MITRE alias of the malware Elise and occurs 699 times in lowercase in
AnnoCTR, "play" names both an actor and a ransomware, "route" and "ping"
are commands as well as words. Each of 151 forms gets a decision: RETAIN
(1), CASE, an initial capital required (105), or CONTEXT, an explicit naming
construction required (45), with corpus counts, excerpts and source checks
(Joker is a real alias of Bread; Microsoft wrote its element names in title
case too). It also specifies the outcomes a matcher must record (resolved,
unresolved, excluded), that nothing changes in production before a shadow
run and acceptance gates on labelled data, and that an unvalidated entity
must be held, not merely scored lower, since a pending row ships. Proposed
decisions; nothing is implemented by this entry. The document quotes AnnoCTR
(CC BY-SA 4.0) and is shared under that licence.

### Changed

#### The report lexicon re-scan on Finalize is removed, 2026-10-17

`_lexicon_rescan` in `api/worker.py`, run by a full Finalize, could never
insert a row (audit of 2026-10-17, Q03): it skipped every value already
accepted, which is every value it scanned. The only exception, a stored value
with surrounding whitespace, would have been a duplicate. It is removed, and the docs
that announced it (`docs/pipeline.md`, `docs/api.md`, `docs/architecture.md`) no
longer do.
`re_run_final_stages(job_id, skip_rescan=...)` becomes
`re_run_final_stages(job_id, quick=...)`: `quick` now only decides whether the
rebuild completes the job (the manual Finalize does, the debounced
auto-finalize does not). Rows already stored with `source = report_lexicon`
and `decision_origin = propagated` stay readable; nothing writes them now.
ADR-0058 gets a dated amendment; ADR-0058 and ADR-0062 keep their historical
mentions of the rescan.

#### The run manifest records the settings, data and packages that shape a bundle, 2026-10-17

The run config (ADR-0059, `api/run_config.py`) did not record several things a
run reads (audit of 2026-10-17, Q04). It now captures, in addition:

- **Settings** (`_CAPTURED_ENV`): `STIX_TLP`, `STIX_AUTHOR_NAME`,
  `GAZETTEER_POLICY`, `BENIGN_IOC_FILTER`, `GLINER_ENABLED`,
  `GLINER_CHUNK_CHARS`, `CYNER_CHUNK_CHARS`, `LLM_MAX_PROMPT_LENGTH`,
  `LLM_DOC_MAX_PROMPT_LENGTH`, `LLM_MAX_RESPONSE_LENGTH`,
  `LLM_MAX_OUTPUT_TOKENS`, `LLM_TIMEOUT`, `STIX_VERIFY_MIN_RELS`,
  `STIX_VERIFY_BATCH_SIZE`, `TTP_VERIFY_MIN`, `VISION_PROVIDER`,
  `VISION_MODEL`, `VISION_ASSUME_CAPABLE`, `VISION_TIMEOUT_S`, and each
  provider's model name (`ANTHROPIC_MODEL`, `GEMINI_MODEL`, `MISTRAL_MODEL`,
  `OLLAMA_MODEL`, `LMSTUDIO_MODEL`, `VLLM_MODEL`). Names only, never a key or
  a base URL.
- **Data files** (`_DATA_FILES`, hashed): `warninglists.json`,
  `attack_revoked.json`, `gazetteer_policy.json`,
  `gazetteer_context_rules.json`, `mitre_embeddings_manifest.json`. A test now
  fails when a file in `pipeline/data/` is not fingerprinted.
- **Packages** (`_PACKAGES`): `yara-python`, `pysigma`, `parsuricata`,
  `lark-parser`, `lark`, `stix2-validator`, `spacy`, `rapidfuzz`.

Not done, left to a later lot: a manifest per finalize or rebuild (a rebuild
reads the current policy and data without recording a new configuration), and
analyst overrides recorded by content instead of by count. ADR-0059 gets a
dated amendment.

#### An IoC's Indicator is valid from the report's date, 2026-10-11

`valid_from` was the time the bundle was built, with no `valid_until`: an IoC
a 2021 report names was valid "from today" and for ever (audit B 8.1.10).
It is now the report's publication date when the document gives one
(ADR-0063's publication-grade anchor, the one `x_source_published` carries),
at midnight UTC, and the build time otherwise; the ledger records which
(`valid_from_basis`). No `valid_until` is set: OpenCTI computes it from its
decay rule for the indicator's type and creates an Indicator whose lifetime
is already over **revoked**, so the IoCs of an old report now arrive revoked
in OpenCTI, as the maintainer chose. A detection rule quoted in a report
keeps the build time: it still detects its family years later.

### Fixed

#### A bundle Stage 5 refuses is no longer served, nor does it complete a job (ADR-0084), 2026-10-17

Stage 5's verdict (`validated`, `unverified`, `invalid`) stopped at the stage
(audit of 2026-10-17, Q01, reproduced on `88bd1d7`). The initial run stored the
bundle without reading it, `re_run_final_stages` ignored it, a full finalize
marked the job `completed` even for an invalid bundle, and
`GET /api/jobs/{id}/bundle` served whatever was stored. Only the file on disk
got an `_invalid` suffix.

Migration v0011 adds `jobs.bundle_validation` and
`jobs.bundle_validation_errors` (a JSON list: the first 20 errors, 500
characters each), written in the same `UPDATE` as the bundle and its ledger.
`NULL`, for a bundle built before v11 or when Stage 5 did not run, means
unknown: served as before, with no backfill.

- An invalid bundle never completes a job. A full finalize leaves the status
  alone, and a job that was `completed` goes back to `for_review`. The initial
  run still stores the job `for_review`: nothing is published at that stage.
- `GET /api/jobs/{id}/bundle` answers 409
  `{"detail": {"validation": "invalid", "errors": [...]}}` for an invalid
  bundle; otherwise the bundle, with the header
  `X-Bundle-Validation: validated | unverified | unknown`.
- `POST /api/jobs/{id}/finalize` answers 409 with the same detail when the
  rebuilt bundle is invalid, and its success response gains `"validation"`.
- `PATCH /api/jobs/{id}` refuses `status="completed"` with 409 while the stored
  bundle is invalid. The ledger route is unchanged.
- The frontend shows a refused bundle as refused, with the first errors,
  instead of "not built yet": in the graph view, on Finalize and on download.
- The CLI already returned failure on an invalid bundle; unchanged.

409 and not 422, which FastAPI keeps for request validation. Finalizing the
same job twice at once is not made safe by this change.

#### The NER cutoff no longer depends on the order of the rows, 2026-10-17

`isotonic_blocks` (ADR-0051) fitted one observation at a time, so a refusal and
an acceptance at the same score could stay in separate blocks, and the
proposed cutoff depended on the order the rows came back from SQL (audit of
2026-10-17, Q02). 100 rejections then 100 acceptances at 0.60 proposed 0.60
with status `ok` and an empirical precision of 0.50 for a 0.90 target; the
reverse order proposed nothing. Observations with the same score are now pooled
into one weighted point before the pool-adjacent-violators fit (de Leeuw's
"secondary" treatment of ties, as scikit-learn does). Ties are common: Stages
2d and 2e store `round(score, 4)`. The policy of `propose()` is unchanged:
statuses, sample guards and the auto-accept ceiling. A stored
`model_thresholds` row keeps its value until the next `--apply`. ADR-0051 gets
a dated amendment.

#### A bundle built at the fix is not stale for it, 2026-10-17

`stale_entries` (ADR-0035) used `git merge-base --is-ancestor`, which is true
for a commit and itself, so a bundle built at a fix's own commit was reported
stale for that fix (audit of 2026-10-17, Q05, reproduced on the real
repository). A new `resolve_commit` (`git rev-parse`) excludes the equal case,
short and long ids alike; when either id cannot be resolved, the ancestor
verdict stands. Known limit, unchanged: `BUNDLE_AFFECTING` has two entries, the
last from 2026-09-29, so "not stale" does not mean that every output change
since is present. ADR-0035 gets a dated amendment.

#### A revoked ATT&CK id is its replacement; a shared name is the Enterprise technique, 2026-10-11

The MITRE index leaves revoked techniques out, so an id a report still
writes was resolved by its name: T1562 *Impair Defenses*, revoked for T1685
in ATT&CK 2026, became the Mobile T1629, the only technique left with that
name, in a report about a Windows intrusion (found in the 50 quotes judged
on 2026-10-11). `scripts/build_indexes.py --only revoked` now writes
`pipeline/data/attack_revoked.json` (149 revoked ids and the active one each
`revoked-by` chain ends on, and the revoked names no active technique
bears), and Stage 3c maps a revoked id or name to its replacement. A name
several domains share ("Phishing": T1566, Mobile T1660, CAPEC-98) resolves
to the Enterprise technique instead of the last one indexed. An explicit id
still decides.

Measured on AnnoCTR dev (`sel-dev-revoked-5d1bbe4` against
`sel-dev-dcd685e`): F1 0.584 against 0.609, −0.024 [−0.089, +0.024], not
significant. The fix changed what it targets (the T1629 false positive gone,
a correct T1685 found); the rest is run-to-run variance: on one report the
selection answer did not parse this time, holding its 41 candidates and
losing 7 correct techniques. Without that report, the same 76 correct
techniques and 44 misses in both runs.

### Fixed

#### A value the report names without accusing it gets no Indicator, 2026-10-11

Every IPv4, domain and URL Stage 2 extracted became an Indicator typed
`malicious-activity`: the victim's `10.0.0.5`, the `www.google.com` malware
checks its connectivity with, the vendor blog a report links to (audit
B 8.1.7). An Indicator is a detection, and a consumer of the bundle would
alert on them. `pipeline/benign.py` now names why a value is not one, and
Stage 4 ships it as an observable without an Indicator, the reason in the
ledger (`no_indicator: benign`):

- a non-routable address (private, loopback, link-local, documentation,
  shared, reserved, multicast), by Python's `ipaddress`;
- the four big public DNS resolvers (Google, Cloudflare, Quad9, OpenDNS);
- a security vendor's, researcher's or sandbox's site, the host of a
  reference link (MISP warninglists security-provider-blogpost,
  automated-malware-analysis), except platforms anyone publishes on (GitHub,
  raw.githubusercontent.com, Medium, Twitter, Dropbox, S3…): a payload there
  keeps its Indicator;
- one of the 10,000 most popular domains (MISP warninglist tranco10k), that
  exact domain only: `evil.duckdns.org` is not popular because `duckdns.org`
  is, and a URL on a popular domain keeps its Indicator.

The three lists (CC0 1.0) are vendored by `scripts/build_warninglists.py`
into `pipeline/data/warninglists.json` (174 KB, commit `af01b1d`). MISP's
public-dns-v4 is not: its 62,780 open resolvers may include a compromised C2.
On AnnoCTR's 400 texts, about 1,220 of 8,300 network IoCs would lose their
Indicator: 1,021 reference links, 166 popular domains, 12 reference sites,
19 non-routable addresses. A claim Stage 4 routes through such a value's
Indicator is dropped with the reason `benign_observable`; the IoC coverage
check counts them apart (`benign`) instead of as missing. The Graph page
says why an observable has no Indicator. `BENIGN_IOC_FILTER=false` turns it
off.
#### A quote next to a no-break space is found; the evaluator reads the refanged text, 2026-10-11

- **`evidence_span.locate` missed quotes across a no-break space** that sits
  next to another blank, as HTML pages leave them: `_CHAR_MAP` turned
  U+00A0 into a space one character at a time, so "instead of\xa0 plain"
  became "instead of  plain" and the quote "instead of plain" matched
  nothing. The worker locates each technique's quote with it and grades a
  technique whose quote it cannot find one step down, as if the quote were
  not in the report. On the AnnoCTR test run, 2 of 312 quotes; 0 now. Every
  space `_CHAR_MAP` reads as one now joins the run of blanks around it.
- **The evaluator searched AnnoCTR's raw text for quotes the pipeline took
  from the refanged one** (`www.destroy2013.com` for `www.destroy2013.]com`),
  and reported 98% of quotes found where all were. It now also searches the
  refanged text, through `stage2_extraction.refang_with_offsets`, which maps
  each refanged character back to the source, so the annotated-passage
  measure keeps working. Quotes found: 153/153 on dev, 312/312 on test.

### Documentation

#### AnnoCTR test, once: technique F1 0.690; 50 quotes judged, 2026-10-11

`docs/eval/baseline-2026-10.md` gains three results:

- **Test, run once** on the select configuration frozen at `dcd685e`: 34
  reports, F1 0.690 (P 0.679, R 0.702), exact id 0.415. The LLM server went
  down during the run; three reports that got no answer or lost calls were
  run again at the same commit, and the score as it came (32 reports, F1
  0.698) is kept beside the complete one.
- **The dev re-run** with the ADR-0074 prompts: F1 0.609 against 0.607,
  +0.002 [−0.037, +0.034]. The configuration did not move.
- **50 quotes judged** by the maintainer: 70% show the technique used, 85%
  for techniques in the gold; 6 of 16 "false positives" are supported by
  the text, so AnnoCTR's gold understates precision. The judging found a
  domain error: a revoked id (T1562) resolved by name to the Mobile
  technique T1629.

### Documentation

#### A file named without a hash keeps its path in `name` (ADR-0083), 2026-10-11

The October audit (B 8.1.12) asked to split `C:\Users\Public\it's.exe`
into a File named `it's.exe` and a Directory, as STIX 2.1 describes. OpenCTI,
the target, identifies a hashless file by its name alone and drops the
directory from its pattern-to-observable conversion: the split would merge
the `svchost.exe` an attacker dropped in `C:\Users\Public` with the
legitimate one in System32. CTIParsor keeps the path in `name`, as it already
did, and ADR-0083 records it as a choice. Checked against OpenCTI's
`identifier.js`: the id shipped for a hashless file equals OpenCTI's
standard id. `tests/test_file_identity.py` holds it. A strict STIX export
profile, when there is one, would split.

### Fixed

#### An actor is no longer renamed after a malware, nor software after an actor, 2026-10-11

A name the gazetteer knows for one MITRE object resolved to it whatever type
was asked (ADR-0021 only used the type to break ties). When the LLM listed
a ransomware brand as a threat actor, "LockBit Black" became a threat-actor
named "LockBit 3.0", the malware S1202; OpenCTI derives the id from the type
and the name, so it created that threat-actor beside the malware (audit
B 8.1.8). A name now resolves only within its family: actors
(threat-actor, intrusion-set) or software (malware and tool, which MITRE
files together and the extractors mix up, so "Mimikatz" asked for as malware
still resolves). Across families the name stays as written, and the ledger
records the emitted object with `reason: "type_conflict"` and what MITRE
calls it (`mitre_ids`, `mitre_types`); the Graph page's panel shows it beside
the review row. "snake" (Turla and Uroburos) is not a conflict: the type
picks one. The other half of the finding, more aliases (MISP galaxies,
Malpedia, ETDA) with their source, is not done here: it needs a choice of
sources and their licences.

#### The CLI brings its database to this code's schema, as the API does, 2026-10-11

`main.py` never ran the migrations (ADR-0077); only the API, the workers and
`bootstrap` did (audit 8.1.11). On a database with no tables yet, a CLI run
said the store was unreachable for the relationship policy (`UndefinedTable`)
and Stage 2f failed on `relation "cve_cache" does not exist`; nothing was
created. The CLI now migrates the database before its first report:
reproduced on an empty schema of the test server, it now creates the 18
tables, reads the policy ("aucune enregistrée") and runs Stage 2f. A
database this code cannot migrate (newer than the code, an edited migration,
a cluster that lost its data) stops the CLI as it stops the API. With no
`DATABASE_URL`, or no server behind it, the CLI says so once, before the
report, and runs without policy, analyst lists or CVE cache, as before.
`tests/test_cli_store.py`.

### Security

#### Stage 2 on RE2: five more patterns, the rest pinned and timed (ADR-0049), 2026-10-11

RE2 refuses lookaround, and `compile_pattern` then falls back to `re`,
without RE2's linear-time guarantee. The October audit (B 8.2.5) found that
was the case for Stage 2's key patterns. Five now run on RE2, the IPv4
addresses, the hash blocks of IoC tables, the half-bracket defang
(`evil.]com`) and the SHA-1 and MD5 column labels, with the guards their
lookarounds held now checked in code. Each rewrite is exact: on AnnoCTR's
400 texts, entities, file paths, hashes and refanged text are the same,
with google-re2 and without it. The only change is on three synthetic
inputs with Arabic-Indic digits, where `re`'s Unicode `\d` used to extract
an "address" such as `1.2.3.4١`.

The domain, bare-filename and Unix-path patterns, and three sentence
splitters (Stages 2c and 4, the retrieval passages), stay on `re`: a filter
after one RE2 pass would miss some of their matches. `compile_pattern` now
records each pattern RE2 refuses, and `tests/test_re2_fallbacks.py` fails on
one it does not list; it runs each listed pattern under `re` on 14
adversarial inputs of 50,000 characters, within 1 s.

The first IPv4 rewrite restarted its search after each refused match, and
Stage 2 took 2.7 s instead of 0.5 s on the performance test's 5,000-IP
appendix: google-re2 encodes the whole text at every call. Every rewrite is
one pass.

#### Scorecard's eight python-multipart findings: floors read as versions, 2026-10-11

After the requirement files moved to `requirements/` (PR #138), Scorecard's
Vulnerabilities check dropped from 10 to 2: eight advisories on
python-multipart (PYSEC-2026-1851, -1852, -3036 to -3041: upload-parsing
denial of service, parameter smuggling, a file write in a non-default
configuration). The image and CI were never exposed: their locks pin
python-multipart 0.0.32, past every fix (0.0.31 the last). OSV-Scanner had
read `python-multipart>=0.0.9` in `requirements/requirements.txt` as
version 0.0.9.

- The floors are raised to the last fix: python-multipart `>=0.0.31`, and
  two Scorecard did not report but would on the same reading,
  sentence-transformers `>=5.6.0` (2 advisories) and transformers
  `>=5.10.0` (50 advisories on 4.35–5.9). The five locks do not change.
- `scripts/check_requirement_floors.py` asks OSV about every floor in the
  four lists and exits 1 when one is a vulnerable version: 3 of 46 before,
  0 after. It is step 7 of the quarterly routine (docs/dependencies.md).

### Changed

#### The Python requirement files: four lists instead of six, in `requirements/`, 2026-10-10

Eleven `requirements*` files sat at the root, and `requirements-ci.txt` was
a hand-kept copy of about twenty names from `requirements.txt`: a new
dependency had to be added twice, or its tests skipped in CI. spaCy was
declared in two files.

- `requirements.txt` is the light runtime, the pipeline without its ML
  models and the API; `requirements-full.txt` starts with it and adds what
  only the image needs. `requirements-api.txt`, `-optional.txt` and
  `-ci.txt` are gone: the CI lock resolves `requirements.txt` +
  `requirements-dev.txt` under the image lock.
- Every requirement file, and the `osv-scanner.toml` covering them, is in
  `requirements/`, with a README saying which file is for what.
- **Nothing installed changes.** The five locks, regenerated, have the same
  pins, markers and sha256 as before (158 / 1 / 127 / 28 / 1 packages),
  and are byte-identical after the move.
- The names keep "requirements": OSV-Scanner reads a `.txt` only when its
  name contains it, and only the `osv-scanner.toml` next to a file, so
  Scorecard's scan keeps seeing them. ADR-0080 is amended.

To add a Python dependency: `requirements/requirements.txt` when the fast
tests need it, `requirements/requirements-full.txt` when only the image does,
then `make lock` (CONTRIBUTING.md).

### Security

#### The UI on Tailwind CSS 4: the last accepted npm vulnerability goes, 2026-10-10

Tailwind CSS 3 brought braces (GHSA-vfj7-8cjw-p6xm, no fixed release),
accepted in SECURITY.md as a build-time dependency, and postcss-selector-parser
6.x, forced to 7.1.6 by an npm override. The UI now builds with Tailwind
CSS 4.3.3 through `@tailwindcss/vite`: PostCSS, autoprefixer, braces and
postcss-selector-parser leave the lock (61 packages out, 12 in), the
override and the OSV-Scanner exception go, and `npm audit` reports nothing,
dev dependencies included.

The UI looks the same, checked element by element. The UI uses Tailwind for
its reset (preflight) and one utility (`animate-spin`); the rest is its own
CSS. With the CSS that `main` builds (v3) and v4's swapped in the same page,
every element's computed style (colours, borders, fonts, cursor, spacing,
sizes) was compared on the dashboard, the new-report dialog, Policy,
Settings, Review, Graph and Coverage, on a real report, in the light and dark
themes: about 8,000 elements per theme, no difference. Four of v4's reset
changes are set back to v3's values in `index.css`: a border with no colour
of its own is gray-200 again (not the text colour), placeholders gray-400,
an `<option>` keeps the browser's padding, and a disabled control the
default cursor.

`tailwind.config.js` and `postcss.config.js` are gone: the fonts are in
`index.css`'s `@theme`, and the sources Tailwind scans are named there, so
it does not read `public/` (the vendored graph viewer). Tailwind 4 needs
Chrome or Edge 111, Safari 16.4 or Firefox 128, or later (docs/web-ui.md).

### Added

#### The API tested against its own OpenAPI schema (Schemathesis), 2026-10-10

`tests/test_api_schema.py` sends every API operation requests generated
from the schema FastAPI publishes: valid ones, and ones that break a
declared constraint. Each response must not be a server error and must
match its declared schema. Generation is derandomized, so the test is as
deterministic as the rest of the fast tests (ADR-0071); it runs in about
30 s, against a disposable database holding one reviewed job. URL
capture, corpus sync and rebuild, and the progress stream are left out:
they reach the network, the corpus clones, or never end. TESTING.md
describes it.

Its first run found one defect: `GET /api/jobs/{job_id}/relationships/valid-types`
was published without its `job_id` parameter, an OpenAPI schema that
generated clients reject. The route now declares it; it answers as before.

`schemathesis` 4.30.1 joins `requirements-dev.txt`; the CI lock gains it
and 11 dependencies, every other pin unchanged.

### Security

#### The TLS proxy: forward secrecy, and no more MD5 password entries, 2026-10-10

Found while answering the OpenSSF Best Practices criteria, and checked
against the compose proxy image (`nginx-unprivileged:1.31-alpine`, pinned)
with `curl` and `openssl s_client`:

- **TLS 1.2 accepted suites without forward secrecy.** With no
  `ssl_ciphers`, nginx's default also took RSA key exchange
  (`AES256-GCM-SHA384`) and CBC with SHA-1 (`AES128-SHA`). The proxy now
  offers ECDHE with AEAD ciphers only, Mozilla's "intermediate" list
  without DHE. Both suites above are refused; ECDHE and TLS 1.3 still
  connect.
- **The docs wrote proxy passwords as APR1**, an MD5-based scheme
  (`openssl passwd -apr1`). They now give bcrypt, cost 12
  (`htpasswd -nBC 12`), or SHA-512-crypt (`openssl passwd -6`) where
  `htpasswd` is missing. The image reads both (`$2b$`/`$2y$` and `$6$`
  entries: 200 with the password, 401 without). An existing `$apr1$`
  entry keeps working until it is replaced.

### Documentation

#### OpenSSF Best Practices: the answers, and what they asked for, 2026-10-10

`docs/openssf-best-practices.md` answers the 67 "passing" criteria with
their evidence, ready to enter on bestpractices.dev. Four MUST criteria wait
for the first versioned release. Three gaps were closed in the repository:

- the README says where bugs and feature requests go (*Feedback and
  contributing*);
- CONTRIBUTING.md says how a change gets in: issue, branch, pull request,
  the required checks, review, with tests in the same change;
- SECURITY.md says what happens to a private report: a first answer within
  14 days, then a fix, the advisory and a CHANGELOG line.

#### ADR-0078's repository settings, as applied, 2026-10-10

The maintainer applied the settings ADR-0078 left to them (items 8–11);
the ADR's last amendment records them as read back through the API. `main`
now takes changes only through a pull request whose 13 required checks
pass, with a CodeQL gate on the alerts a pull request adds (medium severity
or higher). Private vulnerability reporting, secret scanning with push
protection, and required SHA-pinned actions are on. Three choices differ
from the ADR's Decision, each with its reason: Dependabot security updates
stay on, Grype does not gate the merge, and branches need not be up to
date. SECURITY.md describes the protected branch.

#### Every file names its copyright and licence (REUSE), 2026-10-10

The repository carries files from other projects, and nothing listed them
in one place. It now follows the [REUSE](https://reuse.software)
specification 3.3, and `reuse lint` runs in CI's fast tests:

- `REUSE.toml` gives each file its copyright and licence: Apache-2.0 for
  CTIParsor's own files, an override for each set of copied files.
- `LICENSES/` holds every licence text in use, MITRE's ATT&CK and CAPEC
  licences included (split from `mitre/cti`'s `LICENSE.txt`).
- `THIRD_PARTY_NOTICES.md` lists the copied files with their source,
  copyright, licence and whether they were modified. Each file listed as
  unmodified was compared byte for byte with its source.

What the inventory found:
- **The 27 STIX icons are EclecticIQ's, under CC BY-SA 4.0**, not "official
  OASIS" icons as `docs/development.md` said. So are the 52 graph icons
  that OASIS's viewer ships (by Bret Jordan). CC BY-SA asks for
  attribution, and the image ships the UI: `.dockerignore`, which kept every
  `*.md` out of the image, now lets `THIRD_PARTY_NOTICES.md` in.
- **MITRE's licences ask every copy to reproduce MITRE's copyright
  designation**, for the ATT&CK and CAPEC data in `pipeline/data/` and
  `frontend/public/mitre_index.json`. The notices reproduce it.

`reuse` 6.2.0 joins `requirements-dev.txt`; the CI lock gains it and four
dependencies, every other pin unchanged.

### Fixed

#### ruff's bugbear rules (B), and the GLiNER batch they caught, 2026-10-10

`ruff check` now runs flake8-bugbear on the whole repository, tests and
scripts included. Of its 57 findings, 52 were fixed and none carries a
`noqa`; the other 5 were FastAPI declarations (last paragraph).

- **Stage 2e could drop the last chunks of a batch.** GLiNER's batch answer
  was zipped against its chunks. An answer with fewer lists than chunks,
  such as the flat list a one-chunk call returns, then stood for the first
  chunk, and the other chunks' entities were lost without a log line. Such
  an answer now takes the existing path that asks the model one chunk at a
  time (`test_a_batch_answer_short_of_its_chunks_is_retried_per_chunk`).
- **Every `zip()` over parallel lists says `strict=True`** (B905): Stage 3's
  chunks and their entities, Stage 4's dates and their ledger decisions,
  database rows, the retrieval corpus, the AnnoCTR BIO tags. A length
  mismatch now raises instead of truncating. Two test assertions,
  `all(... zip(bbox, expected))`, passed on an empty bbox; they no longer do.
- **`raise` inside `except` names its cause** (B904): `from exc`, as
  `api/routes/ingest.py` already did, and `from None` where the rejection
  is not caused by the exception being handled.
- Duplicate entries in `DOMAIN_STOPWORDS` (B033), loop variables nothing
  read (B007), and a closure over loop variables in `promotion.py` (B023,
  harmless there, now a `functools.partial`).

FastAPI's `Depends`, `File`, `Form` and `Query` defaults are declared
immutable calls (`pyproject.toml`): they declare parameters (B008).

#### Stage 2 network indicators: IPv6, sentence-final IPv4, half-bracket defangs, 2026-10-10

Three recall defects in `pipeline/stage2_extraction.py`, each there since the
first commit or close to it. Measured on AnnoCTR's 400 texts, old against
new: +22 IPv4, 13 truncated lab52 domains now whole (`1.duckdns` →
`1.duckdns.org`), 11 defanged URLs now refanged, no URL or email lost.

- **No IPv6 address was ever extracted.** The code called
  `iocextract.extract_ipv6s(text, refang=True)`; the function takes no
  `refang`, so it raised `TypeError` on every report, and the
  `extract_urls` / `extract_emails` calls after it in the same `try` never
  ran either. The IPv6 call is fixed and its candidates are validated:
  iocextract's pattern is loose (in AnnoCTR: 101 candidates, all clock
  times, MAC addresses or a byte fingerprint). The URL and email calls are
  removed, not revived: turned on, they added 244 URLs (mostly copies of
  regex hits with Markdown escapes or a trailing slash) and 39 "emails"
  such as `i7-6700hqcpu@2.60ghz`, each of which hid its host from the
  domain list — `avsvmcloud.com`, SUNBURST's C2, among them.
- **An IPv4 address that ends a sentence was dropped.** The trailing guard
  meant to refuse a fifth octet (`192.168.1.1.5`) refused any following
  `.`. It now refuses `.` followed by a digit only; 5 C2 addresses in
  AnnoCTR. The same change lets through two version strings that end a
  sentence (`1.6.0.27.`), the kind of match the pattern already made
  mid-sentence.
- **One-bracket defangs were not refanged.** `www.destroy2013.]com`,
  `107.150.112.]250`, `evil[.com` — 9 AnnoCTR texts, all lab52 — gave no
  indicator or a truncated one. `refang` now restores a dot written with
  one bracket between two alphanumerics, so `[.NET]` stays as it is.

### Security

#### ruff's bandit rules (S) on shipped code, 2026-10-10

ADR-0075's "Not done" item. Every finding in shipped code was fixed or now
says why on a `noqa: Sxxx — reason` line. Four were worth fixing:

- **The worker's liveness file is never followed through a symlink.**
  `touch_alive` opens it with `O_NOFOLLOW`: on a host install `/tmp` is
  shared, and another user's link at that name made the worker create its
  target.
- **`git merge-base` receives only commit ids.** A stored bundle revision
  shaped like an option (`--output=…`) used to reach git.
- **The vision providers' URLs must be http(s).** A `file:` base URL in the
  settings could read local files.
- **Two `assert`s in the orchestrator became explicit errors**: `python -O`
  drops asserts.

Not enforced:
- S608 (SQL built from a string) is left to CodeQL's `py/sql-injection`.
  All 31 sites interpolated `?` lists or identifiers fixed in the code.
- Tests, scripts and fuzz targets are exempt.
- `BLE001` stays off. Of its 126 sites, 18 return a fallback without
  logging: those are the ones to review (ADR-0075).

### Security

#### The UI's build tools: source-map-js and postcss-selector-parser, 2026-10-10

Dependabot raised two alerts, and Scorecard's scanner found the same two in
`frontend/package-lock.json`. Both are in the UI's build tools only (`"dev":
true`): neither is in the built UI nor in the image.

| Package | Advisory | Fix |
|---|---|---|
| source-map-js 1.2.1 | GHSA-68fv-2mgg-jv7q, high: event-loop DoS through section offsets | 1.2.2, within the existing ranges (lock only) |
| postcss-selector-parser 6.1.4 | GHSA-rj75-hqrm-r3gf, moderate: quadratic selector parsing | an npm override to `^7.1.6` (`frontend/package.json`) |

Tailwind CSS 3 asks for postcss-selector-parser 6.x, and its last 3.x
release still does. The override is checked:

- `npm run build` gives a `dist/` byte-identical to the build without it;
- `npm run check` passes (lint, typecheck, 141 tests).

`docs/dependencies.md` says why the override exists and when it goes: with
Tailwind CSS 4, which also removes braces, the one accepted npm advisory.
`npm audit` now reports only braces, and the Scorecard-equivalent scan
reports nothing.

### Documentation

#### The containers: their code, their ports, their traffic, 2026-10-10

The README's "How it works" gains a **Containers** view: a diagram of the
containers, their networks and ports, a table of what each one runs, and a
link to the details. `docs/architecture.md` §2 gains three views, each checked against
`compose.yaml`, the `Dockerfile` and the code:

- **What each container runs and the code in it.** One application image
  holds all of the project's code. `app`, `worker` and `bootstrap` start
  it with different commands. The other services are upstream images,
  configured by files from `docker/`. It also says why only one image is
  published: the API and the workers must run the same version, because
  both migrate the schema and share the job rows (ADR-0044, ADR-0077).
- **Who talks to whom:** network, protocol and port for each flow.
- **What leaves the host:** destination, from which container, when, and
  the setting that turns it off.

Corrected on the way:

- PostgreSQL 18, not 17, and the `pg-data-18` volume.
- The diagram now shows bootstrap's downloads, the LLM on the host, and
  the calls `app` makes when it finalizes a report.

It also records a defect found while tracing the traffic. The image has no
STIX schemas, so every Stage 5 run downloads them from GitHub, fails to
install them on the read-only filesystem, and leaves the bundle
`unverified`.

#### The fuzzers are required checks; what the docs left out, 2026-10-10

- **The four fuzz jobs are required checks on `main`.** This is recorded in
  ADR-0078's amendment, ADR-0081 and `fuzz.yml`. A fuzzer failure is fixed
  before the merge, and its input joins `fuzz/corpus/<target>/`, where the
  fast tests replay it.
- **TESTING.md.**
  - It did not mention fuzzing (ADR-0081). It now has a section on it, and
    `test_fuzz_targets.py` in the coverage map.
  - Its CI list named four jobs and said the image waits for three. It now
    lists all seven jobs and the three other workflows. The image waits for
    four: the dependency audit too.
- **CONTRIBUTING.md.** For a test skipped on a missing import, it said to
  install the dependency in the CI job. Since ADR-0080 it goes in
  `requirements-ci.txt`, then `make lock`. A `pip install` in a workflow
  would bypass the hashes.
- **`/api/health`** is in `docs/api.md`: 200 when the job store answers, 503
  when it does not.
- **Two variables documented nowhere.** Both are now in `.env.example` and
  `docs/configuration.md`:
  - `DB_MIGRATION_LOCK_TIMEOUT_S`: how long a starting process waits for
    another one's migration, 600 s by default;
  - `WORKER_ALIVE_FILE`.
- **Fixed: `WORKER_ALIVE_FILE` and the worker's healthcheck.** The compose
  healthcheck read a fixed path, so setting the variable made the worker
  unhealthy. It now reads the same variable as the worker.
- **`docs/dependencies.md`** lists react-pdf (pdf.js, the Source tab's PDF
  viewer), atheris and httpx.

#### What Scorecard still scores low, and the quarterly routine's locks, 2026-10-10

- **ADR-0078, amendment.** The Scorecard workflow and ADR-0078 named
  Fuzzing among the checks a one-maintainer project scores low by
  construction. Fuzzing scores 10 since ADR-0081. Only Code-Review and
  Contributors are low by construction. The amendment lists every check
  below 10, why, and what raises it.
- **Signed-Releases.** It is not scored while there is no GitHub Release.
  A Release without a provenance file or a signature among its assets
  would score 0. The amendment says so, and which files count.
- **Settings checked through the API.** Private vulnerability reporting is
  off, so SECURITY.md's reporting link does not work for an outside
  reporter. The `main` ruleset exists but is disabled.
- **The quarterly routine (`docs/dependencies.md`).**
  - It reviewed and committed only the image's lock. `make update-deps`
    rewrites all five, and CI's lock follows the image's versions. It now
    commits every lock, and so does the hint `make update-deps` prints.
  - New step: review the accepted vulnerabilities, and move their
    `osv-scanner.toml` review dates.

### Security

#### Scorecard: the accepted vulnerabilities and the last unhashed pip install, 2026-10-04

OpenSSF Scorecard still found two vulnerabilities and one pip install without
hashes.

- **Two vulnerabilities SECURITY.md already settles.** Scorecard scans the
  manifests with OSV-Scanner, which reads neither SECURITY.md nor
  `.grype.yaml`. It reported:
  - braces 3.0.3 in `frontend/package-lock.json`, accepted: build-time only;
  - diskcache, although no lock lists it any more. OSV-Scanner resolves
    `requirements-ci.txt`, a list of ranges, through pySigma's declared
    dependencies.

  Each is now listed, with its reason, in the `osv-scanner.toml` next to its
  manifest (the root, and `frontend/`), until 2027-01-04. After that date
  Scorecard reports it again, for a new review. pip-audit, npm audit and
  Dependabot do not read these files.
- **uv, installed by hash (ADR-0080, item 7).** `make lock` installed uv
  with a bare `pip install uv`, the one pip install left without a hash. It
  now installs uv from its own hashed lock, `requirements-uv.lock.txt`
  (uv 0.12.23). `make lock` regenerates that lock, and the dependency-audit
  job audits it with the other locks.

#### The image scan skips the CVEs SECURITY.md accepts, per version, 2026-10-04

Three CPython 3.14.8 CVEs have no fix in a 3.14 release and cannot be
reached from CTIParsor: poplib, the `TemporaryDirectory` race, and the
`tarfile` link fallback. SECURITY.md already accepted them.

Until now they could only be dismissed by hand, alert by alert. They are now
listed in `.grype.yaml`, which the image scan reads, each with its reason
and tied to python 3.14.8 exactly. The scan stops reporting them, and the
three alerts close at the next scan of `main`. When the image moves to
another Python, the rules stop matching and Grype reports them again.

#### diskcache is no longer shipped, 2026-10-04

diskcache 5.6.3 has an unfixed unsafe-pickle CVE (PYSEC-2026-2447).
Dependabot raised it twice, once per lock. Until now it was accepted in
SECURITY.md. It is now **removed** from the image and from CI:

- **Why it can go.** pySigma declares it, but only its ATT&CK and D3FEND
  data cache imports it, which CTIParsor never loads.
- **How.** The locks omit it, and every install of them is `--no-deps`.
- **Guard.** A test checks that the Sigma gate passes a rule with ATT&CK
  tags without loading it.

pip-audit no longer needs an `--ignore-vuln`.

### Fixed

#### The test run's warnings on Python 3.14, 2026-10-04

- **16 `ResourceWarning: unclosed database`.** Since Python 3.13, an sqlite3
  connection that is garbage-collected while open reports it.
  `tracemalloc` traced them to two test helpers that never closed their
  stand-in databases: 10 from `tests/test_technique_idf.py::_db`, 6 from
  `tests/test_db_transaction.py::_conn`. Both now close what they opened
  after every test, failed or not. The warnings showed up in unrelated
  tests, wherever the garbage collector ran.
- **slowapi's `asyncio.iscoroutinefunction` deprecation.** slowapi is the
  API's rate limiter; this call is removed in Python 3.16, and the latest
  release, 0.1.10, still makes it. The tests filter that one warning, scoped
  to slowapi's module. ADR-0079 records that the image cannot move to 3.16
  until slowapi is fixed or replaced.

### Security

#### Fuzzing the code that reads attacker input (ADR-0081), 2026-10-04

Four Atheris fuzzers (`fuzz/`) target the code that reads what the report's
author controls:

- report text (refang, extraction);
- dates;
- the gates quoted rules pass before OpenCTI (Sigma, Suricata, Snort, YARA
  through libyara, STIX literals);
- the enclosure that keeps report text from closing its block in an LLM
  prompt.

Each target checks its own invariant. A crash, an input slower than 10 s or
a memory blow-up also fails the run.

They run 60 s each on every pull request and 10 minutes weekly (the
`Fuzzing` workflow), and the failing input is uploaded. A seed test keeps
them alive in the ordinary suite. A first two-minute run per target tried
1.1 million inputs on the parsers and 23.5 million on the enclosure, and
found nothing.

#### Every pip install checks hashes (ADR-0080), 2026-10-04

The image, CI and the audit now install with `pip install --require-hashes`,
from four locks `make lock` writes:

- the image's own, from PyPI;
- torch's CPU build, from the PyTorch index;
- CI's fast-test set, at the image's versions;
- pip-audit.

**The first hashed build caught the image taking markupsafe 3.0.3 from the
PyTorch index**, whose copy is not PyPI's file. The two indexes are no longer
mixed at install time. torch is installed alone from its index first; then
everything else comes from PyPI only, with the hashes PyPI publishes (the
resolver had recorded the PyTorch copies' hashes for markupsafe, jinja2 and
colorama).

Other changes:

- CI's three installs become one.
- The audit also covers CI's tools and the scanner itself.
- The image no longer upgrades pip without a hash: Python 3.14.8's bundled
  pip, 26.2.1, is current.

#### What OpenSSF Scorecard found, 2026-10-04

The first Scorecard run scored 6.9/10. This entry covers its two checks that
code can fix.

- **Vulnerabilities: 5.** Three were not in the shipped versions:
  - The lock already installs pytest 9.1.1, python-dotenv 1.2.3 and
    sentencepiece 0.2.2. But `requirements.txt` still allowed the
    vulnerable releases (`>=8.0.0`, `>=1.0.0`, `>=0.1.99`), and Scorecard
    reads the ranges. The minimums are now the fixed releases (9.0.3, 1.2.2,
    0.2.1); the lock does not change.
  - The other two have no fix. diskcache was already accepted. braces is a
    build-time-only dependency of the UI, now accepted in SECURITY.md.
- **CPython 3.14.8: 3 CVEs reported by Grype, all unreachable and accepted.**
  - Two are fixed only in 3.15.
  - The third, the `tarfile` link fallback, is fixed in 3.12.15 but not yet
    in a 3.14 release. The corpus sync never extracts a link.
- **Download-then-run: 3.** These were false positives: smoke-test and
  offline-check scripts piped `curl` of the local API's JSON into
  `python3 -c`. They now fetch first, then parse.

#### Python 3.14 (ADR-0079), 2026-10-04

The image, CI and the lock move from Python 3.12.15 to 3.14.8.

- **CVEs.** 3.14.8 clears five of the seven Python vulnerabilities Grype
  found; the other two are fixed only in 3.15 and not reachable from
  CTIParsor.
- **Dependencies.** onnxruntime goes from 1.20.1 to 1.30.0: the old version
  could not install on 3.14. Nothing else in the lock changes version.
- **yara-python.** It has no 3.14 wheel, so the image compiles it, with
  OpenSSL. Without OpenSSL the build drops the `hash` module and PE
  signatures without an error, and the YARA gate would then refuse rules
  OpenCTI accepts. A test now checks those modules are present.
- **Smoke test.** `scripts/docker_smoke.sh` runs in its own compose project
  (`ctiparsor-smoke`). On the default project, `ctiparsor`, its `--clean`
  deleted a local install's database and state volumes.

#### The image scan's first findings, 2026-10-04

Grype's first run (ADR-0078) reported 14 vulnerabilities with a fix in the
image:

- **pip (6, the image's highest at high).** They were in the base image's
  own pip, under `/usr/local`, which the application never uses: it runs
  from `/opt/venv`, whose pip the builder upgrades. That pip is now
  uninstalled from the runtime image.
- **libpcre2 (1, high).** The runtime stage now runs `apt-get upgrade`
  before installing its packages. A digest-pinned base image otherwise
  receives Debian's security updates only when Dependabot next bumps it.
- **Python 3.12.15 (7).** These are fixed in Python 3.13 and later only:
  base64 decoding, imaplib, poplib, `tempfile.TemporaryDirectory`,
  `http.cookies`, `pkgutil` (the last one disputed). None of these is
  reachable from CTIParsor; the only use is `TemporaryDirectory` in a
  measurement script. They stay open until the image moves to a newer
  Python.

Dependabot's one alert, diskcache, has no fix and is accepted in
SECURITY.md.

#### Pinned workflows, an image scan, and what the settings must add (ADR-0078), 2026-10-04

- **Pinning.** Every GitHub Action is pinned to a full commit SHA, with its
  version as a comment so Dependabot keeps both current. Anchore had stopped
  moving its major tags in March: `anchore/sbom-action@v0` was running a
  release six months old.
- **Tokens.** Workflow tokens are read-only unless a job asks for more, and
  no checkout leaves its token in `.git/config`.
- **New checks:**
  - CodeQL also analyses the workflows (`actions`);
  - Grype scans the image's operating-system packages, which no other check
    saw, and sends the CVEs that have a fix to Code scanning;
  - dependency review fails a PR that adds a dependency with a high-severity
    vulnerability;
  - CI runs every Monday, so vulnerabilities published since the last push
    are found without one.
- **Scorecard.** OpenSSF Scorecard rates the repository weekly; the badge is
  in the README.
- **Reporting.** SECURITY.md links the private advisory form.
- **Settings, applied by the maintainer:**
  - Dependabot alerts (security updates stay off for the uv lock);
  - private vulnerability reporting;
  - a `main` ruleset: pull requests only, required checks, no force-push,
    CodeQL high-severity gate;
  - after this merge, required SHA pinning.

#### CodeQL's first findings triaged, 2026-10-04

The 25 alerts CodeQL raised when it was switched on (ADR-0075):

- **Job ids in file names and logs (11).** `DELETE /api/jobs/{id}` and
  finalize built file paths and log lines from the id in the URL. Both now
  use the id the database holds, a uuid the server generated. A request that
  names no job never reached the files, but a `%0A` in the URL could forge a
  log line.
- **Corpus sync errors (1).** The Settings page received the raw exception
  text: server paths and OS messages. It now says what failed ("download
  failed", "not a tar archive", "git is not installed"…). The text goes to the
  server log, on one line.
- **`stix-viz` page (1).** It fetched and drew whatever URL `?bundle_url=`
  named. It now only takes this app's `/api/jobs/<id>/bundle`, with the id
  URI-encoded so it cannot step out of its path segment (`../`).
- **Tests (9).** CodeQL no longer scans `tests/`: it is not shipped, and its
  `"evil.com" in urls` asserts and `(a+)+$` are the attacker input the tests
  are for.
- **Polynomial regexes (3): ten slow regexes, rewritten.** CodeQL pinned
  them on three call sites that use other, linear regexes: it cannot tell
  which regex `compile_pattern` returns. The ten regexes it named are linear
  under re2, which the image and CI install. Under stdlib `re` (a source
  install or a dev venv without google-re2), they were quadratic, and the
  YARA rule header was cubic: 110 s on one line of 8,000 tabs. The affected
  inputs:
  - the refang pass over report text (`\s{1,16}` before a spaced `[.]`);
  - quarter and half dates;
  - YARA rule headers, meta and string lines;
  - the edge-stripping of advisory tokens and the literals of an indicator
    pattern (now short loops).

  Results are unchanged on 30,000+ random inputs per regex, every rewritten
  pattern still compiles with re2, and `tests/test_linear_regexes.py` holds
  each one under one second on CodeQL's input with stdlib `re`.
  `requirements-api.txt` still said `pip install re2`, the abandoned package
  that does not build on Python 3.12+; it now points to google-re2.


#### A verifiable supply chain (ADR-0075), 2026-10-03

The Dockerfile's base images are pinned by digest, like compose's. A blocking
`dependency-audit` CI job runs `pip-audit` on `requirements.lock.txt` (the
versions the image installs; `make audit` used to scan the ranges and never
failed) and `npm audit` on the UI's production packages; the image is
published only after it passes. One known vulnerability is accepted, with
its reason, in SECURITY.md: diskcache 5.6.3 (PYSEC-2026-2447), which
CTIParsor never loads. CodeQL scans the Python and the TypeScript. Each
image pushed to GHCR gets a CycloneDX SBOM and two signed attestations
(build provenance, SBOM): `gh attestation verify oci://ghcr.io/stixaly/ctiparsor@<digest>
-R Stixaly/CTIParsor`. Dependabot proposes updates for actions, images and
npm; Python stays on `make update-deps`.


#### Report text reaches the model as delimited data, nothing is redacted (ADR-0074), 2026-10-03

A report containing `<|im_end|>` or `<|im_start|>system` produced the real
chat-template tokens on the vLLM server (checked on Qwen3.8; `<think>` and
`<tool_call>` too): the sanitiser never touched them. Meanwhile it deleted
intelligence — `[REDACTED]` from "ignore" to "prior" in a description of
environmental keying, `<iframe src=…>` with its URL — and let any synonym or
other language through (B 8.2.3). Every prompt that embeds report text now
encloses it between `<<<REPORT n>>>` / `<<<END REPORT n>>>` markers named by
the system prompt (spotlighting; `n` is a hash of the text, so prompts stay
reproducible). The sanitiser removes invisible characters, defuses chat
markup with a space, and deletes nothing else; both are counted in the stage
report. **Every prompt fingerprint changes.**

#### The API answers only to its own hosts and refuses cross-site writes, 2026-10-03

Reproduced by the October 2026 audit (B 8.2.1): any `Host` header was
accepted (DNS rebinding reads and edits every report as same-origin, even
over an SSH tunnel) and a multipart `POST /api/upload` from a foreign origin
created a job (CSRF: no preflight on a simple request). `api/main.py` now runs
Starlette's `TrustedHostMiddleware` on `API_ALLOWED_HOSTS` (default
`localhost,127.0.0.1,[::1]`; **list the public name or address you reach the
app on**, see docs/deployment.md) and answers 403 to a mutating request the
browser marks `Sec-Fetch-Site: cross-site` or stamps with a foreign `Origin`.
curl, scripts and the nginx `proxy` profile are unaffected.
`tests/test_api_hosts.py`.

#### Corpus git remotes: https on a public host only, 2026-10-03

`POST /api/settings/corpora` accepted `file://`, `ssh://`, `git://` and
internal addresses as a `git` remote and `git clone`d them on the server
(B 8.2.2). The remote now goes through the same `validate_url` policy as a
tarball, and git itself is locked to https (`protocol.allow=never`,
`protocol.https.allow=always`, `GIT_ALLOW_PROTOCOL=https`, no redirects, no
terminal prompt) for the API and the CLI sync alike. A private corpus over
SSH is cloned by hand and registered with its `path`.

#### A TLP marking is never guessed (ADR-0073), 2026-10-03

`TLP:AMBER`, `AMBER+STRICT` or any unknown value fell back to TLP:CLEAR, and
`STIX_TLP=TLP:AMBER` with no level on the job shipped an unmarked bundle
(B 8.1.3). One function now normalises the level (`TLP:` prefix, WHITE →
CLEAR) and raises on anything else; the API, the worker and the CLI refuse to
start on a bad `STIX_TLP`; the default is **AMBER** (set `STIX_TLP=clear` to
keep the old one). AMBER+STRICT is a fifth level, shipped the way OpenCTI
exports it, with OpenCTI's own id.

### Fixed

- **Stage 2 was quadratic in the size of the report** (B 8.1.1):
  `iocextract.extract_ipv4s`, 99 % of Stage 2's time and ~4 min for a
  5,000-address appendix, was redundant with `_IPV4_PATTERN` and is gone;
  `tests/test_stage2_performance.py` holds 200 KB with 5,000 IPs under 2 s.
- **Stage 3b accepted the neighbouring identifier** (B 8.1.4): UNC4763 for
  UNC4736, APT2 for APT28, BlackBasta for BlackCat. Names with a digit, under
  8 characters or single-token are matched exactly on word boundaries; fuzzy
  matching stays for multi-word names OCR split. `tests/test_stage3b_confusables.py`.
- **CLI bundles had no actors, malware or tools** (B 8.1.2): Stage 4 reads
  the LLM's lists, the worker rebuilt them from the job store, the CLI did
  not. `pipeline/named_entities.py` adds the detectors' names on both paths.
- **Stage 4 dropped Indicators and CourseOfActions silently** (B 8.1.9): each
  failure is now a `dropped / build_failed` ledger entry with the error.
- **No exception is swallowed without a trace in the code that ships**: the
  20 remaining `except Exception: pass` of `pipeline/` and `api/` log, record
  or catch a narrower error. The ones that lost data said nothing at all: a
  finalize whose stored LLM result no longer parses rebuilt a bundle with no
  techniques, campaign or targets; stored entity rows and relationship dates
  that no longer validate were dropped; a corrupt stored policy showed the
  factory default as if it were saved; a markitdown failure fell back to plain
  text with no word about the lost tables; the run manifest wrote `None` for
  the prompt fingerprint without saying why. ruff now enforces S110/S112
  (`pass`/`continue` in a broad handler) outside `scripts/` and `tests/`; the
  four handlers left say why on their line.
- **Compose images are pinned by digest**; `capture-proxy` was
  `ubuntu/squid:latest` (B 8.2.6) and is `6.6-24.04_edge` (24.04 LTS; `latest`
  pointed at 25.04, end of life).
- **Documentation figures taken from papers say so** (B 8.9.1): aCTIon's
  27% → 8%, CyNER's model-card F1, SecureBERT-Plus's +8–12% (ADR-0023 found no
  gain; no longer recommended), the ~40% estimate; `check_doc_claims.py` fails
  on a figure stated without its source. `docs/deployment.md` no longer
  describes a CORS setting that was removed.
- **The extraction prompt offered a verb STIX does not have** (B 8.1.6): the
  user template said `originated-from`, which Stage 4 shipped as
  `related-to`. The template says `originates-from`, model output is
  normalised (`originated-from`, `attributed_to`, `communicates with`), and a
  test holds every prompt's verb list to `STIX_RELATIONSHIP_TYPES`.
- **The extraction prompt described its inputs with stale figures and
  reliability claims** (B 8.3.4): "1,792 known malware families … with high
  precision", "XLM-RoBERTa" (CyNER is DeBERTa-v3), techniques found "with
  high cosine-similarity confidence" (measured precision 0.16). It now says
  what each pass proposed, nothing about how good it is.

### Changed

#### The database knows its version; every start brings it up to date (ADR-0077), 2026-10-04

`init_db()` used to replay an idempotent DDL list at each API start: no
record of what a database had, no way to rename, split, retype or rewrite
data, backfills forever, no defence against an older image on a newer
schema, and a worker that relied on the API starting first. The schema is
now a history, `api/migrations/v0001`–`v0009`, rebuilt from git one version
per schema-changing commit since the first PostgreSQL job store (ADR-0045),
each with its statements, an optional data step and its own verification.
**The API, every worker and `bootstrap` bring the database to the code's
version at start**, under an advisory lock (whoever starts first migrates,
the others wait), one transaction per version, verified before it is
recorded in `schema_migrations`. A database created before the history is
recognised version by version, without a change; a database newer than the
code, or an applied migration edited since, stops the start with what to do.
`python -m api.migrate status | up | check`. How to add a version:
docs/development.md, "Database migrations".

#### Frontend toolchain: Vite 8, plugin-react 6, vitest 5, jsdom 30, TypeScript 6.0, 2026-10-04

The Dependabot PRs for the frontend, applied together because they depend on
each other: `@vitejs/plugin-react` 6 requires Vite 8 (the Rolldown-based
bundler), vitest 5 runs on it, and jsdom 30 is its test DOM. `@types/node`
moves to 24 (vitest 5 wants 22 or later), plus the minor and patch group
(react-query, react-router, testing-library, autoprefixer, postcss).
TypeScript goes to **6.0.3, not 7**: typescript-eslint, even its canary,
accepts TypeScript < 6.1, so 7 would drop the lint. TypeScript 6 checks
side-effect imports and no longer loads every `@types` package by default:
`src/vite-env.d.ts` references Vite's client types (CSS imports), and the one
test that reads files references Node's. `npm run check` (lint, typecheck,
141 tests), the production build and `npm audit --omit=dev` pass; the UI was
checked in the browser (dashboard, review, graph, PDF viewer).

#### Relationship dates keep what the source said (ADR-0063), 2026-09-29

A relationship date was the model's own ISO conversion, padded to a 1st of
the month by `pipeline/dates.py`. Nothing checked it, and Stage 3d could
overwrite the only quote that carried it. On 7 real reports (150
relationships), 26 % of relationships were dated. 43 % of the dated bounds
fell on a 1st: "April and June 2026" shipped as `2026-04-01 → 2026-06-01`.
Only 57 % had their year in the relationship's own quote.

- **The model names and places a date; the code reads and judges it.** Each
  relationship carries `times`. Each date there has:
  - the expression copied verbatim;
  - its role (`start`, `end`, `within`, `throughout`, `observed`);
  - the value the code reads from the quote, unpadded (`2021` stays a year);
  - its precision;
  - a status the pipeline computes (`verified`, `ambiguous`, `unresolved`,
    `conflict`) and never takes from the model.
- **The check is strict about quotes and dates.** A quote must be in the
  chunk, on word boundaries (`2021` inside `CVE-2021-44228` is not a date).
  `03/04/2023` stays ambiguous unless its own passage fixes the day/month
  order.
- **Relative dates are resolved by the code, only against a publication
  date.** Sources: the URL capture's page metadata, an HTML file's
  `<meta>`, a "Published …" header line. A PDF's print timestamp never
  resolves "last month". The model no longer sees a reference date.
- **Export is `faithful` by default.** `start_time`/`stop_time` are set only
  from a verified instant. The policy's `temporal_export.mode: "day"` also
  projects a verified day onto the whole day, labelled as such. Every date
  ships in `x_temporal_assertions`. The ledger says per row why each date
  was exported or not (`times`, beside `changes`). The Report gains
  `x_source_published`, and `published` stays the build time.
- **Duplicates keep every date.** "in 2021" and "in 2024" stay two dates;
  the same quote read through two overlapping chunks stays one.
- **Storage and the analyst.** Dates are stored in `relationships.times_json`.
  Rows from before this change become legacy dates of unknown precision,
  never re-interpreted. The review rail takes a date at any precision
  ("2023", "March 2023") and sends only the bound that changed.
- **Measured.** `python -m evaluation.annoctr_time` scores the normaliser on
  AnnoCTR's TimeML layer: on test, 87.9 % of expressions read, and 99.2 %
  right when read.
- **Visible change for consumers.** Month- and year-precision dates no longer
  appear in `start_time`/`stop_time`; they are in `x_temporal_assertions`.

### Fixed

#### STIX ids are OpenCTI's standard ids (ADR-0066), 2026-10-01

**The problem.** Domain objects, indicators and markings were UUIDv5 under the
namespace STIX 2.1 reserves for observables, which the spec forbids (MUST NOT).
The key they were hashed from (`cti:<type>:<name>`) was one only CTIParsor
computed.

**The change.**
- Ids are now computed exactly as OpenCTI computes its standard ids
  (`pipeline/stix_ids.py`, mirroring pycti's `generate_id`). Each type hashes a
  few normalised properties: a technique's ATT&CK id, a sector's name and class,
  an indicator's pattern, a PAP marking's definition.
- Run against OpenCTI's own code, the ids match 15 out of 15.
- A bundle now lands on the objects OpenCTI already holds: the ATT&CK
  technique, the built-in PAP marking, the sector, the country.
- Relationships and the Report keep random UUIDv4 ids.
- Incidents keep a name-only id, because pycti also hashes the build time.

**What does not change.** The validator's `{103}` (UUIDv5 is not UUIDv4) and
`{302}` (no hash on the ATT&CK URL) warnings remain, by choice: OpenCTI's own
exports show both, and MITRE's ATT&CK data has no hash on any of its 37,478
URLs.

**Visible change.** Every SDO, indicator and marking id changes once, at the
next finalize.

#### Review shows what nobody decided; an IoC indicates a technique (ADR-0065), 2026-10-01

**An IoC → technique link never reached the bundle.**
- The relationship form offered all 35 verbs for the pair.
- Stage 4 dropped every observable ↔ attack-pattern edge before routing the
  observable through its Indicator. An accepted `link.ps1 indicates Group
  Policy Modification` was dropped.
- Now `indicates` ships as `indicator indicates attack-pattern`, the form STIX
  2.1 lists. A row written the other way round is turned around, and the ledger
  says so. Other verbs are still dropped.
- The form offers only `indicates` for that pair and says why.
- The form's search also matches ATT&CK ids ("T1484") and shows up to 50
  results instead of 8.

**No relationship was ever offered for review.**
- The pipeline stores every relationship accepted, as `default` (ADR-0058). The
  rail's "pending" tab counted only undecided rows, so it read 0 on every
  report, while every relationship shipped.
- "To review" now counts what no analyst has decided. A `default` chip marks a
  row kept by default, and ✓ confirms it instead of resetting it.
- Rows that share a target are grouped. ✓ all / ✗ all decide a group in one
  call: `POST /api/jobs/{id}/relationships/bulk`, journaled as `human_bulk`.
- What ships does not change.

#### The whole-document relation steps read the whole document (ADR-0064), 2026-10-01

Three steps meant to see past a chunk read only the start of the report. Nothing
failed, so it did not show.

- **The document-level pass (ADR-0057)** allowed 300 000 characters, but
  `_call_llm` cut every prompt to `LLM_MAX_PROMPT_LENGTH` (32 000). The entity
  list and the answer format come after the report text. Past ~30 000
  characters, the model got part of a report and nothing to answer.
  - `_call_llm` now takes a per-call limit.
  - Past a limit, the report text is cut, never the instructions after it.
- **Stage 3d** sent the first 3 500 characters.
  - On the document pass, every claim supported further down was removed: on 7
    real reports, it kept 71 of 336 document-level relations; now 309.
  - On reports over 30 000 characters, the tail of each chunk was never checked.
  - Stage 3f had the same cut.
  - Both now get the whole text they are given.
  - 3d verifies in batches of `STIX_VERIFY_BATCH_SIZE` (40).
  - On the whole report, 3d accepts a second sentence only when it says who the
    first one's subject is. A chain through a third entity does not count.
- **Stage 4c** read the first 6 000 characters. It now sends the passages that
  name either entity (name, alias or ATT&CK id), or the whole report up to
  12 000 characters.
- **The document pass now follows the run's 3d switch**, not only the
  environment.

**Measured on the 7 reports, relations after 3d:**

| | Chunks only (default) | Document pass only | Both |
|---|---|---|---|
| Relations | 195 | 309 | 434 |
| Strict precision | 0.81 | 0.51 | 0.58 |
| Estimated correct relations | ≈157 | ≈157 | ≈253 |

The document pass stays off by default. Before turning it on, see ADR-0064. At
~15 tokens/s, its answer on a 37 000-character report takes 11 minutes, past
the shipped `LLM_TIMEOUT`.

#### An observable keeps the relationships STIX 2.1 defines for it (ADR-0062), 2026-09-28

ADR-0041 routed every observable opposite an SDO through its Indicator
before checking the verb. `malware communicates-with domain-name`, `malware
drops file`, `infrastructure consists-of ipv4-addr`, all relationships the
spec defines on the observable itself, therefore shipped as `related-to` an
Indicator. The mapping ledger showed it on the seeded Industroyer2 report.

- The routing now applies only when the verb is not *listed* for the direct
  pair (`stix_rel_spec.rel_is_listed`). `related-to` is valid between any two
  objects, so it still goes through the Indicator, as ADR-0041 intended.
- The verb judged is the one the direct edge would carry: the row's, or the
  policy's pin for that pair of types. A pinned `malware>domain-name` rule
  reaches extracted rows again; since ADR-0041 its lookup ran on the rerouted
  `malware>indicator` pair.
- The pin engine applies the same rule with the rule's own verb. A rule
  labelled `malware communicates-with domain-name` now emits exactly that
  edge, and no longer needs the domain to have an Indicator.
- Measured on 7 real reports re-extracted into a throwaway database: 3 of 150
  extracted rows no longer lose their verb. Under the Policy page's template,
  304 of 1,245 pinned edges (24 %) had shipped as `related-to` an Indicator,
  and none do now. Rows whose verb is listed for no form of the pair (12,
  e.g. `malware targets ipv4-addr`) still go through the Indicator.

#### Further graphic defects found by a page sweep (N1–N10), 2026-09-28

Found by loading every page at 1024–1440 px, light and dark, with long file
names, hashes and URLs; the app targets 15″–38″ desktop screens.

- **Dashboard**: a long report name was cut mid-line with no ellipsis on its
  Kanban card; it now wraps within two lines ending in "…" (full name on
  hover). In a narrow column the TLP badge and the delete button wrap
  instead of being pushed out of the card.
- **Review**: the document title (the file name) wraps instead of running
  past the column. The pipeline ribbon's file name is one line with an
  ellipsis (it spilled under the stages), and the six stage cards shrink to
  labels, then numbers, as the width requires — below ~1900 px the last ones
  sat behind an unseen horizontal scroll. The breadcrumb keeps the report
  name (≥ 120 px) and shortens "Dashboard" and the status first.
- **Contrast**: the text greys meet 4.5:1 on every background of every
  theme (`--ink-4` carried labels at ~2:1, `--ink-3` sat at 4.3:1), as do
  `--warn` (3.2:1 on Ember) and the teal and rose accents (3.8:1 and 4.4:1
  on Ember). Text on
  accent fills uses `--on-fill` in the Policy segmented controls, the graph
  layout switcher and the coverage checkboxes (white fell to 2.6:1 on the
  dark theme). The Policy "Override" badge and the Detections score pills
  follow the theme (the badge was 1.6:1 on dark).
- **Animations**: the processing dialog's live dot pulses and Review's "not
  found" hint fades in — both named keyframes that did not exist.
- **Coverage**: the tactic columns wrap onto rows instead of a single row
  whose right-hand columns were reachable only through a scrollbar far below.

#### Graphic defects from the interface audit (G01–G27), 2026-09-28

- **Policy**: the "Auto" / "Full auto" colour (`--frost`) was never defined,
  so its buttons, badges and legend lost their fill (white text on nothing);
  it is now a steel blue in every theme. Below 1100 px the editor and the
  preview stack instead of squeezing the editor to 230 px, and the JSON
  dialog fits a low window and scrolls.
- **Graph**: arrow heads end on the target's rim instead of under it;
  parallel and reciprocal links bow apart instead of sharing one line; a
  single node (or one row of nodes) is framed at once and by Fit (it sat in
  the top-left corner). Hiding the last type in the legend hides it — it
  used to show everything again. A rejected link no longer pulls, sizes or
  highlights its nodes. Zooming or panning cancels the automatic fits that
  snapped the view back; accepting a link no longer reshuffles the layout;
  positions of removed entities no longer skew Fit. The canvas re-frames when
  resized, and below 960 px the detail / link panel floats over it.
- **PDF source**: opens fitted to the width, with a "Fit to width" button;
  a page wider than the column (zoomed, landscape) scrolls sideways instead
  of being cut on both edges. Highlights are placed from pdf.js's text layer
  (real glyph widths) instead of an even split per character, which drifted
  by ~20 px in proportional fonts. Picking an entity scrolls to it when it is
  off screen, and the page indicator no longer names the page below the one
  on screen.
- **Source (PDF, TXT/MD)**: accepted entities are underlined solid (✓ in
  TXT/MD), pending ones dashed — they looked the same. Rejected entities stay
  unhighlighted, and selecting one no longer says it is "not found verbatim".
- **Review**: long hashes, URLs and encoded strings wrap in the Text and
  Preview views instead of running under the margin. The Relationships rail
  is capped to the window on every resize (a rail sized on a tall window
  covered a smaller one) and restores its height when the window grows. The
  "Change type" menu is placed from its measured height and scrolls, and the
  "Add as entity" popover never outgrows the window.
- **Settings and Coverage**: corpus actions wrap inside their column; long
  corpus names and licences break instead of squeezing Source to 0 px; the
  technique band wraps into rows instead of leaving its card past ~100
  techniques; the export table's header scrolls with its rows so a classic
  scrollbar no longer shifts the columns; rule metadata wraps.
- **Processing dialog**: Close stays in the header whatever the width, and
  below 760 px the live graph goes under the stage list.
- **Focus**: the Graph and Policy search / filter fields show a focus ring.

#### Review and Dashboard interface, 2026-09-28

- **Narrow windows**: below 1180 px the entity margin, and below 900 px the
  type filters, used to disappear with no way back — an active filter stayed
  applied with its only control off screen. They now open as drawers
  ("Filters", "Entities"), and an active filter is always shown above the
  document ("Showing 2 of 9 · Malware · Clear filter").
- **A server that does not answer is not an empty list**: the Dashboard said
  "Nothing here" with zero counters, and Review showed a report with no
  entities. Both now say the load failed, with Retry; a failed refresh keeps
  the last list and says when it dates from.
- **Opening a report**: when moving it to Reviewing failed, the button did
  nothing. The failure is shown, with Retry and "Open anyway".
- **Status**: the breadcrumb said "For review" whatever the report's status,
  and the background auto-finalize (4 s after each review edit) marked the
  report completed; only "Complete Review" does now.
- **Theme**: the toggle's label names the theme and accent applied (it knew
  only "Dark · amber" and "Warm · oxblood"), and dark → light returns to the
  last light theme instead of Warm.
- **Dark theme contrast**: text on green/red/accent fills is dark there
  (8.6:1 and 6.4:1, was 2.2:1 and 2.9:1 in white).
- **Windows that ran off screen**: the "New relationship" card fits the
  window's width and height (scrolling when needed); the hover actions stay
  inside the window and "Change type" opens toward the larger space with a
  scroll; the shortcut help scrolls; the "New report" dialog scrolls its body
  and keeps its actions on screen.

### Added

#### Where a run's technique errors arise: `evaluation ttp-errors`, 2026-10-03

Splits every gold parent technique of a run into found, retrieved but not
selected, and never retrieved, and every false positive by whether it came
from the candidate list (ADR-0072 step 4: "never retrieved" is a retrieval
problem, "retrieved, not selected" a selector problem). Writes
`runs/<name>/ttp-errors.json` with the most frequent techniques per category;
counts match `score` exactly. Run records now keep the quote of a selection
the code refused, so a refusal can be told apart as missing, too short or not
verbatim.

#### TTPs: retrieve from ATT&CK procedures, select with a quote (ADR-0072), 2026-10-03

Stage 2c emitted a technique for any sentence whose best cosine match cleared
a threshold; on AnnoCTR dev that was 55 % of the predicted techniques at 0.16
precision, and turning it off lifted F1 from 0.339 to 0.488. Its matches also
reached the output through Stage 3c's seeding and told the Stage 3 LLM not to
re-extract them.

- **A procedure corpus.** `python scripts/build_indexes.py --only retrieval`
  builds a versioned, git-ignored corpus: 697 full technique descriptions
  (the old cache embedded the first 300 characters) and 16,653 distinct
  ATT&CK `uses` examples. Links, citations and tags are removed. Actor,
  software and campaign names are neutralised by default (`--keep-names`
  keeps them). Each example keeps the URLs it cites.
- **Hybrid retrieval.** `pipeline/ttp_retrieval.py` ranks techniques (not
  examples) per passage with dense cosine, BM25, min-rank fusion or RRF.
- **`python -m evaluation retrieval`, rewritten.** It measures recall per
  passage, per document and per chunk, at parent level and exact id, with
  the candidate count and an error bucket per miss. On dev, parent recall per
  passage at k=5 goes from 0.33 (today's cache, dense, keyword gate) to 0.77
  (both corpora, RRF). It is 0.95 at k=25. Per capped chunk list (the
  selector's input), 0.45 → 0.86. The 48 MITRE examples that cite AnnoCTR
  reports (28 from test) are excluded, and `evaluation run` does the same.
- **`TTP_MODE=select` (off by default).** Stage 2c only retrieves
  `TtpCandidate`s: never an entity, never in the bundle or the prompt. Stage
  3f makes one call per chunk with the chunk, its retrieved candidates and
  the LLM's own proposals. The code keeps a choice only if its id is a
  candidate and its quote is in the chunk. A failed or unparseable call ships
  nothing: its candidates go to `ttp_review`, and the stage report says so.
  Without an LLM, the old detector runs, labelled "offline fallback, less
  reliable". `TTP_MODE=verify` is today's pipeline, unchanged.
- To decide: the dev runs listed in ADR-0072, compared with the 2c-off run.

#### The graph shows the bundle that ships (ADR-0061), 2026-09-28

The Graph page drew the review rows, never the bundle: on the stored bundles
80–100 % of the edges had no row behind them, and rows were rewritten or
dropped with no trace.

- **Mapping ledger.** Stage 4 records what it did with each entity and
  relationship row — the object or edge it became, what it was merged into,
  each rewrite (verb downgraded to `related-to`, verb set by a pinned rule,
  observable replaced by its Indicator), or why it was dropped (unresolved
  endpoint, alias self-loop, observable ↔ technique, no ISO country, named
  entity the LLM did not list) — plus why every generated object and edge
  exists and what the Stage 4b alias merge removed. Stored beside the bundle
  in `jobs.bundle_ledger_json` (same write), served at
  `GET /api/jobs/{id}/bundle/ledger`. The bundle is unchanged by it.
- **Bundle view** (the Graph page default, remembered per viewer): the
  bundle's objects and links, each link coloured by origin with a toggleable
  legend; rewritten rows in amber; dropped rows and entities drawn as hollow
  dashed ghosts with their reason; a **Differences** panel; clickable edges
  with their provenance (rule, premises, quoted evidence, the rows behind
  them). The review view marks each row with its fate in the bundle.
- **Graph-page edits rebuild the bundle** (4 s debounce, as on the Review
  page); Download runs a pending rebuild first. Before, the Graph page's
  Download served a bundle that ignored its own edits.
- **Changed — `indicator --based-on--> <observable>` directly**: the
  ObservedData wrapper is gone — it stated a sighting at the build time that
  nobody made. Documented as the one project extension to the STIX suggested
  pairs (`stix_rel_spec.rel_is_allowed`); the default validator run passes,
  strict mode reports `{202}`.

#### Fixes from a review of phases 0–2, 2026-09-27

- **Stage 3 checkpoint**: the fingerprint now covers every setting and input
  that changes Stage 3's output; turning 3d/3f verification on, or changing
  the consensus model, no longer resumes results from the other setting.
- **Unusable LLM answers**: an empty answer or one that never parses no longer
  counts as a successful Stage 3 — each extraction call is classed (ok,
  failed request, empty, unparseable), as are the 3d/3f verifications, and a
  Stage 3 with no usable answer is `failed`.
- **Control sample**: a reset to pending is no longer counted as a decided
  (rejected) row in the auto-accept precision.
- **Decision journal**: deleting a report keeps its `review_decisions` rows
  (the cascade contradicted "never deleted").
- **CLI and worker**: the CLI applies the saved relationship policy like the
  worker (`--policy`); the equivalence test compares whole bundles, edges by
  their endpoints, under a non-default policy.
- **Ablations**: 3d, 3f, 4b and 4c are stage ids that can be turned off.
- **Lock file**: documented that it pins versions, not hashes, and why.

#### Evaluation protocol (ADR-0060), 2026-09-27

`python -m evaluation` scores the application's pipeline on document-level
gold data. **AnnoCTR** (120 vendor reports with ATT&CK techniques, explicit and
implicit; official temporal split 70/16/34; data kept in `data/`, CC-BY-SA)
with a per-report registry of the annotated layers, an ATT&CK id mapping that
follows `revoked-by` on gold AND predictions (T1562 → T1685), and a
near-duplicate check across splits. An **in-house set** format and annotation
guide (docs/eval/annotation-guide.md) for our own reports, scored from the
original file: IoCs, relationships, negative cases (negated behaviours,
recommendations, generic examples), agreement between two annotators.
Metrics: parent-level TTP P/R/F1 (primary), per-document averages, recall of
explicit vs implicit techniques, strict and lenient entities, evidence split
into "quote exists", "quote on the annotated passage" and a human-judged
sample for "quote supports the claim"; **paired bootstrap** between two runs on
the same documents; Stage 2c candidate recall at several k. Decision rule fixed
before any test comparison (docs/eval/README.md).

Two changes in the pipeline came out of the first runs:

- **Stage 3 counts provider calls and failures.** The first baseline found
  every Stage 3 call answered 404 — the `.env` model name lacked the
  `Inferact/` prefix the vLLM server serves — while Stage 3 reported success
  and bundles came out without any LLM content. Stage 3 is now `failed` when
  all its calls fail (and reports partial failures), so the benchmark stops and
  the job's stage report says so.
- **`LLM_TEMPERATURE` / `LLM_SEED`** (unset = unchanged: the provider's own
  sampling). Recorded in the run manifest and the checkpoint fingerprint.

#### Measurement, ingestion and CI fixes, 2026-09-27

- **NER score.** A partial match ("Cobalt" for gold "Cobalt Strike") added 0.5
  to TP and nothing to FP or FN, so it scored P = R = F1 = 1.0; predictions were
  matched greedily in input order, and the per-type table let two predictions
  both match one gold entity. The score is now strict by default (a partial
  pair is a FP and a FN) over a one-to-one matching, with a separate lenient
  line and a `partial` column. `scripts/verify_ner_scorer.py` replays the old
  scorer to prove every new test would have failed against it.
- **DOCX tables** are read, in reading order, one row per line — a hash in a
  cell used to never reach Stage 2. Merged cells are read once, nested tables
  flattened into their cell.
- **OCR is decided page by page.** A page is a scan when it has almost no text
  and an image covers half of it; a mixed PDF keeps its text pages and OCRs the
  scans in place (before: the first three pages decided for the whole file, so
  a scan after text pages was lost). `OCR_LANG` (default `eng`) sets the
  Tesseract languages.
- **`requirements.lock.txt` is what gets installed.** `make lock` resolves the
  three requirements files for Python 3.12 with CPU-only torch (uv, every
  platform); the Dockerfile installs from it and CI installs under
  `-c requirements.lock.txt`, so CI tests the image's versions. It used to be a
  `pip freeze` record the build never read, and was not committed.
  `requirements-dev.txt` pins ruff, mypy and pytest-cov.
- **CI.** New `frontend-tests` job (`tsc --noEmit`, vitest); the GHCR image is
  published only after `fast-tests`, `frontend-tests` and the container smoke
  test pass (it used to depend on the smoke test alone); mypy is blocking — the
  tree has no errors left.

#### One pipeline for the worker, the CLI and the benchmark (ADR-0059), 2026-09-27

`pipeline/orchestrator.py` runs Stages 1 to 5 for every entry point. The CLI
used to skip the gazetteer, the semantic TTP stage, CyNER, GLiNER, the alias
lists and type-conflict resolution; the ATE `--stage full` benchmark sent the
whole text as one chunk and, without an LLM provider, quietly scored regex +
semantic. Each run now reports every stage as ran, skipped or failed, with the
reason; the CLI prints it and the worker stores it in the job's run config
(`stage_report`), next to a new `manifest` (LLM model, prompt hash, NER models,
data-file hashes, package versions). `--stage full` stops when the LLM cannot
run unless `--allow-degraded`. The CLI gains `--disable-stage`,
`--require-stage` and `--no-llm`; `PIPELINE_DISABLED_STAGES` does the same for
the API. The Stage 3 checkpoint used to resume any run with the same number of
chunks; it now needs the same text, model and prompts. A CVE-cache failure
(no database, as with the CLI) no longer fails the run.
`api/worker.py`: 1,777 → 1,077 lines.

#### Decision provenance: who accepted what (ADR-0058), 2026-09-27

Every write of `accepted` now records its origin — `human`, `human_bulk`,
`auto_policy`, `default`, `propagated` or `legacy` — and appends a line to a
new insert-only `review_decisions` journal. Opening the review page used to
write `accepted = true` for every entity at or above 90 % through the same
PATCH an analyst's click used; the worker applies auto-accept now, and the page
writes nothing on load. Calibration (ADR-0051) reads only one-at-a-time
analyst decisions by default, and promotion (ADR-0052) counts only analyst
accepts: the LLM's name lists, stored at 0.9, had all been auto-accepted and
were counting toward promoting the LLM's own guesses into the gazetteer.
Decisions made before this change become `legacy` and are left out of both
unless asked (`include_legacy`). A control sample
(`REVIEW_CONTROL_SAMPLE_RATE`, default 10 %) of the would-be auto-accepts
stays pending, flagged `confirm`; `GET /api/thresholds` reports the share
analysts confirm (`auto_accept_audit`).

#### vLLM: a thinking switch and a `vllm` vision provider, 2026-09-27

`VLLM_ENABLE_THINKING` (default `false`) sends
`chat_template_kwargs.enable_thinking` with every vLLM request, Stage 3 and
Stage 1f alike. Qwen3-family models think unless told not to. Measured on
Qwen3.8-27B served by vLLM 0.27, the Stage 3 extraction prompt spent the whole
8192-token output budget reasoning and returned no JSON after 431 s, so the
chunk came back empty. With thinking off, the same chunk went through
extraction, Stage 3d and Stage 3f in 106 s. The value is recorded in each
bundle's run config.

`VISION_PROVIDER=vllm` reads figures on the Stage 3 server (`VLLM_BASE_URL`),
with `VLLM_MODEL` as the default model. vLLM publishes no capability flag, so
the probe first checks the name against `/v1/models` (the served id carries
its organisation prefix, and a bare name 404s), then sends one 64 px image. A
text-only model refuses it, and Stage 1f is disabled with the server's reason.

#### Full-Docker installation: `setup.sh` becomes environment prep only (ADR-0054), 2026-09-19

Docker is now the only supported way to install, develop and run CTIParsor —
the developer loop and the air-gapped install included, not just deployment.
`setup.sh` drops from 1298 lines to ~250: it checks Docker/Compose are
present and the daemon is reachable, writes `.env` and generates
`CTI_DB_PASSWORD`/`.secrets/db_password`, then prints the next commands — it
no longer builds, downloads or starts anything itself. Everything that used
to happen on the host (system packages, the Python venv, Node, NLP models,
MITRE data, the detection corpora, the frontend build) is now either baked
into the image or done by `docker compose --profile bootstrap run --rm
bootstrap`.

Two new `profiles: [dev]` compose services replace the venv-based dev
workflow: `dev` bind-mounts the repo live over `/app` (the same image as
`app`/`worker`, `read_only: false`) so `docker compose run --rm dev pytest`
or `... cli input/report.pdf` need no rebuild on edit — `tests/` is
`.dockerignore`d from the built image specifically so this bind mount is
what supplies it; `frontend-dev` bind-mounts `frontend/` into a plain
`node:24-bookworm-slim` container for Vite HMR at `http://localhost:5173`.
Re-examined ADR-0037's WSL `/mnt/` bind-mount warning against this new
bind mount and found it doesn't recur: that measurement was SQLite random
access (gone since ADR-0053) and Torch/HF `.so` reads from `/opt/venv`,
which stays baked inside the image and is never bind-mounted.

The air-gapped install (ADR-0040) is redesigned around Docker:
`scripts/package_offline_docker.sh` builds the image, `docker save`s every
image the stack needs, runs `bootstrap` locally, and exports the NLP-model/
corpus cache (a volume tar) and the job/rule store (`pg_dump -Fc`, not a raw
`pg-data` tar — binary PostgreSQL data directories aren't reliably portable
even same-version) into one checksummed bundle.
`scripts/check_offline_bundle_docker.sh` verifies a bundle restores and the
stack actually works, reusing the existing `scripts/docker_smoke.sh` for
that check after confirming it never itself invokes `bootstrap`.
`setup.sh --offline=DIR` loads the images and restores both volumes, leaving
`docker compose up -d` as the only remaining step. The three old venv-based
offline scripts (`package_offline.sh`, `check_offline_bundle.sh`,
`offline_lib.sh`) are removed, not kept dormant.

`README.md`, `CONTRIBUTING.md`, `TESTING.md`, `docs/docker.md`,
`docs/deployment.md` and `docs/upgrading.md` updated throughout; the
`Makefile` drops every venv-relative target in favor of `docker compose run
--rm dev` for anything that touches Python/Node.

#### PostgreSQL only: the detection-rule corpus moves off SQLite, and SQLite is removed entirely (ADR-0053), 2026-09-19

ADR-0045 moved the per-report tables to PostgreSQL and deliberately left the
detection-rule corpus (87k+ rules) on SQLite, reasoning that FTS5's
`rule_text` index and the `INDEXED BY idx_detection_dedup` planner hint in
`pipeline/detection/store.py` "do not port." Revisited: every `MATCH` call
site (`pipeline/detection/brands.py`) is a quoted-phrase lookup — brand
tokens, CVE ids — never free-text ranking, so `to_tsvector('simple', ...)` +
`phraseto_tsquery` gives the same word-boundary, non-substring semantics
FTS5 was chosen for (ADR-0031's founding case: a substring match on `reat`
used to fire inside `threat`/`great`). The `INDEXED BY` hint defeated a
SQLite-specific no-`ANALYZE` planner quirk that PostgreSQL's cost-based
planner does not share, so it is dropped, not translated.

`DATABASE_URL` is now mandatory everywhere — the API, the worker, and the
test suite all refuse to start without a reachable PostgreSQL server, with a
clear message rather than a silent SQLite fallback (`main.py`'s batch CLI is
unaffected — it touches neither store). `rule_text` becomes a plain table
with a `GENERATED ALWAYS AS` `tsvector` column instead of an FTS5 virtual
one; six upserts across `pipeline/detection/store.py` and `dedup.py`
rewritten to `ON CONFLICT`, the same treatment ADR-0045 already gave the job
store; a new `scripts/migrate_rules_to_postgres.py` sibling to
`migrate_jobs_to_postgres.py`; roughly twenty peripheral audit/measurement
scripts that bypassed `api.db` and opened `cti_stix.db` directly converted,
catching a few already-latent bugs along the way (a hardcoded `instr()` call
with no PostgreSQL equivalent, `rowid`-based ordering that doesn't exist on
PostgreSQL, a `.cursor()` call that skipped placeholder translation).

Validated: 1377 tests green against a live PostgreSQL server, 0 failed,
including new coverage for the two cases most at risk in the FTS5→tsvector
swap — the `reat`-inside-`threat`/`great` regression and a hyphenated CVE id
— both previously untested because a bare fixture table with no real
`rule_text` made the existing brand/CVE tests pass vacuously. CI's
`postgres-tests` job, now byte-for-byte redundant with `fast-tests` once
every job requires PostgreSQL regardless, is retired.

#### Deny and promote lists grown from analyst decisions (ADR-0052), 2026-09-18

ADR-0050 fixed CyNER's generic-language noise with three hand-kept lists in
`pipeline/stage2d_cyner.py`, each entry added after someone read a real
report's noise. The review UI records the same judgement one click at a
time, in `entities.accepted` — on the very job ADR-0050 examined,
`"Russian state"`, `"campaign"` and `"backed threat groups"` had each been
flipped to rejected by hand. And the other direction had no mechanism at
all: `ARGUEPATCH`, `AXETERROR`, `BRUSHPASS` — real codenames CyNER found and
no gazetteer knows — depend on the model finding them again in every later
report.

`python -m scripts.promote_overrides` (and `POST /api/overrides/promote`)
reads the decisions and proposes, per exact `(value, entity_type)`: a
`deny` row when the value was rejected at least 3 times, in at least 2
reports, in at least 80 % of its reviews; a `promote` row when a
malware/threat-actor/tool name was accepted (or created by hand) at least 3
times, in at least 2 reports, in 80 % of its reviews, is unknown to the
gazetteer, at least 4 characters and not made of ADR-0050's generic
vocabulary. The report is the product: `--apply` stores **candidates** and
never changes the status of a row that exists, so a cron can run it while
a person still decides — `PATCH /api/overrides/{id}` (or `--activate-all`)
activates, `POST /api/overrides` writes a rule by hand, active at once.

An active `deny` row drops the exact value from the output of the
gazetteer, CyNER, GLiNER and the LLM's name lists (never a substring:
`"Russia"` does not sink `"XAKNET Cyber Army of Russia Reborn"`); an
active `promote` row is merged into the Stage 2b gazetteer and matched by
the same Aho-Corasick automaton at canonical confidence before any model
runs. `entity_overrides` exists on both engines; rows are read once per
worker subprocess (`pipeline/overrides.py`), `ENTITY_OVERRIDES_ENABLED=false`
ignores them all, and every bundle's run config records how many acted.
Both CLIs now log to stderr so `--json` is a clean document on stdout.

#### NER confidence cutoffs calibrated from analyst decisions, per source and entity type (ADR-0051), 2026-09-18

The discard cutoff Stage 2d (CyNER, 0.70) and Stage 2e (GLiNER,
`GLINER_THRESHOLD` = 0.40) apply was one constant per stage across every
label the stage emits, chosen once and never measured. The store already
holds the measurement: every CyNER/GLiNER entity is saved with the model's
raw score and, once reviewed, the analyst's accept/reject — a labelled
sample of P(correct | score) per `(source, entity_type)`.

`python -m scripts.calibrate_thresholds` (and `POST
/api/thresholds/recalibrate`) fits an isotonic regression to that sample per
pair and proposes the lowest score at which the *calibrated* accept rate
reaches a target precision (0.90 by default), reported next to what the
cutoff in force delivers today and the share of accepted entities the
proposal would still show. Nothing is written without `--apply` /
`"apply": true`; a written row (`model_thresholds`, both engines) overrides
the stage default for that one pair and is read once per worker subprocess
(`pipeline/thresholds.py`), a dictionary lookup in the stage —
`THRESHOLD_CALIBRATION_ENABLED=false` ignores every row. `GET`/`PUT`/`DELETE
/api/thresholds` read, hand-set and clear rows; every bundle's run config
(ADR-0024) now records the cutoffs it was built under.

Three things the data cannot honestly say are reported as a status instead
of applied: too few decisions (< 200), no score band reaching the target
(a content problem, not a cutoff problem — cf. ADR-0050), and a clean band
that only starts at the review UI's own auto-accept tier (≥ 0.90), where
"accepted" is mostly the model's verdict echoed back. A proposal also never
goes below a score analysts have actually seen. GLiNER's library has a
single threshold for all labels (checked), so the model is asked at the
lowest cutoff in force and each prediction is held to its own type's.

### Fixed

#### A malformed number in `.env` no longer stops the process; the CLI reads `.env` first, 2026-09-27

28 numeric settings were read with a bare `int(os.getenv(...))` or
`float(...)`, most of them at import time, so a typo such as
`WORKER_MAX_CONCURRENT=abc` or `LLM_TIMEOUT=2 minutes` raised a ValueError that
stopped the API, the worker or the CLI. They now go through `env_int` /
`env_float` in `pipeline/env_flags.py`, beside `env_bool`. Unset or blank gives
the default silently; a value that does not parse gives the default and a
warning naming the variable.

`python main.py` loaded `.env` only through the `load_dotenv()` inside
`stage3_llm`. That ran after `api.logging_config` had read `LOG_LEVEL`,
`LOG_FORMAT`, `LOG_FILE`, `MAX_LOG_SIZE` and `LOG_BACKUP_COUNT`, so the CLI
ignored those five when they were set in `.env`. It now loads the `.env` beside
it before any project import; a real environment variable still wins.

#### CyNER's Malware/Threat_group labels tagged generic language as named entities (ADR-0050), 2026-09-18

A user-reported real report (`apt44-unearthing-sandworm.pdf`) came back with
far more `malware`/`threat_actor` entities than made sense to review.
Pulling the job's actual extracted entities confirmed it: CyNER's labels
fire on any span *discussing* malware or threat-actor activity, not only on
spans that *name* one, and `extract_cyner_entities` accepted almost
everything above a 0.70 confidence score. The result included pure category
language at high confidence (`"malware"` 0.98, `"ransomware family"` 0.96,
`"cyber espionage"` 0.86), a comma-separated list of six real malware names
glued into one entity, spans crossing a sentence boundary or mixing script
(OCR/translation artifacts), truncated possessive fragments, and countries
mistagged as threat actors. The job's own review history already showed
several of these — `"Russian state"`, `"campaign"`, `"backed threat
groups"` — manually flipped from auto-accepted to rejected.

Added list splitting (a joined span is evaluated part by part), a
~150-word enumerated stoplist of malware/actor category vocabulary (a
fragment survives if even one token isn't generic), and two small
denylists for specific software/country false positives, folded into the
same "any real content?" check so one denylisted word can't veto an
otherwise distinct name — an earlier version of the fix used a separate
blanket veto and wrongly dropped the real hacktivist-front name "XAKNET
Cyber Army of Russia Reborn" for containing "Russia".

Measured by replaying the job's actual captured CyNER output through the
fix: 255 → 162 raw `malware`/`threat_actor` entities (−36.5%; malware
−26.4%, threat_actor −67.7%), every removed entity manually verified as
generic language, a list-join artifact, or script/OCR garbage. 17/17
targeted tests pass, including 8 built from the real noisy strings; full
suite 1227 passed / 15 skipped. Details, the enumerated stoplist rationale,
and a known accepted loss (a spelled-out tool name that reads as pure
generic language) are in
[ADR-0050](docs/adr/0050-cyner-generic-language-filter.md).

### Added

- **The image publishes to GHCR; a queue-status endpoint reports backlog and
  worker liveness (ADR-0047, ADR-0048).** Two operational blind spots named
  while documenting the container/PostgreSQL/worker work, closed the same
  session they were found. Every push to `main` now builds, smoke-tests, and
  — only if that passes — publishes `ghcr.io/stixaly/ctiparsor` tagged
  `sha-<full sha>` and `latest`; `packages: write` is scoped to that one job,
  never to the build/smoke job that also compiles PR code. A host that only
  wants to run the stack sets `CTI_IMAGE` in `.env` and does
  `docker compose pull && docker compose up -d`, no local build — verified
  against the real `compose.yaml`, not assumed: a pre-existing local tag
  made `up` skip the build step entirely (6.4 s to running containers).
  Separately, `GET /api/queue/status` answers job counts by status, the
  oldest queued report's age against `API_QUEUE_MAX_DEPTH`, and one row per
  active worker with its heartbeat age and whether it has crossed
  `WORKER_LEASE_TIMEOUT_S` (`stale: true`) — the lease ADR-0046 introduced,
  made visible instead of only inferable from logs. No new dependency
  either way: no registry account beyond the repo's own GitHub, no
  Prometheus client — both were weighed and rejected as disproportionate to
  what was actually missing. `tests/test_queue_status_api.py` (8 tests, both
  engines) and validated against the live compose stack: a worker row
  appeared 1.1 s after a real upload and the endpoint returned to empty the
  moment the report reached `for_review`.

### Documentation

- **`.env.example` reorganised for a configuration pass**, 2026-09-27. It now
  opens with how to use the file: the conventions (active vs commented lines,
  the boolean vocabulary), the minimum settings needed to run, and a table of
  contents. The body is fourteen numbered sections in pipeline order, with one
  variable per line. No value changes: the same 38 keys are active, with the
  same values. Five variables the code reads were missing and are now
  documented: `TTP_ADVISORY_GATE`, `CYNER_BATCH_SIZE`, `CYNER_CHUNK_CHARS`,
  `CTI_GIT_REV` and `ENV`. The six `CTI_*_MEMORY` limits get their own line;
  each shared a line with its CPU counterpart, so uncommenting it produced one
  broken value.

  Three corrections. The compose worker defaults to
  `WORKER_MAX_CONCURRENT=1`, not 10. The CVE cache lives in the database, not
  `cti_stix.db`. `CHUNK_MAX_CHARS`, `CHUNK_OVERLAP` and `LLM_MAX_RETRIES` are
  now marked as having no effect: they feed a config object that nothing
  reads.
- **`docs/architecture.md`** maps the deployment model that ADR-0044, 0045
  and 0046 built: the two shapes (host install, container stack), every
  piece and what it owns, the life of a report from upload to bundle as a
  sequence diagram, the configuration surface, the security controls and
  their stated limits, the sizing table, the decisions with their rejected
  alternatives, and what comes next. **`docs/upgrading.md`** is the runbook
  for an existing install — host or the first compose stack — with the
  required steps, the optional ones, and a rollback for each. The README lists
  the `docs/` pages; the container guide's diagram now shows the worker and
  the database.

### Added

- **The pipeline runs in its own container; the `jobs` table is the queue
  (ADR-0046).** `CTIPARSOR_ROLE` decides who runs reports: `all` (default)
  is the single-process host install, unchanged in behaviour; `api` makes the
  API a stateless front that only queues; `worker` is `python -m api.queue_loop`
  — the same image with `command: worker` in compose, scalable with
  `docker compose up -d --scale worker=2`. The claim that already existed
  (`UPDATE … WHERE id=? AND status='queued'` with a rowcount check) was
  atomic on both engines; what several workers needed was a **lease**: two
  columns on `jobs` (`worker_id`, `heartbeat_at`), a heartbeat every
  `WORKER_HEARTBEAT_S` (30 s) on the rows a worker runs, and a requeue of
  `processing` rows whose stamp is older than `WORKER_LEASE_TIMEOUT_S`
  (180 s) — the old `requeue_orphans()` reset *every* `processing` row and
  would have stolen jobs a second worker was running. The subprocess per
  report (ADR-0002) and its crash-to-`failed` watcher are untouched; the
  in-memory slot counter is gone, the loop counts the subprocesses it
  started. A stopping worker drains for `WORKER_DRAIN_S` then requeues what
  is left, which Stage 3 checkpoints make cheap. Liveness is a file on tmpfs
  touched every poll, so the worker container has a healthcheck without a
  port. `run_pipeline_async()` keeps its three answers; in role `all` it
  kicks the loop synchronously so a free slot still answers `"processing"`.
  Every compose service now declares CPU and memory limits and reservations
  from measured figures (app 2 CPU / 3 GB, worker 4 CPU / 6 GB per report,
  postgres 1 / 512 MB, proxy 0.5 / 128 MB, bootstrap 2 / 4 GB, ollama
  8 / 12 GB), each overridable in `.env`. No broker: ADR-0002's and ADR-0036's
  reasons still hold. Tests: `tests/test_job_queue.py` rewritten (14 tests,
  both engines) — atomic claim under 8 threads, lease semantics, heartbeat
  scoping, slot accounting with a fake spawn, the three answers under each
  role, `--once`. The smoke test now asserts that the worker container is
  healthy, that the API runs as `api`, and that the sample report was
  processed by the worker and not by the API.

- **The job store can run on PostgreSQL; the rule corpus stays in SQLite
  (ADR-0045).** `DATABASE_URL=postgresql://…` moves the eight per-report
  tables — `jobs`, `entities`, `relationships`, `progress_events`,
  `relationship_policy`, `report_figures`, `figure_reads`, `cve_cache` — to
  PostgreSQL; unset, nothing changes and every host install keeps its single
  `cti_stix.db`. ADR-0037 had accepted exactly this split and deferred it to
  the arrival of authentication; the maintainer brought it forward. What made
  it a days-long change rather than a rewrite, measured before starting: of
  213 SQL call sites only seven statements on the per-job tables were
  SQLite-only (`INSERT OR REPLACE` / `OR IGNORE`, now the standard
  `ON CONFLICT` form both engines accept), every row is read by column name,
  and that SQL contains no `%` or `LIKE` — so a 165-line adapter
  (`api/db_backend.py`: `?`→`%s` outside string literals, a `sqlite3.Row`-like
  tuple as psycopg's row factory, a wrapper whose `with` block does **not**
  close the per-thread connection the way psycopg's own does) replaces the
  ORM ADR-0036 rejected. The FTS5 `rule_text` table and `store.py`'s planner
  hints cannot move, so `api/db.py` now has two getters: `get_conn()` is the
  job store, `get_rule_conn()` always the SQLite corpus; without
  `DATABASE_URL` they are the same connection. The coverage code is the one
  place both stores meet (`job_technique_ids`, `job_observable_rows` and
  their eight callers) and takes a `jobs_conn` keyword the routes pass.
  PostgreSQL DDL uses `IDENTITY` and `DOUBLE PRECISION` (its `REAL` is a
  4-byte float that would round every confidence score).
  `scripts/migrate_jobs_to_postgres.py` copies an existing store in one
  transaction — ids preserved, `progress_events` sequence realigned so SSE
  resume points survive, `--dry-run` rolls back, a guard refuses a non-empty
  target without `--append`. The compose stack gains a `postgres:17-alpine`
  service on the internal network only: non-root (`user: 70:70`), every
  capability dropped, read-only root, `scram-sha-256` for local and host
  connections, `pg_isready` healthcheck the app waits for, its own `pg-data`
  volume; `CTI_DB_PASSWORD` in `.env` is required and travels as `PGPASSWORD`,
  never inside a URL; the `backend` network it shares with the app is
  `internal: true`, so the database has no route out of the host even if
  compromised (Ollama, which must pull models, moved to its own `llm`
  network for that reason). Tests: `tests/test_db_backend.py` (adapter, no server),
  `tests/test_db_postgres.py` (skipped unless `CTIPARSOR_TEST_DATABASE_URL`
  is set; CI runs it against a service container), and the whole existing
  suite runs unchanged on SQLite and, through the same `temp_db` fixture
  creating a disposable schema per test, on PostgreSQL. `psycopg[binary]` is a
  new dependency in `requirements-api.txt`. Measured on 2026-09-16: 1198
  tests green on SQLite, 1206 on PostgreSQL 17 (76 tests had encoded the
  single-store assumption and were rewritten to ask for both connections);
  inside the compose stack the pre-existing SQLite job store was migrated
  (47 rows, one transaction) and a report went through the API to a
  53-object bundle with the job store on PostgreSQL.

- **Container install: one hardened image and a compose file (ADR-0044).**
  `docker compose up -d` is now the third install path beside `setup.sh` and
  the air-gap bundle. The request arrived as "one container for PostgreSQL,
  one for the app", then "app / worker / Chromium / database"; checked
  against the code, none of those seams exist — the store is a SQLite file
  opened in-process (ADR-0037 defers PostgreSQL until authentication), the
  worker is a subprocess spawned from inside the API with no broker
  (ADR-0002), and Chromium is launched in-process by Playwright. So: a
  three-stage `Dockerfile` (Node builds the UI, a builder makes the venv with
  CPU-only torch — the PyPI wheel drags 2.2 GB of CUDA libraries the image
  would never use — and a slim runtime), two named volumes (`cti-state` for
  the database, uploads, outputs and backups; `cti-cache` for the 2.6 GB of
  models and the corpora, rebuildable), and `compose.yaml` with three optional
  profiles: `bootstrap` (one-shot model warm-up + corpus sync + rule store),
  `ollama` (a local LLM with no published port) and `proxy`
  (`nginx-unprivileged` with TLS + htpasswd, the container form of
  docs/deployment.md option C). Measured: 4.48 GB image, 3 min 24 s cold
  build, healthy 7 s after start, bootstrap 13 min (3 models, 14 corpora,
  87,480 rules), and a real report through the API to a 63-object bundle in
  5 min 42 s with the LLM stage on an external Ollama. Hardening, each verified by
  `scripts/docker_smoke.sh`: non-root uid 1001, read-only root filesystem with
  tmpfs scratch, every capability dropped, `no-new-privileges`, a pids limit,
  the API published on 127.0.0.1 only, secrets passed by `env_file` and
  excluded from every layer by `.dockerignore`. The Chromium sandbox stays
  **on**: `docker/seccomp-chromium.json` is Docker's default profile plus user
  namespaces — and plus `chroot`, because with all capabilities dropped
  Playwright's stock profile still gated that syscall on `CAP_SYS_CHROOT` and
  the zygote died with `Check failed: sys_chroot("/proc/self/fdinfo/")`; the
  kernel enforces the capability inside the zygote's own namespace, so
  allowing the syscall grants nothing to the container. Two smaller findings
  from the build: `python-magic` needs `libmagic1`, which `python:*-slim`
  does not ship (the upload MIME check was silently falling back to
  `filetype`), and the optional `re2>=0.2.20` pin cannot build on Python 3.12
  (`PyUnicode_AS_UNICODE`), so no current install actually has the ReDoS
  guard it advertises — the image reports this as a warning, a follow-up
  covers the `google-re2` shim. Code changes are three env overrides so the
  store can live on a volume and a bundle still records its revision without
  a `.git` directory: `CTIPARSOR_DB_PATH`, `CTIPARSOR_DB_BACKUP_DIR`
  (`api/db.py`, which now creates the parent directory) and
  `CTIPARSOR_GIT_REV` (`api/run_config.py`, git wins when present);
  `scripts/check_stages.py` resolves its paths from the repository root.
  New: `docs/docker.md`, `make docker-build|up|bootstrap|smoke|logs|down`, a
  CI job that builds the image and runs the smoke test,
  `tests/test_container_env.py`.

- **The API warns at startup if Chromium isn't installed, instead of failing
  on the first URL capture.** `pipeline/web_capture.py` already had a precise
  diagnostic for this (`_launch_hint`, "Chromium is not installed for the
  account running this API…") but it only fired reactively, the first time
  an analyst tried the URL-ingestion tab — a service that had been running
  for hours could still be missing the browser and nobody would know until
  a request failed. `check_chromium_installed()` resolves Playwright's
  expected executable path (via `sync_playwright().chromium.executable_path`)
  and checks the filesystem, without launching a browser or touching the
  network; `api/main.py`'s startup `lifespan` hook runs it once off-thread
  (`asyncio.to_thread` — Playwright's sync API refuses to run on a thread
  already driving an asyncio loop, which the hook's coroutine is) and logs a
  warning if it's missing. A second, unrelated bug surfaced while building
  this: `sync_playwright()`'s own connection teardown logs a spurious
  `asyncio` "Task was destroyed but it is pending!" on every call, at a
  GC-determined moment a `try/finally` cannot bracket — worked around by
  raising the `asyncio` logger's level for the remainder of the process,
  since this check runs exactly once, at boot, before any request is served.

- **Proposed Detections highlights the report evidence inside the rule body.**
  Opening a rule's detail previously showed its raw text with no connection
  to *why* it was proposed — the evidence chip lived only in the row above.
  The rule-body drawer now reuses `buildRanges` (the same whole-token,
  defanged-IOC-aware, hash-line-wrap-tolerant matcher already driving the
  report text viewer) to find and `<mark>` every matched value directly in
  the rule text, colour-coded to match its observable type and titled with
  the rule field it matched. Verified in-browser against a real report: the
  drawer for `WEBSHELL_PHP_Dynamic_Big` correctly highlights `"backdoor"`
  inside its `strings:` section.

- **`setup.sh` installs Node.js instead of printing instructions.** A fresh
  WSL2 run stopped at "Node.js not found — web UI build unavailable", left the
  operator to paste a NodeSource one-liner, and the web UI never got built.
  Step `[1b/6]` now asks *Install Node.js 24 from NodeSource now?* (default
  yes, like every other step) and installs it through apt, dnf or yum;
  `--no-node` skips it. Node 24 is the current Active LTS — Node 20, which the
  old hint named, reached end-of-life on 2026-04-30. The NodeSource script is
  downloaded to a file before it runs, because `curl | bash` with a failed
  curl feeds bash an empty script that exits 0, and every step is checked
  explicitly because `set -e` is off inside an `if`. Verified with a stub
  harness (fake `sudo`, `curl`, `apt-get`) across seven scenarios: fresh
  install, curl failure, apt failure, `--no-node`, answering no, Node already
  present, and Node too old then upgraded.

- **All three detection formats are enabled by default, and ET Open is
  fetched.** `detection_corpora.yaml` shipped the five YARA and two Suricata
  corpora of ADR-0015 as `enabled: false` ("until the adapter lands") long
  after the adapters had landed, so a fresh clone built a Sigma-only store and
  the only way to the other two formats was the Settings page, one corpus at
  a time. Flipping the flag was not enough: ET Open is published only as a
  tarball, and the `tarball:` registry source ADR-0015 §5 promised was never
  implemented — `sync_corpora.py` skipped it as "managed manually" and the
  Settings *Redownload* button answered 400.

  `pipeline/detection/sync.py` gains `fetch_tarball`: download, verify
  against the `.md5` sidecar ET publishes (a mismatch keeps the previous
  copy), extract only regular files and directories that resolve inside the
  target (no links, absolute names or `..`), swap a staging directory into
  `path`, and record URL, sha256, md5, size and fetch time in
  `<path>/.sync.json` — the "URL and content hash" the ADR asked for in place
  of a git revision. The CLI and the Settings button share it. Eleven tests
  cover it; two were mutation-checked (dropping the member filter, then the
  checksum comparison, each fails its test).

  Measured on 2026-09-09: the tarball came down as 5,604,389 bytes / 62
  files, md5-verified, carrying 52,196 active rules (the ADR counted 51,799
  on an earlier drop). Ingesting the seven corpora into a scratch store
  (`scripts/measure_corpus_ingest.py`, new) took 25 s: YARA 23,065 rules
  (16,473 canonical, 12,724 hash atoms, zero ATT&CK tags), Suricata 52,878
  rules (27,643 tagged onto 45 techniques, 24,586 IP atoms). On top of the
  11,464 Sigma rules that is ~87,400 rules, 7.6× the old default — within 2%
  of the 85,677 ADR-0015 projected. `setup.sh`'s corpora step says so; the
  README, `docs/detection-coverage.md` and ADR-0019 no longer describe the
  tarball fetch as future work.

- **Offline (air-gapped) installation bundle** (ADR-0040). `setup.sh` fetches
  from twelve network sources — apt, NodeSource, PyPI, HuggingFace, GitHub
  (MITRE, spaCy, Ollama), fourteen git remotes plus rules.emergingthreats.net,
  Playwright's CDN and npm — and a SOC network that reaches none of them had
  no install path. `scripts/package_offline.sh`, run on a connected twin of
  the target (same release, same Python major.minor), fills `offline/` with
  the wheelhouse, the full apt closure (Node.js included), the HuggingFace
  models, Chromium, the MITRE bundles, the corpora, the built UI and an
  Ollama runtime with the `.env` model pulled, writes `bundle.env` +
  `SHA256SUMS`, and packs it with the source tree. `setup.sh
  --offline=<dir>` verifies the checksums and the Python/distro match before
  touching the host, installs the `.deb`s with `dpkg`, then runs its ordinary
  steps with `PIP_NO_INDEX`/`PIP_FIND_LINKS` and `HF_HUB_OFFLINE` exported and
  the bundle's files pre-staged, so each step's own "already present" branch
  fires instead of the network (`scripts/offline_lib.sh`; twelve small hooks
  in `setup.sh`). `scripts/check_offline_bundle.sh` replays an install from
  the tarball in a scratch `HOME` with every proxy pointed at a closed port
  and `sudo`/`dpkg` stubbed, then checks the venv, the model loads, the
  indexes, the rule store, Chromium and Ollama. Size was explicitly not the
  constraint: CUDA wheels and the LLM stay in.

  Measured on 2026-09-09 (Ubuntu 26.04, Python 3.14): first build 30 min 51 s,
  a 13.9 GB tarball — Ollama + `mistral` 5.5 GB, wheels 3.1 GB (torch and 15
  `nvidia_*` wheels are 2.7 GB of it), models 2.6 GB, Chromium 655 MB, corpora
  663 MB, 457 `.deb` 388 MB, `node_modules` 242 MB, MITRE 65 MB; 1,314
  checksummed files. The replayed install took 713 s and passed 17 of 18
  checks; the two failures were real and are fixed: GLiNER fetches its
  encoder's tokenizer (`microsoft/deberta-v3-large`) from the Hub at load
  time, so the packager now ships those files (2.4 MB) next to the model, and
  `.env`'s bare `TTP_EMBEDDING_MODEL=all-MiniLM-L6-v2` gets the
  `sentence-transformers/` prefix the runtime adds silently (the Hub answers
  401 without it). The rule store built offline holds the same 87,407 rules
  as the online path. Ollama served the staged `mistral` (7.2B Q4_K_M) from
  the extracted runtime and found the workstation's GPU on its own. The
  rebuilt bundle replayed at 18 of 18 checks in 706 s.

### Added

#### Detection rules embedded verbatim in a report become Indicator SDOs, 2026-09-14

CTI vendor reports routinely publish a literal YARA, Suricata/Snort, or Sigma
rule alongside their write-up — verified on a real Google Threat Intelligence
Group report, which embeds 4 complete YARA rules — and none of it survived
past ingestion as anything more than prose. STIX 2.1 already models this
(`Indicator.pattern_type` = `"yara"`/`"suricata"`/`"snort"`/`"sigma"`,
`pattern` holding the rule verbatim), so `build_stix_bundle` now extracts and
represents them: YARA via `yara_atoms.split_rules` and Suricata/Snort via
`suricata_atoms.rule_header`/`parse_options` (both existing, corpus-scale-
validated ADR-0015 parsers, reused unchanged), Sigma via a new grow-then-
shrink YAML boundary heuristic (fail-closed — a candidate that never parses
as valid `title`+`detection` YAML yields nothing). Each rule auto-links to an
already-extracted malware/tool whose name appears in its own title. Verified
end to end on the real report (`re_run_final_stages`, zero LLM cost): all 4
YARA rules became Indicators, correctly linked to their malware. One honest
finding along the way: 2 of the 4 also linked to `backdoor`/`tunneler` —
Stage 2d (CyNER) had mistagged those generic category words as malware names
for this job, a pre-existing defect in a different stage that this feature
surfaced rather than caused. See
[ADR-0042](docs/adr/0042-embedded-yara-rules-as-indicators.md).

### Fixed

#### Observables reached malware/threat-actor SDOs directly, bypassing their Indicator, 2026-09-14

Stage 4 already built the STIX 2.1 best-practice chain (`SCO ◄ ObservedData ◄
Indicator`) for every accepted IoC, but nothing stopped the raw SCO itself
from also becoming the direct endpoint of a `Relationship` to a threat SDO.
Two independent paths did this: the LLM relationships loop (only
observable↔attack-pattern was ever guarded) and the Relationship Policy's pin
engine — the larger source, per ADR-0024's own measurement of 872/1,140 edges
on one report. Re-running Stage 4+5 for a real stored job
(`re_run_final_stages`, zero LLM cost) turned 2 raw `file --related-to-->
malware` edges into 0, rerouted through 40 `indicator --indicates--> malware`
edges instead. A related gap is closed in the same change: `NETWORK_TRAFFIC`
entities got a placeholder `Software` SCO but silently never got an
Indicator, which would have made every network-traffic relationship simply
vanish under the new rule instead of being fixed by it.

Scoped deliberately to observable↔non-observable-SDO pairs only —
observable-to-observable edges (`file related-to ipv4-addr`, the majority of
what was actually measured) are left alone, since STIX 2.1's real answer for
those is per-SCO-type embedded ref properties, a separate piece of work. See
[ADR-0041](docs/adr/0041-observables-route-through-indicators.md).

#### Stage 2d fed whole documents to DeBERTa and the OOM killer took the worker, 2026-09-03

`extract_cyner_entities` called the HuggingFace token-classification pipeline
once with `text[:50_000]`. DeBERTa-v3 uses relative positions, so an input far
beyond its 512-token window does not raise — it runs, and attention memory
grows with the square of the token count. Measured: the worker reached
10.3 GB resident on a 27 KB report and 15.5 GB on a 77 KB report
(`CERT_Polska_Energy_Sector_Incident_Report_2025.pdf`, capped to 50 K chars),
both a few seconds after "CyNER model loaded", and `dmesg` records the
SIGKILL. The 50 K cap was the wrong knob: it bounds the input, not the square.

Stage 2d now chunks like Stage 2e already did — ~1 600 characters with a
200-character overlap (`CYNER_CHUNK_CHARS`, `CYNER_BATCH_SIZE`), one batched
call, and a dedup of the spans the overlap re-reports. Two regression tests
lock it: `test_long_text_is_chunked_before_inference` fails when the window is
forced back to a single call (verified by running it with
`CYNER_CHUNK_CHARS=100000000`), and the chunker is checked for coverage,
empty pieces and unbroken tokens.

### Architecture

#### ADR-0039 — per-stage observability, 2026-09-02

Filed `docs/adr/0039-per-stage-observability.md`. The pipeline has 18 stage
modules and 6 of them report anything to the API; the stages that change the
data most report least. Stage 3d deletes every relationship whose supporting
sentence the model cannot quote and Stage 4b adds up to 200 edges, and neither
emits a progress event — although both already compute the numbers (`removed
N/M`, `CompletionStats`) and discard them. Measured alongside: all 209
`logger.*` call sites render `[none]` as the request id, because the worker
subprocess never calls `set_request_id`; `LOG_FILE` defaults to empty so a
detached run keeps no record; `traceback.format_exc()` is computed and then
only `str(exc)` is stored; a job killed by a signal does not say which stage
it died in (establishing that four jobs died at the first Stage 3 LLM call took
seven manual greps of stdout); and the dashboard progress bar is
`(stage / 5) * 100`, which hardcodes the stage count, weights a millisecond
stage the same as a four-minute one, and evaluates to `NaN` for the figures
stage because its id is the string `"1f"`.

Decision: a typed `job_stages` table written through a single `stage_span`
context manager that sets the job id on the log context (fixing all 209 call
sites without editing them), times the stage, writes the row, emits the
progress event, and records the failing stage plus its full traceback. Plus
`STAGE_PLAN` as one weighted source of truth for the progress bar,
`GET /api/jobs/{id}/stages`, stage attribution for signal deaths, and
retention for the two event tables, which have none today.

Both ADRs were then confronted with external practice (OpenCTI rules engine
and issue #174, GRID and ANCHOR 2026, AZERG 2025, txt2stix, Prefect run
states, OpenTelemetry GenAI conventions, MLflow tracing) and each carries a
dated confrontation section. Two amendments came out of it: ADR-0038 makes the
`uses∘exploits → targets` composition opt-in, because it is the shape OpenCTI
shipped and retracted as a bug; ADR-0039 adds a `crashed` status distinct from
`failed` and names Stage 3 detail keys after the OTel GenAI attributes.

#### ADR-0038 — link density under policy, and an ADR status refresh, 2026-09-02

Filed `docs/adr/0038-link-density-under-policy.md`. It answers "how do we get
more links between objects without loosening the evidence gate" by enumerating
where every edge can come from and finding two accidents rather than
decisions (the before/after run itself is recorded as a procedure: on this
workstation the WSL distro terminates at the first Stage 3 LLM call, seven
attempts across API, CLI and both providers — the numbers are to be produced
on the Linux host): the factory relationship policy has **no rules** while the Policy
page displays 27 (nothing seeds the database, so on a fresh install Stage 4
materialises nothing from the model the page shows), and `gap`-labelled
relationships are requested from the LLM and then deleted by Stage 3d. The
decision moves the default rule set into the backend, keeps `gap` edges under
their label, makes Stage 4 endpoint resolution alias-aware, replaces the
shared "first 200 then stop" caps with per-node fan-out caps, and binds
long-distance completion to a local model when one is configured.

New instrument: `scripts/measure_graph_links.py` (stdlib, read-only) reports
per bundle the node/edge counts, isolated nodes, connected components, edges
by evidence label and by source tag, and the number of unlinked node pairs
that share a sentence — the pool a policy rule can reach.

**ADR status refresh.** Nineteen ADRs still said *Proposed* although their
code has been on `main` for weeks (0015–0022, 0024–0033); each now carries
`Accepted (implemented)` and a dated *Status review* section naming the
module or route that implements it. 0007 is accepted for slice 1 only, 0023
for Phases 1–2 only, 0037 is superseded in part by 0036, and 0002, 0004 and
0013 keep their status but gain a review note where the text no longer
matched the code (open pool items, the opt-in SecureBERT default, the Graph
page that never learned to draw inferred edges). The README index follows.

Also: README documents the empty factory default.


### Security

#### The ReDoS guard becomes real: `google-re2`, and actually called (ADR-0049), 2026-09-16

A routine Docker build warning — the optional `re2>=0.2.20` package failing to
compile its Cython wheel on Python 3.12 — led to a second, more serious
finding: `pipeline/stage2_extraction.py::_compile_pattern`, the function
`setup.sh` and this changelog's own earlier entries described as giving
Stage 2 "guaranteed linear time," **was never called**. All 19 module-level
compiled patterns went straight to `re.compile()`. A working `re2` install
would have protected nothing — the gap was two bugs, not one, and nobody has
had the guarantee since Python 3.12 became current, host installs included.

Fixed both. Switched to `google-re2` (prebuilt wheels for cp312+, no C++
toolchain, no `libre2-dev`/`libre2-9` — `ldd` confirmed it statically bundles
RE2, so those apt packages came out of the Dockerfile too) and wired every
pattern through `_compile_pattern`, which now maps the three `re` flags this
codebase uses (`IGNORECASE`, `MULTILINE`, `DOTALL`) onto RE2's inline
`(?ims)` prefix syntax — `google-re2`'s `compile()` rejects raw `re` flag
integers.

Checking which patterns actually ended up on RE2 (rather than assuming the
flag mapping covered everything) found 7 of the 19 sub-patterns —
`_HASH_BLOCK_PATTERN`, `_IPV4_PATTERN`, `_DOMAIN_PATTERN`,
`_BARE_FILENAME_PATTERN`, `_UNIX_PATH_PATTERN`, and the `sha1`/`md5` entries
of `_HASH_LABEL_PATTERNS` — use negative lookaround (`(?<!...)`, `(?!...)`),
which no non-backtracking engine can parse, RE2 included. These 7 stay on
stdlib `re` regardless of whether `google-re2` is installed. Stress-tested
each against adversarial input (5,000–8,000 repeated ambiguous units) under
plain stdlib backtracking: all completed in under 11 ms — none has the
nested-unbounded-quantifier shape that makes backtracking actually
exponential, so this is a checked, not assumed, residual gap.

Validated against the 9 real reports already ingested into `cti_stix.db`
(228,651 chars of `report_text`): `extract_entities()` returned the same 501
entities and `refang()` the same output whether `_RE2_AVAILABLE` was true or
patched false. `tests/test_re2_guard.py` (6 tests) locks the type of a
compiled pattern, the flag mapping, and the re2-vs-fallback identity. Full
suite: 1208 passed / 14 skipped on SQLite, 1216 passed / 6 skipped on
PostgreSQL — 0 failures on either engine. See
[ADR-0049](docs/adr/0049-redos-guard-actually-wired-in.md).

#### Seven npm advisories cleared by two major upgrades, 2026-09-02

`npm audit` on `frontend/` reported **7 vulnerabilities — 1 critical, 1 high,
5 moderate**. All seven came from two roots, and the dependency *tree* mattered
more than the version numbers did.

*The vite findings were not about our vite.* The top-level `vite` was already
`6.4.3`, outside the advisory's `<=6.4.2` range. Every vite and esbuild finding
— the high (path traversal in optimized-deps `.map` handling, `server.fs.deny`
bypass on Windows alternate paths, launch-editor NTLMv2 hash disclosure) and
the esbuild dev-server CORS moderate — came from the private `vite@5.4.21`
subtree that `vitest@2.1.9` carried under `node_modules/vitest/node_modules/`.
Reading the audit top-level would have suggested the wrong fix.

`vitest` 2.1.9 → **4.1.11** (critical: arbitrary file read and execution while
the Vitest UI server listens) collapses five of the seven findings at once. The
two-major jump is a no-op for this suite: the config uses only `environment`,
`globals`, `setupFiles` and `include`, none of them touched by the v3/v4
removals, and the tests use only `vi.fn`, `vi.spyOn`, `mockImplementation` and
`restoreAllMocks`. **69/69 tests still pass, no test file changed.** Vitest 4
now shares the top-level `vite@6.4.3` rather than vendoring its own, so
`vite-node` leaves the tree entirely and one `esbuild@0.25.12` remains.

`react-router-dom` 6.30.6 → **7.18.3** clears the remaining two (CVE-2025-68470
bypass: open redirect via backslash in `<Link>`/`useNavigate`; arbitrary
constructor injection in `deserializeErrors()`). **Neither was reachable here**,
and the entry says so rather than claiming a hole was closed: the app is a pure
`BrowserRouter` SPA with no SSR hydration, and every navigation target is a
literal-prefixed template (`/review/${jobId}`, `/graph/${jobId}`) or a bare
literal — the backslash bypass needs a value that *begins* with `\`. The
upgrade is worth taking on its own terms, not as an incident. The v7 API
surface this app uses — `BrowserRouter`, `Routes`, `Route`, `Navigate`,
`NavLink`, `Outlet`, `Link`, `useParams`, `useNavigate` — is unchanged, so
`tsc && vite build` passed first try with no source edits.

Cost: the main chunk grew 1,130.95 → 1,146.90 kB (gzip 336.68 → 342.24 kB).

Two traps worth recording. `npm install --save-dev vitest --save react-router-dom`
applies `--save-dev` to **both** packages: `react-router-dom` silently landed in
`devDependencies`, where a runtime dependency would have survived every local
check and broken a production install. Fixed with `--save-prod`. And the whole
drift was invisible because **CI has no frontend job** — `ci.yml` builds and
tests Python only, so `npm run build`, `npm test` and `npm audit` have never run
there.

`frontend/src/test/dependencyAudit.test.ts` locks the result: it walks *every*
`node_modules` directory to a depth of 12, not just the top level, and fails on
any copy of `esbuild`, `vite`, `vite-node`, `vitest`, `@vitest/mocker`,
`react-router` or `react-router-dom` at or below its known-vulnerable version.
It also asserts the watched packages are present at all, so an empty or moved
tree fails loudly instead of passing vacuously.

Verified by reintroducing the defect rather than by trusting the green run:
reinstalling `vitest@2.1.9` makes it fail with all seven copies named, five of
them nested two levels deep (`node_modules/vitest/node_modules/vite@5.4.21`,
`node_modules/vite-node/node_modules/esbuild@0.21.5`, …) — precisely what a
top-level check would have missed.

Reading `node:fs` from a test needs `@types/node`, which the project had never
had; without it `npm test` stayed green (Vitest transpiles without checking
types) while `npm run build` failed on three `TS2307`s. Added at `^20` to match
the Node 20 line `setup.sh` and CI target, rather than a major that would inject
globals for a runtime nobody runs. It is type-only: the emitted bundle is
byte-identical. Nothing else in `src/` broke, because every stored timer handle
already used the portable `ReturnType<typeof setTimeout>` rather than `number`.

### Fixed

- **Registry keys no longer fail STIX validation, and no longer carry half a
  sentence.** Three `[X]` errors on a delivered bundle, all
  `windows-registry-key`: `HKLM\SYSTEM C`, `HKLM\SECURITY C`, `HKLM\SAM C`.
  Two independent defects stacked on the `reg save` credential-dump triple
  (T1003.002).

  *Illegal hive.* The STIX 2.1 schema puts a `not` pattern on
  `^HKLM|HKCC|HKCR|HKCU|HKU` — the hive must be spelled out — and Stage 4
  handed the extracted value straight to `stix2.WindowsRegistryKey`. **Every**
  report mentioning `HKLM\…` failed validation, not just this one. Now expanded
  through `_expand_registry_hive` in both the SCO and the Indicator pattern, so
  the two agree. Deliberately *not* expanded in Stage 2: entity values have to
  stay findable in the displayed document text for click-to-locate, and
  `HKEY_LOCAL_MACHINE\…` appears nowhere in a report that wrote `HKLM\…`.

  *Swallowed text.* `_REG_KEY_PATTERN`'s segment class excludes `\`, `:`, `"`,
  `|`, `<>` and control characters but not the space, so the last segment runs
  to end-of-line. Measured on the real strings: `reg save HKLM\SYSTEM
  C:\windows\temp\sys.tmp` yielded `HKLM\SYSTEM C`, and
  `…\Winlogon was set.` yielded `…\Winlogon was set.` — the second case is the
  common one and was missed on the first pass. Banning the space was rejected:
  real keys contain them (`Windows NT`, `Windows Defender`). The regex is
  unchanged; two post-processing passes trim instead — prose (a fragment not
  starting upper-case or a digit) and a single-letter drive before a colon,
  which is what separates `C:` from `NT:`.

  Both defects are locked by re-introducing them: neutering the Stage 2 trims
  fails 5 tests, neutering the hive expansion fails 7.

### Added

- **A stored bundle now says which pipeline built it, and the audit says when
  that is stale** (ADR-0035). The self-edge fix shipped on 2026-08-28, yet six
  `source_ref == target_ref` relationships still ride in two delivered bundles,
  because a bundle is never rebuilt on its own. `jobs.run_config_json` already
  recorded the `git_rev` of every run and nothing read it;
  `pipeline/bundle_revisions.py` now compares it against a hand-kept list of
  output-affecting revisions, and `scripts/audit_bundle_invariants.py` reports
  the result. All 13 stored bundles are flagged, across 5 distinct revisions.

  Reported, never repaired automatically — a delivered artefact must not mutate
  under an analyst who cited it. The repair is the existing
  `POST /api/jobs/{id}/finalize`, which re-runs Stages 4–5 from the accepted
  entities at **zero LLM cost**. Comparing against `HEAD` was rejected: it marks
  every frontend commit as invalidating and so never returns to green.

- **`VISION_CONCURRENCY`** — how many figure reads Stage 1f keeps in flight.
  Ollama sits at 1 against 4 for the API backends. ADR-0033 §5 put it there
  because the single GPU is shared with other local workloads;
  measurement now supplies an independent second reason and the value stays:
  raising it to 4 did overlap the work (per-call times summing to 1392.7s inside
  737s of wall clock, **1.89x**) but inflated each call from ~43s to ~127s, so
  throughput per figure got *worse* — 40.9s against 36.3s. A figure read ships a
  600–2400 token image and generates hundreds of tokens back, so four in flight
  contend for memory bandwidth rather than filling an idle pipe. The override
  exists for hosted endpoints, where the arithmetic differs.

- **`scripts/measure_figure_iocs.py`** — read-only harness asking whether the
  vision model's `iocs` are grounded in its own `verbatim_text`.

- **Figures in CTI reports can be read, not just skipped** (ADR-0032, ADR-0033).
  A geometric triage keeps the 141 real figures out of 341 images across the
  corpus — **56.9% are icons and logos, discarded before any model is involved** —
  crops each one, and transcribes it into `report_text` between `⟦figure n⟧`
  sentinels so every downstream stage works unchanged. One FortiGate console
  screenshot in the CERT Polska report carries three techniques the text layer
  never states; one Ukrainian lure page carries a payload filename found nowhere
  else.

  Crops, never whole pages: a 1:15 web-capture sheet is 105 pixels wide after any
  long-edge normalisation, which is why the local model returned empty JSON after
  100 s and the Anthropic API returns a 400. On real figures a crop costs 977
  input tokens against 2 191 for its page, runs ~5× faster, and gets the
  `figure_kind` right where the page returns one blanket verdict for three
  figures.

- **Attack-chain diagrams become relationships in the graph and the bundle.**
  A figure classified `attack-chain` or `network-diagram` has its connectors
  rendered into `report_text` as `src -> dst` lines, inside the figure's own
  block. Stage 3 then extracts them with the evidence contract it already has,
  so they pass Stage 3d verification and Stage 4 mapping like any other
  relationship — nothing bypasses a hallucination gate.

  Measured on `silkparasite-tracking-a-china-nexus-apt-across-central-asia`,
  whose twelve figures include seven attack-chain diagrams: **35 arrows that were
  previously dropped** now yield **26 relationships, 24 of them with evidence
  inside a figure block** — seven complete DLL-sideloading chains
  (`mpclient.dll → DriveSilkRAT`, `tak_deco_lib.dll → CookiETagRAT`,
  `dsp_ippv2_x64.dll → BloodAlchemy`, …) that appear nowhere in the report's
  text, which on its own yields only 4 extra observables.

- **`VISION_PROVIDER` / `VISION_MODEL`** — a vision backend for `anthropic`,
  `mistral` or `ollama`, deliberately separate from `LLM_PROVIDER`. None of the
  Stage-3 Ollama models can see (`mistral`, `mistral-nemo`, `llama3.2` are all
  text-only), and a text model handed an image does not error — it invents. The
  model is probed for image support before a single figure is sent;
  `python -m pipeline.vlm` reports what the current environment resolves to and
  why, without starting the pipeline.

- **Proposals can be promoted into the coverage selection.** Each row in
  *Proposed detections* gains an **Add** checkbox; ticked rules join the coverage
  selection, the format-board counts and the export. They need it: measured on
  the ShinyHunters report, **199 of the 200 proposals are outside the coverage
  set**, so before this the panel could rank a rule an analyst had no way to act
  on. Promotions persist per job under `coverage.promoted.{jobId}` — a set of
  ADDITIONS, deliberately separate from `coverage.selection.{jobId}`, which holds
  exclusions.

- **A rule's body can be read before trusting its rank.** Clicking a proposal's
  title opens a side drawer with the rule text, its ATT&CK tags, its source link
  and its licence. Bodies are capped at 20,000 characters with the rest one click
  away — the mthcht corpus averages ~176 KB per rule and one measured **825,817
  characters**. The licence is shown prominently rather than in the metadata
  line: `none` means ALL RIGHTS RESERVED, usable locally and not redistributable.

- **`POST /api/rules/lookup`** — metadata for arbitrary canonical rule ids, and
  their bodies on demand (`include_body`, capped at 500 ids). Deliberately not
  job-scoped: the proposals panel shows rules outside the report's tag join by
  construction.

### Fixed

#### A report submitted while the workers are busy is no longer thrown away, 2026-09-01

When `WORKER_MAX_CONCURRENT` was reached, the job was marked `queued` and then
handed a `done` progress event. The frontend reads `done` as "this report is
finished", so the analyst saw a completed job that had never run, and nothing
ever picked it up: `queued` was written in four places and **read nowhere in
`api/`**. It was never a broken queue — it was a queue with no consumer.

The bug was written twice, and only one copy could fire. The check in
`_run_pipeline` runs inside the spawned subprocess, which holds its own fresh
copy of `_job_counter` starting at zero, so it always passed; that copy is
deleted. `run_pipeline_async` now emits a `queued` event, never `done`, and
returns `"started"` / `"queued"` / `"rejected"`.

The consumer is the watcher thread that already waits on each subprocess: after
it releases the slot it claims the next waiting job, atomically, with
`UPDATE jobs SET status='processing' WHERE id=? AND status='queued'` and a
`rowcount` check — two watchers finishing together cannot take the same job. A
job whose upload has vanished is failed rather than retried forever. On startup
`requeue_orphans()` returns anything left `processing` by a restart to the
queue, so a redeploy no longer strands work in a state nothing finishes.

`API_QUEUE_MAX_DEPTH` (default 50, 0 = unbounded) bounds the wait: beyond it the
upload is refused with HTTP 503 instead of being accepted and dropped. The
`status` field of `/api/upload` and `/api/ingest/*` still reads `processing` for
work that started; only the genuinely new case reports `queued`.

Deliberately not adopted: Celery, RQ and ARQ. The first two default to `fork`,
which deadlocks against Torch's OpenMP pool — the reason `spawn` was chosen here
in the first place — and ARQ is asyncio, which does nothing for work bounded by
CPU and 4.4 GB of resident weights. ADR-0002 reached the same conclusion in June
and its action items are still open; ADR-0036 records why.

`scripts/measure_cold_start.py` measures what a worker actually pays at startup
(imports, model loads, peak RSS) and suggests a pool size from the host's RAM.
It refuses to suggest one when any step fails, and exits non-zero: a partial run
leaves the peak RSS at the cost of the bare imports, and the formula then
recommends a pool several times too large — measured 16 on a 15 GB host where
the answer is 2.

#### The frontend builds from Linux again, 2026-08-30

`frontend/node_modules` had been installed from Windows, leaving
`@rollup/rollup-win32-*` plus `.bin` shims that `exec node.exe`, so
`npm run build` under WSL died with `exec: node.exe: not found`. The error reads
like a PATH problem and is not: the shim's fallback tests `[ -x node ]`, a
*file* test on a bare name that never consults PATH, so it falls through to
`node.exe` and fails.

Reinstalled with `npm ci` from WSL — Linux is the deployment target `setup.sh`
supports, and the two platforms cannot share one `node_modules`. `npm run build`
(tsc + vite, 33s) and `npm test` (9 files, 69 tests) are both green from WSL.

#### `iocs` is a cross-check, not an extraction path (ADR-0032 amendment)

§3 of ADR-0032 described the vision model as returning "observables", which
reads as though they were extracted; `render_block` never injected them.
Measured over two production runs — the first time Stage 1f ran through
`read_figures` at all — **63 of 64** listed IoCs were already in the
transcription, so injecting the list buys almost no recall.

The one that was not is a phishing URL the model transcribed twice and garbled
differently each time (`accounts.gooq e.com/A3/signin/?de=ntifier?...`), so
injecting it would have added a domain that does not exist to the bundle as an
Indicator, with no stage able to catch it. The same amendment corrects its
predecessor: `render_block` *does* call `render_edges`, so diagram arrows have
reached STIX since `a390bae`.

#### Documentation caught up with the code, 2026-08-30

Stage 1f was wired into `api/worker.py` and absent from the README, which
mentioned "figure", "vision" and "VLM" zero times. Also added: six undocumented
REST endpoints, three missing tables and five missing columns in the schema,
seven undocumented dependencies including the `requirements-optional.txt` that
carries Playwright for the URL capture the README already documented, and a test
count stale by a factor of 1.8 (571 → 1047 across 64 modules). `pytest.ini`
gained `testpaths = tests`, so a bare `pytest` no longer collects 14 tests
vendored under `corpora/sigmahq/`.


#### Duplicated logic folded into shared helpers, 2026-08-29

An AST clone scan over `pipeline/`, `api/` and `models/` (560 functions, 76
files) found four groups of exact clones and four near-duplicate pairs. Seven
were folded; the rest were left alone with a reason. Net **−258 / +70** lines
across 22 files, plus four small shared modules and a behaviour-lock test file.

- **One vocabulary for boolean environment flags** (`pipeline/env_flags.py`).
  Seven call sites each parsed their flag differently — `== "1"`,
  `in ("true","1","yes")`, `not in ("false","0","no")`, `!= "true"` — so
  `ENABLE_CONSENSUS=1` left consensus **off** while `ENABLE_STIX_VERIFICATION=1`
  turned verification **on**. Worse, `api/run_config.py` answered with a *third*
  vocabulary and wrote that answer into the bundle's provenance block, so a run
  could be recorded as `consensus: true` when stage 3e never ran — the exact
  failure ADR-0024 Phase B added the run config to prevent. Those three entries
  now call the stages' own predicates (`verify_enabled`, `consensus_enabled`),
  the way the other four already did.

  `scripts/check_flag_equivalence.py` compares the old and new semantics for all
  eight flags across 32 values and reports every divergence. Verdict: **no
  documented configuration changes behaviour**. Two undocumented spellings do —
  `CYNER_ENABLED=off` and `GLINER_ENABLED=off` used to leave the stage *enabled*
  and now disable it, which is what the operator asked for.

- **The worker no longer merges Stage-2d entities with its own copy of the merge.**
  `_merge_cyner_into` was byte-identical to `BaseExtractionStage.merge_into` —
  the helper `pipeline/base.py` exists to stop stages reimplementing — and it was
  the copy production ran, since the worker calls Stage 2d directly rather than
  through `StageRegistry.run_all`. The two tests locking `merge_into`'s
  intra-batch dedup fix covered only the unused one.

- **`_parse_verification_response`** was duplicated between `stage3d_verify` and
  `stage3f_ttp_verify`, identical bar one docstring line, and is now
  `pipeline/llm_parse.parse_numbered_claims`.

- **`_unescape_content` / `_unescape_literal`** shared a 25-line single-pass
  decoder differing only in their escape table; both now call
  `pipeline/detection/textutil.unescape`, keeping their names so
  `tests/test_escape_unescaping.py` still locks the behaviour.

- **The STIX dict-or-attribute accessor** existed four times across stage 4, 4b
  and 4c (`_field`, `_otype`, `_type`, `_name`); one `pipeline/stix_access.field`
  now backs all of them.

- **The `404 Job not found` guard** was repeated verbatim in ten handlers across
  four route modules, now `api/routes/_common.require_job`. It takes the caller's
  open connection rather than being a FastAPI dependency, which would have added
  a second SQLite connection per request.

- **`usePref`** was copy-pasted into `ThemeContext.tsx` and `Review.tsx`; it is
  now `frontend/src/hooks/usePref.ts`.

A second pass then covered `scripts/`, which the first scan had skipped:

- **`audit_store_invariants.py` held six copies of one invariant.**
  `check_atoms_orphan`, `check_techniques_orphan`, `check_related_orphan`,
  `check_rule_bytes_missing`, `check_entity_orphan_job` and
  `check_relationship_orphan_job` were the same 21-line query shape — count the
  rows of a child table whose foreign key resolves to nothing, sample three,
  wrap in a `Finding` — differing only in table and column names. They are now
  one `_check_orphan(conn, name)` driven by an `_ORPHAN_SPECS` table, 639 → 569
  lines. `rule_bytes.missing` runs the relation the other way round (rules with
  no bytes row) but is the same shape, so it moved into the table too. Table and
  column names are interpolated into the SQL — SQLite cannot bind an
  identifier — so each is checked against `^[A-Za-z_][A-Za-z0-9_]*$` first.

  Verified by diffing the script's full output against the pre-refactor run:
  identical, all 16 invariants, character for character.

- **The two `_split_sentences` now have different names.** `stage2c` unwraps
  PDF hard-wraps and drops segments of 20 characters or fewer; `stage4` splits
  on a regex and keeps everything non-empty. One name for two incompatible
  notions of "sentence", in the same pipeline, where the indices of one do not
  address the segments of the other. They are now
  `_split_candidate_sentences` and `_split_evidence_sentences`. Not a
  deduplication — the opposite: making two things that were never the same stop
  looking interchangeable.

A third pass covered `frontend/src`, which no clone detector had ever seen — the
Python one is an AST walker and stops at `.py`. An equivalent built on the
TypeScript compiler API found the frontend far cleaner than the backend: four
small exact-clone groups over 272 functions. Two were worth folding, into
`frontend/src/hooks/sets.ts`:

- **`persist` was duplicated between `usePromotedRules` and `useRuleSelection`**,
  identical bar the storage key, and each carried its own comment describing the
  same bug: persisting from a `useEffect` fires on the mount pass while the
  closure still holds the initial empty set, so it wrote `[]` over the value
  just loaded. Two copies of a fix whose justification had to be written twice.
  Both now call `saveStringSet` / `loadStringSet`.

  `useRuleSelection` also read its stored value with a bare
  `JSON.parse(raw) as string[]`, where the sibling validated the shape. The
  shared loader keeps the stricter guard, so a corrupt or hand-edited entry now
  yields an empty set instead of a `Set` of non-strings.

- **The "toggle an id in a `Set`" updater appeared three times in
  `Marginalia.tsx`** and once more inside `usePromotedRules.toggle`, always the
  same five lines. Now `toggleInSet`.

**A test that did not lock what its comment claimed.** Making `saveStringSet` a
no-op — removing persistence outright — left all three tests in
`useRuleSelection.test.ts` green. All three assert that something is *never*
written, so they pass trivially when nothing is written at all. A positive test
was added (`writes the exclusion to this job's key when one is toggled`) and
verified to fail against that mutant.

Frontend: 69 tests pass (up from 56), `tsc --noEmit` clean, −77/+35 lines.

Deliberately **not** merged: the three `_normalize` / `_add` atom extractors
(their per-class rules have diverged, and unifying them silently changes what the
atom index holds — it needs a measured before/after first); `store.py`'s two
chunked technique queries (the `EXISTS`-vs-`JOIN` split is documented and
measured); `_merge_gliner_into` (it has real high-precision-source logic on top);
and `_strip_quotes` / `_unquote` (one strips `'` and `"`, the other only `"`).

#### Bug hunt, 2026-08-28

A sweep over the detection, evidence, STIX and UI paths, driven by real-store
measurement rather than by reading alone. The 938-test suite was green before
and after every one of these — none of them was visible to it, so each fix
lands with a test that fails when the defect is put back (verified by putting
it back).

Checked against real data and found **clean**, which is worth recording so the
next sweep can start elsewhere: the regex extractors over 415,981 characters of
stored report text (0 contract violations across hashes, IPs, domains, URLs,
emails, MACs, ASNs, CVEs, paths, registry keys); the Suricata negation guard
(3,628 rules with a negated `content:`, 0 leaked atoms); the YARA extractor
(777 rules using `not`, none indexing a negated string — YARA negates
`filesize` and `pe.*`, not literals); dedup election (75,127 clusters, exactly
one canonical each); graph-completion provenance (2,586 premise refs, 0
dangling); `web_capture`'s SSRF validation (scheme, port, host blocklist and
every resolved address must be public — a trailing-dot `localhost.` is caught
by the IP check); STIX pattern escaping; and an adversarial-input sweep over
every pure function in the detection and evidence modules, which raised nothing.

- **The atom index held what rules EXCLUDE, indexed as what they look for**
  (ADR-0034). `extract_atoms` walked the whole `detection:` block, but a Sigma
  rule keeps its exclusions there too — only the `condition` says which is
  which. Measured over the full store: **14,037 atoms across 1,742 rules
  (15.3%)** existed solely because a negated selection was walked. They are the
  exclusion vocabulary of Windows detection engineering — `svchost.exe` (80
  rules), `explorer.exe` (75), `msmpeng.exe` (62, Windows Defender),
  `teams.exe` (43), `c:/windows/system32/` (112). A report mentioning
  `explorer.exe` was pulling in 75 rules whose only reason to name it is to not
  fire on it.

  The condition is parsed rather than the `filter*` naming convention trusted:
  measured, **10 rules use a `filter*` selection positively and 72 negate a
  selection not named `filter*`** (`legitimate_process_path`, `falsepositives`,
  `exclude_tlds`, `z_flag_unset`). Both failure modes are silent.
  **Requires a store rebuild to take effect** — the fix is in the extractor.

  Measured at the other end, the panel: **7 of 2,400 served proposals (0.3%)**
  rested only on excluded values — IDF already suppresses `svchost.exe` and
  friends, so what survived was the *specific* exclusion. Small, but inverted:
  *"Notepad++ Updater DNS Query to Uncommon Domains"* was served at score 0.470
  because the report mentioned `github.com`, which that rule excludes precisely
  because it is where the updater is supposed to go.

- **`locate()` reported full coverage for a quote containing a word absent from
  the report.** When the normalised quote had edge whitespace, `nq.split(' ')`
  produced empty words, so the two binary searches indexed more words than the
  coverage fraction was computed against. A quote whose last word was
  hallucinated came back `coverage = 1.000` instead of `0.875` — a hole in the
  guard that demotes an unlocatable quote from `reported` to `inferred`.

- **One character silently shifted every evidence offset after it.**
  `_normalise` assumed `str.lower()` is length-preserving. U+0130 (Turkish
  dotted I) lowercases to two characters, which made the normalised string
  longer than its index map, so every span resolved after it was off by one.
  Now handled the way ligatures already were.

- **`evidence_start` did not delimit anything.** `locate()` returns a start
  *and an end*; only the start was stored. Since `evidence_text` is the model's
  wording and normalisation folds curly quotes and whitespace runs, the two
  differ in length — measured, **68 of 313 stored quotes (21.7%)** could not be
  recovered by `report_text[start:start + len(evidence_text)]`. New
  `entities.evidence_end` column; existing rows are reported as legacy rather
  than as corrupt.

- **Figure ordinals followed thread-completion order, not reading order.**
  `read_figures` appends cache hits in candidate order and parallel reads in
  arrival order, then sorted on `page` alone. Python's sort being stable, two
  figures on one page kept that construction order — so a cached figure, or one
  whose read finished first, took ordinal 1 from the figure printed above it.
  Now sorted on `(page, top, x0)`, the key `find_figures` itself uses and the
  key `inject_append`'s docstring already claimed.

- **`with get_conn() as conn:` was never a transaction.** Connections open with
  `isolation_level=None`, so every statement inside such a block is already
  committed and sqlite3's rollback on exception has nothing to undo — verified
  with a DELETE + INSERT that survived an exception raised between them. New
  `api.db.transaction()`, applied where a partial write loses data:
  `figure_store.save_spans` (DELETE then INSERT) and `dedupe_store`, whose
  `UPDATE ... SET is_canonical=0` used to commit on its own — leaving a window
  in which **every rule in the store read as non-canonical**, which is what
  coverage and drill-down filter on.

- **Atoms could carry a leading space and so match nothing.** For `image` and
  `file`, the basename was taken after the path split but not re-stripped;
  49 values in the store, e.g. `" 2>nul"` and `" rev_shell.py"`. A report
  observable is stripped, so these could never match.

- **An object could be related to itself.** `_add_relationship` and the LLM
  edge loop both resolve their endpoints through `name_to_stix`, which merges
  aliases — so two surface forms of one actor collapse onto a single id and the
  edge survived. `seen_rel_keys` cannot catch it: each is one edge, not a
  repeat. Measured over the 12 stored bundles: **6 self-edges in 2 reports** —
  `Sandworm Team related-to Sandworm Team`, `EXARAMEL drops EXARAMEL`, and four
  IP addresses related to themselves. `_pin_edge_key` and
  `stage4b._rewrite_refs` already refused self-pairs; these two paths had
  drifted from the mirror they document.

- **Merging chunks silently dropped evidence quotes.** `_merge_results`
  deduplicated TTPs and relationships with plain last-write-wins, and
  `evidence_text` is optional — so a later chunk restating a technique *without*
  a quote erased the chunk that had one. The result depended on chunk order:
  reversing two chunks changed the output. It also let confidence 0.5 replace
  0.9, and a one-word quote (`"downloaded"`) replace a full clause. Duplicates
  are now resolved by evidence, then by confidence, keeping the incumbent on a
  tie so the merge is deterministic. This is the field ADR-0028 is entirely
  about.

- **Frontend: a job's rule selection could be written under another job's key.**
  `useRuleSelection` persisted through a `useEffect` on `[excluded, jobId]`.
  That effect also fires on the pass where `jobId` has already changed but
  `excluded` still holds the previous job's value, and on the mount pass where
  the closure holds the initial empty set — both reproduced in
  `useRuleSelection.test.ts`, which recorded job A's exclusions being written to
  job B's key and `[]` being written over a stored selection. Persistence moved
  into the mutators, which is the rule its twin `usePromotedRules` already
  documents and the last place in the frontend that had not adopted it.

- **Stage 1f never ran on a URL capture, and its figures sat one filename
  away.** ADR-0029 deliberately ingests `{job_id}.txt`, the rendered DOM, because
  the PDF text layer wraps a 64-character hash into column fragments and loses
  28% of the observables. But `worker.py` gated Stage 1f on the *ingested*
  file's suffix, so every capture was skipped — while `{job_id}.pdf`, the
  archive holding every diagram, sat beside it untouched. ADR-0029 and ADR-0032
  did not compose. `_figure_source_pdf()` now resolves the archive; the text
  still comes from the DOM and the figures now come from the PDF, which is what
  both ADRs wanted separately. Offsets are unaffected — `inject_append` appends
  figure blocks after the document text either way.

- **The geometric triage discarded most figures on a tall-sheet capture.**
  `MIN_AREA_RATIO` is measured against page area, and a capture is one sheet:
  the SilkParasite report is 960 × 14400 pt, **17× an A4**. Diagrams occupying
  37–51% of a normal page scored 1.3–1.9% and were dropped; the survivors
  cleared the 2% bar by only 12–37%, so a slightly longer article would have
  lost those too. Adds `MIN_FIGURE_AREA_PT2` (40,000 pt², ~200×200) as an **OR**
  with the ratio, never a replacement — on a normal page an image that large
  already exceeds 2%, so nothing previously kept can change.

  Measured across every PDF on disk, which is exactly what that property
  predicts: **all four normal PDFs unchanged** (10→10, 8→8, 75→75, 27→27),
  **13 tall captures 146 → 214 figures (+47%)**, several going from **0 to 5–7**
  — the triage had been finding nothing at all on them. SilkParasite itself goes
  5 → 12, with the 112×150 icon still correctly dropped. These are candidates
  offered to the model, not confirmed figures; the model still classifies a
  `logo` or `none` into an empty block, so the cost is calls, and the benefit is
  not silently discarding real diagrams.

- **`scripts/audit_bundle_invariants.py`** — 16 read-only invariants over every
  stored STIX bundle (id uniqueness and format, dangling `source_ref` /
  `target_ref` / `created_by_ref` / marking refs, report `object_refs`,
  indicator pattern well-formedness, timestamp parsing, confidence range,
  orphans, relationship vocabulary). 15 of the 16 were clean on first run; the
  self-edge check is what found the bug above.

- **`scripts/audit_store_invariants.py`** — a read-only harness checking 16
  invariants over the live store (orphans, dedup election, atom
  normalisation, figure spans, evidence spans, JSON columns). Two of its
  invariants were wrong when first written and are documented as such: grouping
  the dedup election on `dedup_key` reported 5,036 false failures, because
  provenance folding merges rules that do not share a key; and the
  "wildcard-free" atom contract is a Sigma rule — YARA and Suricata literals
  carry `*` and `?` as content (`select * from moz_logins`).

- **A ubiquitous value could admit a rule into the panel and the export.**
  ADR-0030 ruled such a value contributes zero to corroboration, but it was still
  allowed to *admit* — which is worse, because admission is what reaches the ZIP.
  Measured on the Cisco SD-WAN report: **60 rules served, 50 justified by nothing
  but `/bin/bash` (39), `/etc/passwd` (10) and `/etc/shadow` (3)**, while the
  proposals panel beside it reported 14. Across eleven reports the panel now
  serves **267 rules rather than 1,069**. A ubiquitous hit is still displayed as
  support on a rule that earned its place.

- **A file's basename escaped the ubiquity check.** Observables carry both the
  full path and its basename, so `/etc/shadow` was classified ubiquitous while
  bare `shadow` read as discriminating — it and `auth.log` were the only thing
  admitting all 10 rules the Cisco report served after the fix above.
  `UBIQUITOUS_SYSTEM_FILES` now covers standard OS files by name, and the
  `/var/log` paths joined the exact-path table.

- **CVE ids reached no evidence path.** `MATCHABLE` has no `cve` key, so a rule
  naming the vulnerability a report is *about* was invisible to the coverage
  panel. `cve_evidence` resolves them through the ADR-0031 FTS index, as title
  evidence that admits but never corroborates. `cve-2021-44228` names 120 rules;
  a 2026 zero-day names none, which is the honest answer rather than a failure.

- **Promoted rules never reached the ZIP.** Both download buttons took a
  shortcut: when nothing was *excluded* — the default state — they used the
  streaming `GET /detections/export`, which rebuilds the archive server-side from
  the report's own rules and knows nothing about promotions. So ticking **Add**
  updated the coverage counts and then the ZIP silently shipped without those
  rules. Both buttons now send the explicit id list as soon as anything has been
  promoted. The Review button's count also double-counted a promotion that was
  already covered — it read 6 for a 5-rule archive.

- **The export could not package half of what the coverage panel served.**
  `rule_bodies_for_job` still selected by ATT&CK tag alone, so every rule reached
  by evidence — all of YARA, plus ADR-0031 brand hits — appeared in the panel and
  was then silently dropped from the ZIP. Measured across six reports: **582 of
  1,069 served rules, 54%**, including 264 of CERT Polska's 508 and 124 of
  aeternum's 160. Evidence-reached rules now join the export selection with an
  empty `techniques` list, which is the truth about them.

### Added
- **Brand evidence, mined from the campaign's own domains** (ADR-0031).  A rule
  whose **title** names what the report targets is now admitted to the coverage
  panel, in a weaker tier that never corroborates and always sorts below
  literal-value evidence.

  This fixes a false-negative mode ADR-0030 introduced and did not measure: it
  validated the top of the *kept* list and never looked at what was *dropped*.
  On the UNC6671 vishing report all 79 campaign domains were freshly registered,
  so no public rule held a single one of its 98 values — verified against the
  whole 363,166-row atom index — and the panel served **0**.  Meanwhile the store
  held **32 Okta rules**, including `Okta FastPass Phishing Detection`, and
  "okta" appeared in 7 of those domains (`oktaenroll.com`, `keyokta.com`,
  `myoktasso.com`, …).

  Brands are found without a gazetteer: **a substring recurring across ≥3 of the
  report's domains is a campaign theme**, and recurrence is itself the noise
  filter — the one-off `sqfepjvmrd.xyz` yields nothing at any threshold.  Three
  guards, each forced by measurement: word boundaries (as substrings, `reat`
  matched **52,775** rules — it is inside "c*reat*ed" and "th*reat*"), a cap of
  50 rules per token (okta 31, polygon 22, ms365 8 — against port 160, create
  155, secure 124), and a stoplist of domain-construction vocabulary
  (`passkey` recurs 60 times on UNC6671 and names a concept, not a product).

  Result: UNC6671 **0 → 31 rules**, all Okta and Scattered Spider — the cluster
  the report is about.  aeternum 138 → 160 (`polygon`), distinct-clusters 3 → 11
  (`ms365`).  apt44 and CERT Polska gain nothing, which is the noise floor
  holding.  `≥2 corroborated` stayed at 26 across all reports: brand evidence
  corroborated nowhere.

- **An FTS5 index over rule title and description** (`rule_text`), built by
  `scripts/build_rule_text.py`.  Looking a token up by scanning `detection_rules`
  cost **4.1 s**, and the first implementation needed two sweeps — 12.8 s on one
  report, against a panel that answers in 2.9 s.  FTS5 answers in **0.4 ms**, and
  its tokenizer *is* the word-boundary semantics the match needs, so the regex
  went away rather than being reimplemented.  Builds in 26.9 s, costs 22 MB, and
  is optional: brand evidence is simply absent while the table is empty, exactly
  as proposals degrade while the atom index is unbuilt.  No corpus re-clone.

### Fixed
- **A hostname typed as a file is no longer treated as a file** (ADR-0031).
  ADR-0025 put this gate on the domain side so `agent.ashx` cannot become a
  domain; the mirror was missing.  On UNC6671 all 78 `file`/`image` observables
  were the campaign's domains and 77 duplicated a `domain` observable already
  present — **175 observables for 98 distinct values**.  Beyond the wrong count,
  `file` reaches `{file, image, cmdline, strlit}` and admits substring matching,
  which is how `file: gmail.com` came to match an lsassy rule.

  The value is **re-routed to `domain`, not dropped**, so it survives when the
  extractor typed it only as a file; a value carrying a path separator is always
  kept as a file.  UNC6671 175 → 97 observables, distinct-clusters 71 → 56, while
  genuine files are untouched (CERT Polska keeps all 40, aeternum all 26).

### Changed
- **The coverage panel now serves only rules backed by something the report
  actually contains** (ADR-0030).  Measured across the seven reports in the live
  store, the ATT&CK tag join proposed **86,453 rules of which 1,011 — 1.05% —
  hold any report value**; on one report the ratio was 3 in 12,280.  The panel is
  also 2.3× faster (41.6 s → 18.3 s in total), because it stops materialising
  rules it was going to show without justification.  `evidence_only=False`
  restores the unfiltered join for the ZIP export and the backlog view.

  **526 rules become visible that no view could previously reach** — over half
  the gated set.  Two atom classes were indexed and referenced by nothing:
  `strlit` (53,517 atoms — every YARA string and every Suricata `content:`) and
  `pipe` (14,468 Sigma named pipes).  Since **none of the 16,314 canonical YARA
  rules carries an ATT&CK tag**, an exact hash was YARA's only way into any view;
  the tag join could not reach it and the atom matcher would not.  Widening
  `MATCHABLE` takes YARA rules with evidence from 32 to 73 and Suricata from 71
  to 117.  On the Aeternum report the panel goes from 0 YARA rules to 16.

- **Corroboration is counted over discriminating values, and ranks the list**
  (ADR-0030).  Rules holding several distinct report values now sort first, and
  the noisy-OR over a hard cap of four matches is replaced by a saturating sum,
  so a third and a fourth genuine observable keep moving the score instead of
  hitting the ceiling.

  Document frequency could not decide what counts: on the live store it keeps
  `certutil` (df 15), `ping` (10), `tasklist` (7) and `netstat` (9) while
  stripping `api.telegram.org` (60) — it measures rarity in the *rule corpus*,
  which is not the question.  A static table (`pipeline/detection/control.py`,
  seeded from LOLBAS and the OS binary sets) classifies each value instead.
  Ubiquitous values are still shown as supporting evidence; they never score.
  Effect: rules with ≥2 corroborating values fell from 174 to 26, losing
  fourteen apt44 rules tied on `powershell.exe + schtasks.exe` and keeping
  `SMOKELOADER + TrickBot` and `rsocx + rsocx.exe`.

  On the Aeternum blockchain-C2 report the top of the list is now its GitHub C2
  path, its Telegram channel and the Smart Chain RPC endpoints the report is
  about.  Previously it was `gmail.com` matching ET "Google Talk" signatures,
  reached because an attacker's mail address had been reduced to its free-mail
  domain.

### Added
- **Two more ways to start a job: paste text, or give a URL** (ADR-0029).  Both
  land exactly where an upload lands — a file under `uploads/{job_id}`, a `jobs`
  row, `run_pipeline_async` — so nothing downstream of Stage 1 knows the
  difference, including the source viewer and `_delete_job_files`.

  `POST /api/ingest/text` picks between `.html`, `.md` and `.txt` from the paste
  itself, HTML first — a `<li>` also trips the Markdown list pattern, and
  misfiling markup as Markdown keeps the tags.

  **Pasted HTML is now stripped instead of ingested raw.**  It used to land as
  `.txt` and reach the extractor with its markup, so `<div class="post">` read as
  content.  On the live Unit 42 page, pasting its source: 258,095 characters
  handed to Stage 1 before, **35,971** now, and 41 bogus observables gone —
  `cdn.cookielaw.org`, `fonts.googleapis.com`, the site's own navigation.  Only
  one real observable is lost with them, a SHA-256 that exists solely inside a
  VirusTotal `href`; `get_text()` reads text, not attributes.  A paste that is
  markup and nothing else is refused rather than queued.

  `POST /api/ingest/url` renders the page with a headless Chromium.  A plain
  HTTP fetch was tried first and rejected on measurement: the Microsoft security
  blog answers **403** to any non-browser client, and on a DFIR Report post the
  usual `article`/`main` heuristic returns **506 characters of 50,800** — the
  page has no `<article>` element at all.

  The capture writes **two artefacts**, and they are not interchangeable: the
  `.pdf` is the archive the analyst reviews, the rendered DOM text is what the
  pipeline ingests.  Measured over 7 CTI reports, ingesting the PDF instead
  keeps **99.6% of the characters and 72.2% of the observables** — on the
  COLDRIVER report, 9 of 12 SHA-256 hashes are destroyed, because the IOC table
  renders in a narrow column and each 64-character hash wraps into 24-character
  fragments that the text layer interleaves with the neighbouring cells.
  Keeping the prose and losing the IOC table is the worst available trade.

  A capture whose DOM renders under 200 characters is **refused**, naming
  JavaScript as the likely cause.  cert.gov.ua is fully client-rendered and
  produced a valid 944-byte PDF containing a blank page — a zero-byte check does
  not catch that, and the pipeline would have run five stages on nothing.

  The capture assumes the page is hostile, because the URL comes from a report
  about an adversary:

  - JavaScript **off** unless the analyst opts in per capture — which also turns
    out to be what makes capture work at all: unit42.paloaltonetworks.com serves
    a **0-character** body to a JS-enabled headless browser (bot protection) and
    **25,909** characters with JS off, because the blanking script never runs;
  - every URL — the page and each subresource — checked for scheme, port,
    credentials, blocked host, and **every** resolved address being public.  One
    private answer among several rejects it, which is what stops DNS rebinding;
  - only `document`/`stylesheet`/`image`/`font` allowed through the context;
  - **the Chromium sandbox forced back on.**  Playwright's `launch()` defaults
    `chromium_sandbox` to `False` and appends `--no-sandbox` itself, so an
    argument list written specifically to avoid it still ran unsandboxed.

  Playwright is an **optional** dependency: absent, `/api/ingest/url` answers
  503 and the UI points at the Paste tab.  `make install-capture` installs it;
  `setup.sh` gained a `--no-capture` flag and ends its capture section with a
  real Chromium launch, because `playwright install chromium` succeeds without
  the system libraries and then dies at runtime with
  `error while loading shared libraries: libasound.so.2`.

- **One "New report" modal replaces the three-tab ingest panel.**  A single
  field works out whether it was handed prose, a URL, or a dropped file, so the
  tab click before the most common action is gone; the dashboard gets a page-wide
  drop target and denser kanban cards (the status pill was saying the same thing
  as the column it sat in, so it became a dot and a row disappeared).

  The design called for a ⌘N / Ctrl+N shortcut and it was built, then removed:
  both are reserved by the browser for "new window" and never reach the page, so
  `preventDefault()` cannot claim them. It worked on no platform, while the badge
  on the button promised that it did.

  **Behaviour change worth noting: TLP and PAP no longer default to `AMBER`.**
  They start unset and gate submission — the button reads "Set TLP & PAP to
  continue" until both are chosen, and they reset every time the modal opens.
  Every marking in `object_marking_refs` is now a decision rather than a default.

- **Captured pages print as one tall sheet instead of 25 A4 pages.**  On the
  INDUSTROYER.V2 report the archive went from 25 pages to 2, from 24 places
  where an image or paragraph is cut to 1, and from 6 pages with the site's
  sticky nav painted over the article text to none.  Page 9 of the old output
  read `Cloud BloSgleep Prior tCoo InEtCac-1t 0s4ales` — the nav bar interleaved
  with the prose, character by character.  `emulate_media("print")` was tried
  first and changed nothing at all: that site ships no print stylesheet.  The
  fix is to neutralise `position: fixed`/`sticky` before printing (12 elements
  on that page) and to size the sheet to the document, capped at 14,400pt — the
  largest page Acrobat will read.

- **Captured pages keep their code blocks and their figures.**  Two defects that
  only show on paper, both found on reports an analyst asked to capture:

  A container that scrolls on screen is a container that is *cut* in a PDF.  Two
  `<pre>` blocks 952px and 1071px wide inside a 739px column lost 22% and 31% of
  two command listings; expanding scrollers and wrapping `pre` before printing
  recovered **530 characters of code**.

  A JavaScript lazy-loader parks its URL in `data-src`, and with page scripts
  disabled nothing ever copies it into `src` — so the browser never fetches the
  image.  On a report using lozad.js, **31 of 98 images had no `src`**, and the
  archive held 11 distinct images, every one an icon.  Making that copy directly
  takes it to **32, of which 26 are figures**, and the file from 2.8 MB to
  9.5 MB.  No page script runs, and the images still pass the request filter.

- **A full-screen composer for pasted reports.**  The inline box in the
  dashboard panel is 180 px — about nine lines of a 50,000-character report —
  and on a 1280×620 window the "Ingest text" button sat **34 px below the fold**
  with the TLP/PAP selects 88 px below it, so the analyst could see neither what
  they had pasted nor how to submit it.  An **Expand** button opens a modal
  composer: the textarea fills the dialog (363 px on that same window), TLP/PAP
  and the submit button ride in its footer, Escape and a backdrop click close
  it, and the text is shared with the inline tab in both directions.

  The backdrop closes on `mousedown`, not `click`: with `click`, a text
  selection that starts inside the textarea and releases on the backdrop would
  dismiss the dialog and discard the paste.

  The URL tab's controls now wrap instead of overflowing on a narrow window.

- **The server must not run as root**, now that the Chromium sandbox is forced
  on: Chromium refuses to run as root while sandboxed, so `/api/ingest/url`
  answers 503 from a `sudo su` shell.  Documented in the README quick start and
  in `setup.sh`'s next steps.  A browser that cannot launch now raises
  `CaptureUnavailable` → **503** instead of escaping as a 500 ASGI traceback, and
  the message separates the three causes — running as root, a browser installed
  under a different account's HOME, or a missing system library — and always
  quotes the underlying Playwright error.  `make check` launches a real Chromium
  rather than importing the package, which is what reported a green tick while
  the endpoint was failing.

- `scripts/measure_web_capture.py` — measures what the PDF round-trip costs:
  character retention against the DOM, and how many IOCs survive it.

### Fixed
- **Stage 2c's evidence was being thrown away at the merge.** The semantic
  matcher *selects* a sentence from the report, so its evidence is verbatim by
  construction — measured **120/120 locatable**, against 109/280 for the LLM's
  written descriptions. But Stage 2c stored that sentence in `description`, and
  `normalize_ttps` then picked between the two by **length**:

  ```python
  if len(result_ttp.description) > len(existing.description):
      # the LLM's description replaces the semantic evidence sentence
  ```

  A quote and a summary compared by length in one field — the ADR-0028 defect
  one stage earlier. The two now live in separate fields and merge on separate
  rules: the description by length, the evidence by provenance.

  A second distinction the code did not make: the 0.62 cosine floor answers
  *"may this match create a technique?"* — it does **not** answer *"may it supply
  the sentence for a technique the LLM independently found?"* In that
  corroboration case two signals agree on the id and the LLM already vouched for
  it, so the semantic sentence is the better citation at any confidence.
  Restricting evidence to the high floor left the first fix inert (only 16 of
  120 matches clear 0.62): 38.9% → 39.3%. Lifting it for corroboration only:
  **38.9% → 43.9%** across the four reports, 43.6% → 50.4% on APT44 — **without
  re-running the LLM**. That is a floor, not a ceiling: it measures old stored
  TTPs that carry no `evidence_text` of their own.

  Agreement between the two extractors is large — 116 of 120 semantic techniques
  are also found by the LLM, which contributes 164 more — so the semantic stage
  is not a second opinion on *what* is present, it is a source of *evidence* for
  what the LLM already found.
- **Two response ceilings silently discarded whole LLM chunks.** Found on the
  first real call under the ADR-0028 contract, invisible to every unit test.
  `max_tokens` was hard-coded to 4096 at both provider call sites: the reply was
  cut mid-object at 14,812 characters and **TTPs, relationships and malware
  families were all lost**, not just the truncated tail. Raising it exposed the
  second guard — `_MAX_RESPONSE_LENGTH` at 16,000 characters, which *truncates
  the string*, so a complete and valid 23,324-character reply became invalid
  JSON. Now `_MAX_OUTPUT_TOKENS` (8192, `LLM_MAX_OUTPUT_TOKENS`) and 48,000
  characters, coupled in a comment: the character cap must stay above the token
  ceiling times ~4 or it silently undoes it.
- **344 orphan `course-of-action` objects.** Measured across the four stored
  bundles: 10.4% of every bundle — the third most numerous object type — and
  **not one carried a single relationship**. A STIX consumer received them as
  free-floating nodes. The default relationship model now declares the four
  `mitigates` pairs STIX 2.1 Appendix B allows, deliberately on **Auto**: a
  pinned rule is a Cartesian product and `course-of-action` is unanchorable
  (0/344 locatable), so the ADR-0027 gate cannot filter it — pinning would add
  12,768 candidate pairs on CERT Polska and 18,408 on APT44.

### Added
- **TTPs must quote, not describe** (ADR-0028) — what the pipeline read as
  evidence for a technique was a **`description`**, and the prompt asked for
  exactly that. `TTPExtracted` had no evidence field at all, while
  `RelationshipExtracted` twenty lines below already carried `evidence_text`
  ("verbatim quote from source text") and `evidence_label`, and the prompt's
  anti-fabrication rules applied only to relationships.

  Measured over every stored quote with the new locator — same model, same
  reports, same call: relationship quotes locate to a sentence **85.6%** of the
  time (215/277 exact, 22 partial), TTP descriptions **38.9%** (103/280 exact).
  **2.2× apart, from the contract alone.**

  Two hypotheses were tested and discarded first. PDF mangling: rejoining
  end-of-line hyphenation recovered **0** of the 166 failures, the alphanumeric
  skeleton 0.7%, fuzzy matching 3.9%. Invention: of those 166, **99.4% have at
  least half their distinctive tokens present in the report** and 24.7% have all
  of them — the model recomposes real facts, it does not fabricate them. One
  case in 166 falls below half.

  `TTPExtracted` now carries `evidence_text` + `evidence_label` under the same
  rules as relationships; `description` is kept and keeps its job. `entities`
  gains `evidence_text`, `evidence_label` and `evidence_start` (additive
  migration). A quote that cannot be located stores a NULL offset and demotes
  the grade one step — it never drops the technique.
- **`pipeline/evidence_span.py`** — locates a quote in the source text and
  returns a span in *original* coordinates, keeping an index map through
  normalisation of the substitutions PDF extraction introduces (curly quotes,
  en/em dashes, five space characters, five ligatures), with a longest-prefix
  and longest-suffix fallback worth 7.9 points over exact matching alone.
  Ligatures are handled apart from the character map because that map may only
  hold one-to-one substitutions — the offset invariant depends on it.
- **Evidence-gated pin materialisation** (ADR-0027) — a pinned rule now emits an
  edge only when the report links the two objects within three sentences. The
  gate applies **only to types whose identity actually appears in prose**,
  measured over the four stored bundles before any code was written: SCOs,
  `malware`, `tool` and `threat-actor` land at **91–100% verbatim**, while
  `attack-pattern` reaches only **24.3%** (16.8% by ATT&CK `external_id`) and
  `course-of-action` **0/344** — those come from ATT&CK mapping, not from the
  text, so pairs touching them are never gated. That exempts 47% of the
  candidate pool by design, and the ADR says so rather than glossing it.

  A second correction the measurement forced: an Indicator's `name`
  (`"Indicator: evil.com"`) never appears in prose — **0/136** — so its anchor is
  the literals parsed out of its `pattern`, which reach **131/136 (96.3%)**.

  Result over the four bundles: **18,426 → 10,278 candidate pairs, 8,148 blocked
  (44.2%)**, with build latency unchanged (399→310 ms, 457→472 ms) because one
  inverted sentence index is built per bundle instead of scanning the text per
  pair. On the edges actually shipped, `x_pin_evidence` goes from **100%
  `unchecked`** to **32.7% carrying a real textual anchor** (`cosentence` or
  `window:N`), the rest explicitly marked `unanchorable`. ShinyHunters stops
  saturating the ADR-0026 cap entirely — the first time on real data that the
  budget is no longer what decides which edges ship.

  `PinRuleStat.blocked` is reported **separately from `truncated`**: "the budget
  ran out" and "the report does not support this pair" are different verdicts.
  Controlled by `"pin_evidence": {"mode": "cooccurrence"|"cartesian", "window": 3}`;
  `"cartesian"` restores the previous behaviour exactly. The window of 3 is
  reused from ADR-0024 Phase C, the only proximity threshold in this project
  backed by a measurement.
- **Rejected, and recorded as such:** dropping the two `attack-pattern` pin rules
  would remove 8,679 candidate pairs for zero code, but Stage 4b only infers 49
  of the edges the pin rule materialises 200 of — so it would cost analysts the
  "which techniques does this malware use, which does this campaign use" view.
  Coverage of that question outweighs graph tidiness.
- **Per-rule budget for policy pins + `x_synthesis_stats`** (ADR-0026) — the
  `max_pinned_edges` cap ADR-0024 introduced turned out to truncate by the
  **rank of the rule in the policy array**. Measured over the four bundles in
  `cti_stix.db`: the cap was saturated **4 times out of 4** (exactly 200 pinned
  edges each, 800 of 2,023 relationships), and on GREYVIBE the 10th rule
  (`malware uses attack-pattern`, 13 × 39 = 507 candidate pairs) consumed the
  whole budget while the **13 rules after it emitted nothing, silently**.

  The budget is now split by **max-min fair share**: rules are served in
  ascending demand order, each taking at most an equal share of the remainder,
  so a small rule is always satisfied in full and its unspent share flows to the
  larger ones. Replaying all four jobs read-only, rules actually served go from
  **20 to 46** (+26). `pin_budget_mode: "sequential"` restores the old
  behaviour; `max_pinned_edges` and `pin_budget_mode` are now validated at the
  API boundary instead of being coerced silently in Stage 4.

  The Report SDO gains `x_synthesis_stats` — per-rule `candidates / emitted /
  truncated` for the pin pass, plus the `CompletionStats` Stage 4b had been
  **returning and having discarded** at the call site since ADR-0013. The worker
  reads it back off the Report for `emit_progress`, so the live channel consumes
  the same record that ships in the bundle.

  What the measurement also showed, and it is in the ADR: the candidate pool is
  **18,426 pairs for a budget of 200**. Fair share ends the starvation, but at
  ~14 edges per rule it distributes arbitrariness evenly rather than removing
  it — which is the evidence for gating pins on textual co-occurrence next.
- **`scripts/measure_pin_allocation.py`** — read-only harness that replays every
  stored job under both allocation modes and prints the per-rule table, read
  back off the rebuilt bundle's `x_synthesis_stats`.
- **Evidence gate in the Policy UI** — a panel above the rule list showing what
  the last run produced (edges emitted / candidate pairs / cut by budget /
  unevidenced, plus Stage 4b's completion counters), and a per-rule badge
  `emitted / candidates` with a fill bar that turns amber when the rule was
  truncated. A rule absent from the last run shows **nothing** rather than `0` —
  unmeasured and zero are not the same claim.

  The controls are the evidence gate (On/Off) and its window, offered as three
  named steps — Strict 1 / Normal 3 / Wide 10 — because a free number field
  invites typing 50 without realising that switches the gate off in practice.
  **`max_pinned_edges` is deliberately NOT exposed**: an analyst cannot know the
  right total before reading the report, and the number scales with report size
  rather than with anything they can judge. It stays in the policy as a safety
  ceiling. "How close must two things be in the text before I link them?" is
  answerable without knowing how big the report is; "how many edges in total?"
  is not.

  New `GET /api/relationship-policy/last-run` serves it from the newest bundle's
  `x_synthesis_stats`. It parses **exactly one** `bundle_json` by design: at
  ~475 KB–1.3 MB per bundle, scanning back until one carries the property would
  make latency depend on how many old bundles are stored. When the newest bundle
  predates ADR-0026 the answer is `available: false` — measured at **101 ms
  median** warm on the real database, of which **0.7 ms is the JSON parse**; the
  rest is reading the blob off the NTFS mount.

### Fixed
- **Saving the relationship policy wiped its `completion` block.** `PUT
  /api/relationship-policy` is a full replacement, and all four save paths in
  the Policy page sent only `{version, global, rules}` — so every edit silently
  dropped the Stage 4b configuration (ADR-0013) that `complete_graph` still
  reads. The stored policy had no `completion` key at all, despite the API
  documenting it. Saves now spread the last server response, so unknown
  top-level keys survive a round-trip.
- **`max_pinned_edges` was never validated.** It was accepted at any type and
  coerced silently inside Stage 4; it is now rejected at the API boundary
  alongside the new `pin_budget_mode`.

### Added
- **Evidence-keyed detection coverage** (ADR-0025) — coverage stops being indexed
  on ATT&CK techniques and becomes indexed on the report's own technical content.
  The measurement that forced it, over the two real reports in `cti_stix.db`
  (75,127 canonical rules): the technique key selects **25,493 rules of which 4
  match anything in the reports**, and **58 of the 64 cells scored ≥2 have no
  matching rule at all**. `T1071.003` scored 3 on 6,573 rules with zero evidence.

  New `GET /api/jobs/{id}/coverage/artifacts` returns one row per technical
  artifact — hash, IP, domain, URL, file, registry key, tool or malware identity —
  scored 3/2/1/0 on whether canonical rules actually hold that value and from how
  many independent corpora, tiered by **Pyramid of Pain** so a hash match and a
  tool-identity match are never averaged together. Every score above 0 names the
  rule and the field that matched. Measured result: **58 artifacts, 4 covered, 50
  uncovered** — sparse by construction, because a fresh campaign's indicators are
  not in public rule corpora, and the uncovered list is the point.

  ATT&CK is kept as an unscored **phase band** in kill-chain order, with two
  independent rows: what the report claims, and where the rules that actually
  matched an artifact sit. The second is sourced from the matching rule's own
  tags, never from the report's TTP extraction, so the gap between them is a real
  roadmap. On ShinyHunters the report spans 14 phases and detections reach 6.
- **`scripts/measure_ttp_vs_observable_coverage.py`** and
  **`scripts/validate_artifact_coverage.py`** — the before/after harness and the
  real-data validation behind ADR-0025.

### Fixed
- **Malware families scored below system utilities.** Validated against a CERT
  Polska energy-sector report (119 techniques, 22 hashes, 25 tools, 10 malware):
  `Ping` scored 2 and `netstat` 3, while `BlackEnergy` scored **1** despite 28
  dedicated YARA/Suricata rules named after it across three corpora. `tool`
  entities scored 2–3 in 12 of 18 cases; `malware` entities scored 0–1 in 8 of 10.

  Structural cause: a tool's binary name is an atom value inside a rule's
  detection block (exact match, 2–3), while a malware family name lives in the
  rule **title** — which was capped at 1. For a family, the rule named after it
  *is* the detection. Title evidence now corroborates, but only for `malware`
  entities, only on the title (a description mention stays weak), and carrying
  the rule's `native_key` so a forked rule still folds to one owner. Result:
  BlackEnergy 1→3, PrestigeRansomware 1→2, Impacket 2→3, while `Ping` stays 2.
- **One technical element was counted several times.** `nircmd.exe` counted twice
  (file + image) and `pastebin.com` three times (domain + file + image); 16 values
  duplicated on one report, and **13 of 28 "covered" rows were duplicate halves**.
  ADR-0014 had already drawn this lesson for ranking and it was never carried into
  coverage. Artifacts fold on the normalized value, with the score recomputed over
  the unioned evidence rather than taken as a max. 116→97 artifacts on CERT
  Polska, 38→29 on ShinyHunters.
- **`.com` was treated as an executable suffix on the file branch**, so
  `pastebin.com` and `curity.com` became `image` observables — DOS COM
  executables. Same carve-out as the domain guard: a `.com` value that is also a
  well-formed hostname is not an executable.
- **The ATT&CK phase columns were missing two tactics.** `mitre_index.json`
  renames `TA0005` to `stealth` (not `defense-evasion`) and adds `TA0112`
  `defense-impairment`, but the Coverage page hard-coded the classic fourteen —
  so **204 enterprise techniques were silently bucketed as "other"**. Both the
  page and `pipeline/detection/phases.py` now carry fifteen columns, locked by
  `test_every_enterprise_tactic_in_the_index_has_a_column`, which fails if a
  future ATT&CK version adds another.
- **The hostname gate ran on rules but not on reports.** `looks_like_domain`
  (ADR-0015) was applied when extracting atoms from Suricata/YARA rules and never
  when normalising a report, so `agent.ashx`, `exfil.tar.zst` and `psemhub.war`
  became `domain` observables — and a bogus domain is rare by construction, so its
  IDF is ~1.0 and it ranks first with maximum confidence. One real report drops
  from 41 to 38 observables with no genuine domain lost. `onion` joins `GTLDS`:
  on 1,399 domain-shaped Sigma atoms failing only the TLD test, Tor addresses were
  the sole real-domain category among filenames (`.exe` 382, `.zip` 163).
- **`store.rule_details` now returns `native_key`.** Corroboration folds a rule
  forked across corpora onto one owner; artifact scoring was re-deriving that key
  from the rule id, which matches the persisted column only by accident of how ids
  are built.
- **Grounding over the shipped bundle, split by evidence label** (ADR-0024
  Phase C) — `tests/eval_pipeline.py -b grounding --from-bundle all` reads
  `jobs.bundle_json` instead of the `relationships` table, which held only 65 of
  the 1,207 edges actually delivered. It prints a census of every edge by
  `x_evidence_label` and scores hallucination **only** over `observed`/`reported`:
  an `assessed` or `inferred` edge makes no claim about a sentence in the report,
  so measuring it against the text reports an assertion as a hallucination.
  What the split reveals: **endpoint grounding is 1.000 (38/38, zero dangling)** —
  every flagged edge has both entities present in the report, just never close
  enough together. Widening to `--rel-window 3 --alias-aware` takes hallucination
  from 0.500 to **0.211**, leaving 8 edges genuinely worth a human read.
- **`scripts/rebuild_bundle_provenance.py`** — replays a stored job in memory
  (strictly read-only, `mode=ro`) under an explicit relationship policy and counts
  the resulting edges by label. Rebuilding the GREYVIBE report under the two
  pinned rules its edge arithmetic implies: **1,140 edges with 914 unlabelled
  becomes 350 edges with 0 unlabelled**, the cap holds at 200, and the warning
  names the rule that hit it.
- **Run-configuration provenance** (ADR-0024 Phase B) — new `jobs.run_config_json`
  column, stamped by the worker immediately after the relationship policy is read,
  so the snapshot is the policy actually passed to `build_stix_bundle` rather than
  whatever the mutable `relationship_policy` row holds when someone later asks. It
  records the policy, the enabled stage list, the embedding model, the resolved
  TTP thresholds, `git rev-parse HEAD`, and an **allow-listed** set of `TTP_*` /
  `ENABLE_*` environment variables — never a scan of `os.environ`, which holds API
  keys. Without this a bundle cannot be explained: the 872 unlabelled edges in job
  `32b5475b` were produced by pinned rules the stored policy no longer contains.
- **`scripts/audit_edge_provenance.py`** — read-only, stdlib-only audit of what
  fraction of each stored bundle's edges carry provenance, broken down by
  `x_evidence_label` and by source-type -> target-type pair. Current baseline
  across both stored bundles: **1,207 edges, 245 labelled (20.3%), 962
  unlabelled**, and both report `run config: ABSENT`.
- **`custom=` on `_add_relationship`** — merges STIX custom properties and sets
  `allow_custom` only when properties are actually passed, so every existing edge
  stays byte-identical.
- **Retrieval recall @ k** (ADR-0023 Phase 2) — `tests/eval_pipeline.py -b ate
  --retrieval-recall 1,5,10,25` reports the fraction of gold techniques present in
  Stage 2c's top-k candidates *before* any confidence threshold, at both ATT&CK
  granularities. This is the ceiling on every downstream stage: a selector can
  only pick what retrieval proposed. On the ATE fixtures the retriever reaches
  **0.967 technique recall at k=25** while production runs at k=1 and scores F1
  0.550 — roughly 43 points of attainable recall discarded by never looking past
  rank 1. (n=10 hand-written fixtures; a hypothesis to re-measure on TRAM2 in
  Phase 3, not yet a result.)
- **Stage 2c sentence-gate instrumentation** — `sentence_gate_stats()` reports
  `sentences_total / kept_by_keyword / scored / dropped_by_keyword /
  dropped_by_cap` without loading a model, and the ATE benchmark prints the
  aggregate. Two measurement escape hatches: `TTP_KEYWORD_GATE=off` prices the
  keyword allow-list against a baseline, `TTP_UNWRAP_LINES=0` restores the old
  splitter. Both default to production behaviour and are read per call.
- **`semantic_topk_ids(text, k)`** — measurement-only top-k retrieval that
  deliberately ignores the confidence thresholds and the top-2 margin, so the
  ceiling can be measured independently of the gates applied under it.
- **`--gate-off` on `scripts/probe_ttp_recall_caps.py`** — runs the measurement
  twice and prints what the keyword gate costs in sentences of retrieval surface.
- **Dual-granularity ATE scoring** (ADR-0023 Phase 1) — the ATT&CK Technique
  Extraction benchmark now reports **technique-level** (all IDs truncated to their
  parent) and **sub-technique-level** (exact match only) scores side by side,
  macro-averaged per sample, following the protocols of Buchel et al. (SoK, 2025)
  and Zhang et al. (TTP-R1 / RCPO). Every run also prints
  `mean labels predicted` vs `gold` — the one-line diagnostic that separates
  over-prediction (frontier LLMs emit ~4.2 labels against a gold mean of 1.7) from
  the conservative under-prediction of token-level fine-tuned models.
- **`scripts/verify_ate_scorer.py`** — a mutation harness for the scorer. It
  re-implements the pre-ADR-0023 scorer verbatim and replays every case the
  regression tests assert on, requiring each defect case to diverge and each
  control case to agree; it separately replays a two-sample corpus to prove the
  micro-to-macro aggregation change is real (old micro F1 0.1667 vs new macro
  0.5000). A regression test that agrees with the old code is a test that locks
  nothing.
- **`scripts/probe_ttp_recall_caps.py`** — measures how many sentences Stage 2c
  discards before computing a single embedding. On the two real reports in
  `cti_stix.db`: the `_has_ttp_keyword` allow-list drops **400 of 477 sentences
  (83.9%)**, while `_MAX_CANDIDATES=200` drops **zero** — the keyword gate is the
  binding recall ceiling, the candidate cap is latent.
- **`make check-docs` — a documentation drift guard** (`scripts/check_doc_claims.py`)
  — recomputes every precise number the README asserts (gazetteer size, semantic
  corpus split, ATT&CK grounding pairs, all fuzzy thresholds, the ISO country
  table) from the actual JSON data files and module constants, and exits non-zero
  on any mismatch. Standard library only, read-only, degrades to SKIP when a data
  file is absent so it runs on a fresh clone. Every one of the 11 claims checked
  currently passes.
- **Granular multi-format detection selection on `/coverage/:jobId`** (ADR-0022) —
  the page now makes Sigma, Suricata and YARA distinct throughout, and lets an
  analyst select rules at every level (rule → technique → ATT&CK tactic → corpus
  → format) before exporting. A **format board** shows per-format selected counts,
  byte volume and a per-technique tick strip; matrix cells gained tri-state
  checkboxes and format ticks; a **drill-in strip** lists every rule of the
  focused technique in three always-present format columns (a format with no rule
  renders as a visible absence, not a missing lane); the **export panel** groups
  by tactic or by format/corpus, previews the actual ZIP contents, and warns on
  all-rights-reserved licences. Selection is modelled as an exclusion set, so
  "everything that matches the report" remains the default.
- **Rule-id export** — `POST /api/jobs/{id}/detections/export` with
  `{"rule_ids": [...]}` packages exactly the requested rules. The axis-filtered
  `GET` cannot express an arbitrary set, and ~10k ids cannot ride on a URL. Both
  routes share one ZIP builder, so layout, manifest and README cannot drift; ids
  are intersected with the report's linkable rules.
- **Detections tab reworked** (option 1b) — one ranked list with format as a
  column plus `All / Sigma / Suricata / YARA` filter chips carrying counts,
  instead of tier sections.
- **Per-format coverage breakdown** (ADR-0022) — `CoverageCell` now carries
  `by_format`, an entry per detection format (`sigma` / `suricata` / `yara`) with
  its own `rule_count` and `corpora`, and `CoverageRule` carries `format`. Every
  format key is always present, so a format with no rule renders as an explicit
  zero rather than a missing lane. The coverage *score* is unchanged and still
  computed across all formats combined — corroboration is a property of the
  technique, not of one tool's rule language. Per-format `corpora` reuses the
  same first-seen-corpus attribution as the score, so the panel can never claim
  more corroboration than the score does.

### Fixed
- **The six ordinary Stage 4 mapping edges shipped without provenance**
  (ADR-0024 Phase A2). Phase A labelled the policy-materialised edges, but the
  audit showed that was not the only unlabelled source: `indicates`, `based-on`
  and `targets` call `_add_relationship` too, and account for 48 of the 67 edges
  in the second stored bundle. `based-on` now carries `observed` — the Indicator
  restates an IoC regex actually found in the text — while `indicates` and
  `targets` carry `reported`, being model claims about the document. The grade is
  not bookkeeping: the review-UI auto-accept gate promotes only `observed`, so it
  decides what an analyst checks by hand.
- **Policy-materialised edges shipped with no provenance and no cap** (ADR-0024
  Phase A). Stage 4's pinned-rule materialisation is an intentional all-pairs
  feature — it expresses the analyst's link model — but unlike Stage 4b it stamped
  no `x_evidence_label` and had no ceiling, so on one real report it emitted **872
  of 1,140 edges** with nothing distinguishing a materialised assumption from an
  extracted fact. Pinned edges now carry `x_evidence_label="assessed"` and
  `x_policy_rule="<src> <verb> <tgt>"`, mirroring 4b's `x_inference_rule`, and
  obey a `max_pinned_edges` cap (default 200, matching 4b's `max_new_edges`) that
  logs a warning naming the rule when it truncates. `assessed` correctly fails the
  review-UI auto-accept gate, so these edges now queue for review — **the analyst
  workload this adds was always there, it was just invisible.**
- **`_split_sentences` fragmented PDF-extracted text** (ADR-0023 Phase 2). Its
  regex treated every newline as a sentence boundary, so each hard-wrapped PDF
  line became its own "sentence" — fragments like `"AI across state-aligned
  operations -"`. The obvious fix (protect runs of two-or-more newlines as
  paragraph breaks) does nothing, because the ingested corpus carries **237
  `\n\n` runs against 2 single `\n`**: every wrapped line arrives doubled, so
  that rule protects exactly the newlines that need joining. Deciding on content
  alone — join unless the previous segment ended in `.!?:;` or the next opens a
  list item — takes the corpus from 477 segments to 195, median length 68 to 155
  chars, and the share ending in sentence punctuation from **27% to 81%**.
  Measured consequence: the keyword gate's cost falls from 83.9% to 68.2%, so the
  earlier figure was partly measuring the splitter rather than the gate.
- **10 tests in `tests/eval_pipeline.py` had never run in CI.** The file holds the
  ADR-0011 Phase D adversarial precision tests plus the ATE benchmark tests, but
  its name does not match pytest's default `test_*.py` glob, so `pytest` collected
  it zero times — the suite went from 584 to 593 passing once `python_files` in
  `pytest.ini` named it explicitly. The file is also a documented CLI entry point
  (`python tests/eval_pipeline.py -b ate`), so it was named rather than renamed.
- **The ATE scorer was inflating both precision and recall** (ADR-0023 Phase 1).
  `_score_ate_sample` awarded 0.5 partial credit for a parent/sub-technique
  mismatch but excluded the prediction from the false-positive count, so half the
  prediction's mass left the accounting. Predicting `T1059.001` **and**
  `T1059.002` against a gold `T1059` scored precision 1.00 and recall 1.00.
  Partial credit is now removed entirely in favour of the two-granularity report,
  and `tp + fp == len(predictions)` is asserted as an invariant. Aggregation also
  moved from corpus-level micro-averaging — which let long, technique-dense
  reports dominate — to per-sample macro-averaging. **Any ATE number recorded
  before this change is not comparable to one recorded after it.**
- **Pipeline diagram corrected against the implementation** — the README's stage
  diagram drew Stage 3c (MITRE normalisation) between 3b and 3d, but
  `normalize_ttps()` runs once per document in `_merge_results()`, after every
  chunk is merged; the real per-chunk order is 3b → 3d → 3f → 3e. Stage 3e
  (cross-model consensus) was missing from the diagram entirely although it is
  configured in `.env.example` and listed in the file tree. Stage 2 no longer
  claims to extract mutexes (no pattern produces one — they are analyst-entered
  only, now footnoted in the STIX object table alongside user-account and
  network-traffic). Stage 2c's "margin gate" line implied two active filters when
  `top_k=1` is the operative one and `TTP_TOP2_MARGIN` guards a 2nd match that
  the default configuration never requests (ADR-0011 Phase A). Stage 4 now shows
  the real `Indicator → based-on → ObservedData → SCO` chain and the TLP/PAP +
  `created_by_ref` stamping that Stage 4b's note already referenced. Added a
  scope note: the diagram describes the API worker, not the thinner
  `python main.py` CLI.
- **File-tree drift in the README** — `pipeline/detection/` was missing eight
  modules (the whole Suricata/YARA multi-format layer from ADR-0015, plus
  `dedup.py`, `synth_sigma.py`, `tlds.py`, `sync.py`); `api/routes/` was missing
  `policy.py`; `models/` was missing `config.py`; and `tests/` listed 3 of 31
  modules with no indication it was a sample (571 tests, mapped in TESTING.md).
- **Stale counts** — `stage2b_gazetteer.py` still documented a 1,792-name
  gazetteer (actual: 1,827 variants / 1,114 unique) and a ~194 KB index (~275 KB).
  ADR-0002 was marked *Proposed* despite `WORKER_MAX_CONCURRENT` shipping;
  ADR-0012's status line did not use the same bold form as every other ADR.
- **Undocumented Ollama fallback** — the README and `.env.example` both set
  `OLLAMA_MODEL=mistral`, but leaving it unset falls back to `llama3.2`. Stated
  explicitly rather than leaving the two defaults to disagree silently.
- **`/api/jobs/{id}/coverage/rules` was unusable on real reports** (ADR-0022) —
  the endpoint the Detection Coverage page selects over did not complete: on a
  34-technique report (9,777 canonical rules) a 600 s measurement finished 3 of
  34 techniques, extrapolating to **~2.4 hours**. Two instances of one planner
  pathology in `rules_for_technique`, both already documented elsewhere in the
  same module: the `is_canonical` JOIN predicate made SQLite enter through
  `idx_detection_canon` (~43k of 86k rows) at **4.11 s per technique — even for a
  technique with zero rules** — and the per-rule `also_in` sub-query repeated the
  same scan at **871-1,227 ms per rule**. The first is now an `EXISTS`, the second
  one batched sweep pinned to `idx_detection_dedup`. Measured after: T1190's 6,404
  rules in **1.99 s**, T1082 235.66 s → **0.123 s**, a zero-rule technique
  4.11 s → **0.000 s**. Verified key-by-key against the original query on live
  rules with folded duplicates: 0 mismatches.
- **The Detection Coverage page could not be scrolled** (ADR-0022) — `body` and
  `#root` are `height:100vh; overflow:hidden` so the Review page can own its
  internal scroll panes, which means a full-screen route gets no page scrollbar
  at any window size. The coverage page is ~1,680px tall, so everything below the
  fold — including the whole export panel — was unreachable even on a 1920×1080
  display. It now scrolls itself (`flex:1; min-height:0; overflow-y:auto`), the
  same pattern Policy and Dashboard use, and the page is responsive: the archive
  preview stacks under the selection table at 1180px, and the format board and
  drill-in columns fold 3 → 2 → 1 at 1000px and 720px. Those declarations moved
  from inline styles into `index.css`, since inline styles silently override
  media queries.
- **Three more per-element query patterns in the same area** (ADR-0022) —
  `rules_for_job` called `rules_for_technique` once per technique (34 EXISTS
  joins + 34 `also_in` sweeps, **26.34 s → 5.44 s** as one flat sweep); the
  rule-id export loaded all 10,372 rule bodies (219 MB) to package 45
  (**14.83 s → 4.08 s** via a `body_ids` restriction); and `_load_rules` scanned
  all 86,180 store rows to enrich ~10k (**4.83 s → ~0.3 s** batched by id).
- **Rule body sizes moved to a `rule_bytes` side table** (ADR-0022) — the
  selection UI needs a per-rule byte count, and both obvious placements are slow:
  `LENGTH(raw)` per query costs 8.78 s for 10,372 rules, and a `raw_bytes` column
  on `detection_rules` costs **8.19 s** — no better, because `ALTER TABLE`
  appends it after `raw`, so SQLite still walks each record past a multi-kilobyte
  body. From its own table the same read is ~0.1 s. Written on ingest; existing
  stores are filled by `scripts/backfill_rule_bytes.py` (86,180 rows in 23 s).
- **Alias canonicalisation conflated groups with malware** (ADR-0021) — the
  gazetteer index was built with `name2id[name] = mid`, assuming a surface form
  identifies one MITRE object. It does not: **23 of the 1,814 surface forms carry
  two ids**, and for **18 of them the two objects have different canonical
  names**. `snake` resolved to the Turla *group* G0010 over the Uroburos
  *malware* S0022; `sofacy` and `sednit` to APT28 over CORESHELL/JHUHUGIT;
  `uac-0056` merged two distinct ATT&CK groups (G1031 and G1003).
  The rename was the visible half. The damaging half was in
  `stage4_stix_mapping._register_named`, which registered *every alias of the
  winning id* in `name_to_stix` — so a report describing the Snake malware
  registered `turla`, `secret blizzard`, `krypton`, `group 88` and
  `belugasturgeon` pointing at the **malware** node, and every later
  relationship naming "Turla" attached to the wrong object. Node counts looked
  correct throughout, which is why this was invisible.
  Lookups now take the STIX type the caller is about to create — which both
  production call sites already knew — and use the gazetteer's own `entity_type`
  to break ties. An unambiguous form still resolves whatever the type says, so
  the 1,791 unaffected forms behave exactly as before; a form the type cannot
  narrow resolves to nothing and passes through unchanged rather than being
  guessed. `stage4b_graph_completion` dropped its own last-write-wins copy of the
  index and now shares this one, so a malware node can no longer inherit a
  group's curated ATT&CK edges.
- **YARA and Suricata escape decoding corrupted Windows paths** — both parsers
  unescaped with a chain of `str.replace` that collapsed `\\` to `\` *first* and
  then re-read that backslash as the start of the next escape. The literal
  `"C:\\Windows\\notepad.exe"` decoded to `C:\Windows` + NEWLINE + `otepad.exe`.
  Measured over the real corpora: **349 atoms changed across 138 files**, and the
  mangled values failed the file-extension test and fell through to the
  unmatchable `strlit` class — **232 `file` and 7 `registry` atoms were missing
  from the index entirely**, while 41 truncated fragments sat in it matching
  nothing. `M:\\sc\\p\\testbuild.pdb` produced *no atoms at all*; it now yields
  two, including the PDB basename. Both parsers now decode in one left-to-right
  pass, and undefined escapes (`\x41`) are preserved verbatim as before.
- **A valid-looking relationship policy could fail every job** — `PUT
  /api/relationship-policy` checked that `rules` was a list but never checked its
  items, so `{"rules": ["oops"]}` was accepted and stored, then raised
  `AttributeError` in `build_stix_bundle` and `complete_graph` for every
  subsequent job until the policy was edited by hand. This also defeated Stage
  4b's own contract: it wraps all four completion engines in `try/except` because
  "completion must never break the bundle", but `_pol_index` ran *before* the
  first guard. The endpoint now validates each rule is an object, and both
  index builders skip non-dict entries.
- **The proposals endpoint counted 363k rows to answer a yes/no** —
  `atom_index_size` ran `SELECT COUNT(*) FROM rule_atoms` on every request purely
  to test `> 0`, costing **0.54 s** of each response. Replaced by
  `atom_index_built`, a `SELECT 1 … LIMIT 1` at 0.5 ms. Measured end-to-end on
  real reports: 4.30 s → 3.20 s and 13.95 s → 12.22 s, with identical results.

### Added
- **Filtered, multi-format rule export** (ADR-0020) — the export ZIPped every rule
  matching the report's techniques, and was written when the store held 11,396
  Sigma rules. At 86,183 rules across three formats it was broken three ways:
  a real report produced **10,372 rules / 224 MB** (another **18,196 / 268 MB**);
  **8,380 of those 10,372 were Suricata rules written with a `.yml` extension**,
  which no tool loads; and 1,290–1,642 rules carried licence `none`
  (all-rights-reserved) with no way to leave them out.
  Export now accepts `format`, `corpus`, `license` and `severity` — repeatable,
  combining with AND, applied to the technique-selected set so ADR-0008's coverage
  semantics are untouched. Files land as `rules/{format}/…` with the extension the
  format requires (`.yml` / `.rules` / `.yar`), and the archive drops `_sigma_`
  from its name. `MANIFEST.json` records both the filters requested and the
  per-axis counts **excluded**, so an export that omitted 1,642 rules is
  distinguishable from one where they never matched.
  A new `GET /jobs/{id}/detections/export/facets` reports each axis with rule
  counts and byte size, so the operator sees the volume and licence split *before*
  downloading — which is why no silent cap was added; truncating a detection
  package without saying so is worse than a large one.
  This makes ADR-0006's stance actionable: licence was always "carried, not
  enforced — the operator decides", but the operator had no mechanism to decide.
  Measured end-to-end: "Sigma only, redistributable licences, high severity"
  returns **324 rules / 0.30 MB**, with zero all-rights-reserved files.
  Known limitation, documented rather than hidden: facets take **12.4 s** because
  byte totals need `LENGTH(raw)` over 219 MB of overflow-page text. An earlier
  per-axis SQL version measured **43 s** — 2.4× worse, since each axis re-read the
  same bodies — and the fix (a `raw_bytes` column written at ingest) is scoped out.
  YARA still cannot be exported at all: selection is technique-based and YARA
  carries 0 techniques across all 16,314 canonical rules.

- **Suricata and YARA adapters — the formats now actually ingest** (completes
  ADR-0015 §1). ADR-0015 shipped the atom extractors, the store schema and the
  corpora registry, but never the `RuleCorpusAdapter` implementations, so
  `_ADAPTERS` held only Sigma and both formats reported `adapter unavailable`.
  `pipeline/detection/suricata.py` and `pipeline/detection/yara.py` close that.
  Measured on the real corpora: **86,183 rules ingested (75,127 canonical,
  363,166 atoms)** against 11,396 before — ET Open 51,799, Yara-Rules 12,258,
  signature-base 5,889, elastic-artifacts 2,877, rl-yara 1,240, tbg-hunting 682,
  inquest-yara 39. Severity is mapped from ET's own `signature_severity`
  distribution and `sid` is the native key (all 51,799 verified distinct).
  Four defects were found by reading the output rather than by tests:
  **(1)** the YARA rule regex required the opening brace on the `rule` line, but
  brace-on-next-line outnumbers it **7:1** (10,720 vs 1,492) — `peid.yar` alone
  holds 7,615 rules and yielded zero, and `inquest-yara` yielded zero entirely;
  **(2)** the Suricata `dedup_key` hashed only the option body, so the 854
  `ET TOR Known Tor Exit Node Traffic` rules — which differ *only* in their header
  address list — collapsed into one cluster, and ADR-0017 would have demoted 853
  of them, discarding thousands of exit-node addresses. The header is detection
  logic, and is now hashed with the options;
  **(3)** bracketed header address lists were skipped as "not a literal", which
  threw away precisely the C2 addresses the atom index exists to match — atoms
  rose 47,117 → 72,632 once unpacked;
  **(4)** `meta.id` was the YARA native key, but YARA has no uniqueness rule for
  it and signature-base reuses it across families (the eleven distinct
  `APT30_Sample_10..19` share one id, in 57 such groups) — they collided on
  `detection_rules.id` where `INSERT OR REPLACE` would have silently dropped them.
  YARA `private` rules are skipped: a private rule is a helper predicate that
  cannot fire alone, so counting it would overstate coverage.

- **Multi-format corpus management in Settings** (ADR-0019) — the panel was
  Sigma-only in three places at once: the API hardcoded
  `if body.adapter != "sigma"`, the heading read *"Detection Corpora (Sigma)"*,
  and the add form collected **name, git, license** and nothing else. That form
  could not express what the registry already supports, which blocked the corpora
  committed in ADR-0015: `subdir` (3 of the 5 YARA repos keep rules under
  `yara/`), `tarball` (ET Open is published only as a tarball, and is 70% of all
  Suricata rules), and `priority` (dedup authority).
  It also closes a trap of my own making: ADR-0015 committed seven corpora as
  `enabled: false`, and **there was no way to enable them** — `Remove` writes a
  *disable override*, with no route back short of hand-editing
  `detection_corpora.local.yaml`. `PATCH /api/settings/corpora/{name}` now
  toggles `enabled`, verified to round-trip through `load_corpora()` so the
  toggle actually changes what gets ingested.
  New `GET /api/settings/formats` reports each format with `available` derived
  from the adapter registry, so the UI never hardcodes a format list and lights
  up on its own when an adapter ships. **Configuring and ingesting are separate
  gates**: a repo may be configured for any of sigma/suricata/yara, while
  `available` reflects whether a parser is compiled in. Gating creation on the
  registry alone would have refused to create the very corpora the committed
  registry already holds. Corpora whose adapter is missing are badged
  `adapter unavailable` and the create response carries an explicit `warning`,
  so the operator learns at creation time rather than after a Rebuild returns
  zero rules.
  The table now groups by format with per-format repo and rule counts.
  Today that reads: **sigma available (8 repos, 11,396 rules), suricata and yara
  unavailable (2 and 5 repos, 0 rules)** — which is the truth, displayed.

### Changed
- **The detection-proposal ranking no longer collapses into one score** (ADR-0018).
  ADR-0014's technique term was a flat `TECH_EXACT = 0.30`, so a report's 34–48
  techniques tagged ~1,400 rules that all scored *identically*. **99.7% of
  proposals were tied**, and since `rank_rules` sorts by `(-score, corpus, title)`,
  everything past the handful of evidence-backed hits was ordered alphabetically —
  "7Zip Compressing Dump Files", "ADFS Database Named Pipe", "APT29".
  The term is now weighted by the technique's **IDF** — the same argument that
  already makes atom IDF work, applied to the axis it was never applied to. Being
  tagged `T1059` says little when 358 rules carry it; a technique carried by a
  handful says a lot. A `1/sqrt(n)` breadth damping then separates rules tagged
  with one technique from rules tagged with eight.

  | | Distinct scores | Largest tie |
  |---|---|---|
  | ShinyHunters | 6 → **284** | 1,469 → **107** |
  | GREYVIBE | 4 → **296** | 1,336 → **95** |

  The improvement is qualitative too: for a Linux PeopleSoft intrusion the list
  now surfaces `Chmod Targeting Sensitive Directories`, `Remove Immutable File
  Attribute` and `File or Folder Permissions Change` behind the MeshAgent hits.
  An earlier formula that ranked by rule *quality* (breadth × corpus authority)
  was simulated and rejected — it barely dented the tie and put `Screen Capture -
  macOS` and `Too Many Global Admins` at the top of a Linux report.
  Evidence-backed proposals still occupy the top of the list; latency is +1.7%.
  Absolute scores shift downward (technique-only hits now ~0.20–0.26 rather than
  0.300), so any saved threshold is stale.
  Requires the ADR-0017 dedup: a technique's document frequency is meaningless
  against a store that counts the same rule twice.

### Fixed
- **A redacted IoC placeholder could fail an entire ingestion job.** Stage 2 called
  `urlparse()` on report-derived text; since Python 3.11 `urlsplit` validates a
  bracketed netloc as an IPv6 literal via `ipaddress.ip_address()`, so any URL
  whose host is bracketed but not a valid address raises `ValueError`. A real
  Mandiant report contained `http://[actor-controlled-ip]/…` — a redaction
  placeholder — and the unguarded call killed the job at stage 2. The report was
  otherwise fully processable: after the fix it yields **83 entities and 35
  relationships**, where it previously produced nothing.
  Brackets are routine in this corpus (defanging, redaction), so the failure is
  recurring rather than exotic. Hostname extraction moves to `_url_host()`, which
  falls back to a lexical split and keeps a valid IPv6 literal intact — stripping
  brackets then splitting on `:` turned `[2001:db8::1]:8080` into `2001`.
  Found by ingesting a 15-report corpus of public vendor reporting; two reports
  were never going to surface it.
- **Cross-corpus dedup was folding 11 rules out of 11,396** (ADR-0017). ADR-0010
  clusters on `dedup_key`, a hash of the normalised detection logic, and the
  registry claimed hayabusa's converted SigmaHQ copies folded under sigmahq. They
  did not: hayabusa shared **exactly one** `dedup_key` with sigmahq, because its
  conversion injects a `Channel`/`EventID` selection, wraps the condition around
  it, and renames `Image` to `NewProcessName` for the Security-4688 variant. Same
  detection, different hash.
  Rules are now also clustered on **declared provenance** — the Sigma `related:`
  block — via union-find, so derivation chains collapse. 4,758 of hayabusa's
  4,759 rules declare a `related:` id present in sigmahq, so the signal is
  near-total where the hash was useless. Only `derived` and `renamed` fold:
  `similar` means same idea but *different* logic (SigmaHQ's own MeshAgent
  Windows and MacOS rules declare each other `similar`), and `obsolete` runs the
  other way.
  Canonical rules drop **11,385 → 6,349**, hayabusa **4,758 → 5**, and the top-20
  on both stored reports goes from four duplicate-title slots to zero.
  The canonical rule now also inherits the **union of its cluster's ATT&CK
  techniques** — added after validation showed the first version losing two
  techniques, because SigmaHQ's "Double Extension" derivatives carry `T1036.007`
  while the parent they derive from does not. With the union propagated, coverage
  rises 885 → 887 techniques instead of falling.
  This also corrects ADR-0014's IDF denominator, which had been computed against
  a store roughly 44% redundant — an error ADR-0015 would have carried into a
  7.5× larger store.
  The pre-existing dedup test passed throughout, because its fixture made the
  "converted" rule byte-identical to its source — a conversion that never occurs
  upstream. It now asserts the fixture's own limitation, and a second test models
  the real conversion and fails if provenance folding is removed.

### Added
- **Report-derived Sigma rule synthesis** (ADR-0016) — ADR-0014 ranks rules that
  already exist; on a real 41-observable intrusion it found **2** `direct`-tier
  proposals, meaning the campaign's hashes, binaries and C2 addresses were in no
  corpus rule at all. `pipeline/detection/synth_sigma.py` closes that gap: it
  turns a report's observables into draft Sigma, grouped **one rule per telemetry
  type** (`dns_query`, `proxy_url`, `network_connection`, `process_hash`,
  `process_image`, `file_event`, `registry_set`) rather than one rule per
  observable, so a 41-observable report yields 4 reviewable rules instead of 41.
  Deterministic throughout — UUIDv5 rule ids over `(job_id, kind)` and an explicit
  `date` — so re-running a report reproduces byte-identical rules.
  Observables are gated before they may key a rule: values already carried by a
  canonical corpus rule are skipped (ADR-0014 will propose that rule instead), and
  `domain` values must pass the ADR-0015 hostname test — which on a real report
  rejects `agent.ashx`, `exfil.tar.zst` and `psemhub.war`, three filenames that
  upstream extraction had labelled as domains.
  Three further defects were found only by reading the generated rules, not by
  the tests: the report's entire technique list was being stamped on every rule
  (a `file_event` rule tagged with 34 techniques, including an ICS one), so tags
  are now one well-founded tactic per kind and none where the tactic is not
  determinable; `/etc/hosts` was being rendered as the Windows pattern `\hosts`,
  so path separators are now derived from the value's shape rather than assumed;
  and `/usr/bin:/bin`, a `$PATH` fragment, was producing a file rule. Every rule
  carries `status: experimental`, the source report, and the observables behind
  it — nothing is written to the corpus store, which stays a record of *ingested*
  rules only.

- **Multi-format detection matching — atom extractors** (ADR-0015, in progress) —
  groundwork for ranking a report against Suricata and YARA corpora, not Sigma
  alone. The store has always been format-agnostic on paper (`format` column,
  `RuleCorpusAdapter` seam) and single-format in practice: **11 396 rules, 100 %
  `sigma`**. Landed so far:
  **(1)** `pipeline/detection/suricata_atoms.py` — parses Snort/Suricata syntax
  (sticky buffers *and* legacy content modifiers, which are disambiguated by
  position since the two vocabularies overlap), yielding `domain`/`url`/`ip`/
  `port`/`hash`/`strlit` atoms. Validated on ET Open 7.0.3: **51 799 active rules
  → 45 682 atoms at 12 700 rules/s**;
  **(2)** `pipeline/detection/yara_atoms.py` — brace-balanced rule splitter plus
  meta/strings parser. Metadata hashes are extracted first as the highest-value
  atoms a YARA rule carries (**8 932 distinct hashes** across the corpora), and
  hex/regex strings are deliberately *not* indexed — a report never carries a byte
  pattern as an observable. Validated on 10 668 rules from five corpora;
  **(3)** `pipeline/detection/tlds.py` — one shared "is this a hostname" test.
  An allowlist, not the generic shape used for IoC extraction: an atom index needs
  precision where extraction needs recall, and the generic shape admitted ActiveX
  ProgIDs (`aventail.epinstaller`) and `kernel32.dll` as domains. Because such
  values are rare they earn *high* IDF and score near 1.0 — the ADR-0014 failure
  mode of confident nonsense at the top of the list.
  Registry entries for seven new corpora (five YARA, two Suricata) are committed
  **disabled** pending the adapters, with every licence verified from the repo.
  `Neo23x0/signature-base` is DRL-1.1 — the same licence as SigmaHQ, not the
  CC BY-NC it is widely reported to be. `ptresearch/AttackDetection` is excluded:
  proprietary Positive Technologies EULA, sanctioned entity.

- **Observable-driven detection proposals** (ADR-0014) — the Review "Detections"
  tab ranked rules by ATT&CK tag alone, which on a real Linux/WebLogic intrusion
  proposed **2 688 rules**, its two largest buckets being 760 PowerShell rules and
  500 generic `T1059` rules. Nothing in the selection knew the report mentioned
  `meshagent64-azure-ops.exe`, `azurenetfiles.net`, `_fanout.sh` or `/etc/hosts`,
  or that the intrusion was not on Windows. Three parts:
  **(1)** each Sigma rule's `detection:` block is now reduced to normalized
  **atoms** — the literal values it looks for, keyed by field class (`image`,
  `cmdline`, `file`, `registry`, `hash`, `domain`, `ip`, `url`, `pipe`, `service`,
  `port`, `user`) — stored in a new `rule_atoms` table, alongside a `platform`
  column derived from `logsource` (`pipeline/detection/atoms.py`);
  **(2)** a report's entities are normalized into the same vocabulary, with URLs
  expanded to their host, executable paths to path *and* basename, and defanged
  IoCs refanged, plus an inferred report platform
  (`pipeline/detection/observables.py`);
  **(3)** rules are scored on IDF-weighted observable overlap + a technique term
  + a platform factor, and tiered `direct` / `behavioural` / `weak`
  (`pipeline/detection/relevance.py`). IDF is what makes it work without a
  stoplist: a match on `cmd.exe` scores ~0, a match on a campaign-specific binary
  scores ~1. Every proposal carries the evidence behind its rank — which
  observable matched which rule field — so the ranking is auditable.
  Scoring is deterministic and offline (no model, honouring ADR-0008's constraint
  on the detection artifact). New endpoint
  `GET /api/jobs/{id}/detections/proposals`; the unranked
  `GET /api/jobs/{id}/coverage/rules` is unchanged. Coverage's 0–3 readiness
  score (ADR-0008) is untouched — readiness and relevance are separate questions.
- **`scripts/build_rule_atoms.py`** — backfills the atom index from the stored
  rule bodies, so a store built before ADR-0014 gains observable ranking without
  re-cloning several gigabytes of Sigma corpora.
- **Untagged rules are reachable** — 1 049 of the 11 396 rules in the default
  corpora carry no `attack.tXXXX` tag and were invisible to a tag-keyed join.
  They now surface when one of their atoms matches a report observable.

### Changed
- **Unified ATT&CK entities under a single `ttp` type** — the extractors no longer
  emit separate `technique` / `tactic` / `procedure` types; all ATT&CK entities are
  now `ttp`, which maps to the STIX 2.1 `attack-pattern` SDO (the only spec object
  for this concept — "technique"/"tactic" are not STIX object types). The
  tactic/technique distinction is preserved losslessly in each entity's `mitre_id`
  (TA#### vs T####), which Stage 4 still uses for ATT&CK URL routing. The review's
  type picker now offers only "TTP" for ATT&CK. Legacy `technique`/`tactic`/
  `procedure` rows in existing databases still render and still map to
  attack-pattern (kept for backward compatibility). Bundle output is unchanged —
  it already emitted only `attack-pattern`.

### Fixed
- **Runaway TTP counts on reports with no explicit T-IDs** — a 12-page report
  produced 65 TTP rows in the review UI against 51 attack-patterns in its bundle.
  Four compounding defects, each fixed and pinned by tests
  (`tests/test_ttp_volume_controls.py`):
  **(1)** `_save_entities` persisted the Stage 2c row *and* the Stage 3c-normalized
  LLM row for the same technique, so the UI double-counted every technique both
  stages found — it now skips a raw TTP the normalized set already covers, making
  the UI count match the bundle; **(2)** the same path reintroduced a parent
  technique next to its sub-technique when the two came from different stages
  (`T1027` beside `T1027.004`) — parents of a present sub-technique are now
  subsumed across sources; **(3)** Stage 3f's "already corroborated, skip
  verification" exemption ignored confidence despite its docstring promising
  *high*-confidence — every medium semantic match (≥ 0.48, the nearest-but-wrong
  tier the Phase A margin gate suppresses) was waiving quote-verification for its
  LLM twin. On the sample report 13 of 16 corroborators sat below the 0.62
  cut-point, waving through techniques with zero textual support (`T0873`
  "Project File Infection" at 0.52, in a report containing no ICS content).
  Extracted as `stage3_llm.corroborated_ttp_ids()` and floored at the model's
  high threshold; **(4)** CAPEC is ~40% of the embedding corpus (615/1533) and
  shadowed the ATT&CK technique that belonged in the bundle — the semantic corpus
  is now ATT&CK-only by default (`TTP_SEMANTIC_DOMAINS`, set to `all` to restore
  CAPEC), which also makes the *correct* technique surface instead
  (`CAPEC-648 Collect Data from Screen Capture` → `T1113 Screen Capture`).
  `ENABLE_TTP_VERIFICATION` now defaults to `true` in `.env.example`.
- **Wrapped hashes now extracted** — MD5/SHA1/SHA256 values that a PDF wraps
  across 1, 2 or 3 lines inside a narrow IOC-table cell were silently dropped
  (the strict contiguous-hex regex couldn't span the newlines). Stage 2 now
  de-wraps hex blocks and accepts them when the joined length is exactly
  32/40/64, while a strict fallback keeps stacked full hashes intact and avoids
  inventing hashes from unrelated hex. Recovered 5 SHA-256 IOCs on the
  ShinyHunters/PeopleSoft report that previously extracted none.
- **Wrapped hashes now highlight & locate in the document** — because the stored
  hash is de-wrapped (contiguous) but the source still has it split across lines,
  the review couldn't find it verbatim ("not found in document text") and drew no
  highlight. `buildRanges` now matches hash values with whitespace tolerance, so
  the wrapped occurrence is highlighted and click-to-locate works across the Text,
  Source and PDF views.
- **Bare filenames now extracted** — path-less filenames with an executable /
  script / installer extension (`payload.exe`, `_fanout.sh`, `meshctrl.js`) are
  extracted as `file` entities. Previously only path-embedded filenames were
  captured; the extension allow-list keeps prose (`report.pdf`, `chart.png`) out.

### Added
- **STIX graph completion** (ADR-0013) — a Stage 4b/4c layer that enriches edges
  *after* the Stage 3d/3f precision gate instead of loosening it, so the base graph
  is untouched and every added edge is independently justified. Engines, all guarded
  by `rel_is_suggested` (a composed verb that is not a *suggested* STIX 2.1
  relationship for the type pair is **skipped, not downgraded**):
  **(1)** ATT&CK reference grounding — `build_indexes.py --only relationships` distils
  the ATT&CK bundles into `pipeline/data/attack_relationships.json` (20 015 curated
  G/S/T triples); curated edges are added when both endpoints resolve to ATT&CK IDs
  and labelled `reported`, not `inferred`; **(2)** transitive inference over a fixed
  composition table; **(3)** an alias-merge *fallback* (default **off** — ADR-0012's
  `pipeline/aliases.py` already canonicalises MITRE-known aliases at SDO-creation
  time, so this only covers names absent from the gazetteer, with opt-in
  `fuzzy_alias` / `semantic_alias` matchers); **(4)** Stage 4c long-distance
  prediction (opt-in) — connects disconnected sub-graphs via degree-centrality
  central/topic nodes, requiring the LLM to quote a supporting sentence (Stage 3d's
  evidence bar) stored as `x_evidence_text`. Inferred edges carry `x_inference_rule`
  + `x_inferred_from` (premise ids). New: `pipeline/stage4b_graph_completion.py`,
  `pipeline/stage4c_long_distance.py`, `tests/test_stage4b_completion.py`,
  `tests/test_stage4c_long_distance.py`.
- **Graph-completion benchmark** (`eval_pipeline.py --benchmark rel`) — edge-level
  per-engine precision/recall/F1 against gold accept/reject judgments, with built-in
  fixtures and a documented dataset format for human-annotated reports. Complements
  `-b grounding` (ADR-0012): grounding measures hallucination in *extracted* output,
  `rel` measures precision of *completion-added* edges.
- **Inline source view for all formats** — the Review page's *Source* tab now
  renders the original upload inline for every supported format, not just PDF:
  HTML/HTM in a fully-sandboxed iframe (scripts disabled), and TXT/MD as raw
  source text with the same entity highlights the Text view uses. DOCX keeps a
  download fallback (no browser-native rendering). New:
  `frontend/src/components/SourceViewer.tsx`, `frontend/src/components/sourceKind.ts`.
- **TTP extraction precision** (ADR-0011) — four layers raising MITRE technique
  precision: **(A)** model-aware Stage 2c cosine thresholds (per-model defaults →
  embedding manifest → `TTP_HIGH_THRESHOLD`/`TTP_MEDIUM_THRESHOLD` env), one match
  per sentence with a `TTP_TOP2_MARGIN` gate, and Stage 3c no longer letting a
  *medium*-confidence semantic match override the LLM; **(B)** Stage 3f TTP
  self-verification (`ENABLE_TTP_VERIFICATION`) — a second LLM pass must quote the
  sentence describing each technique's use, semantic-corroborated TTPs skipped;
  **(C)** parent/sub-technique subsumption + a technique→tactic lookup feeding the
  3f prompt; **(D)** ATE benchmark `--stage full` (regex + semantic + LLM + Stage 3c
  normalize) and adversarial precision fixtures. New: `pipeline/stage3f_ttp_verify.py`,
  `tests/test_ttp_precision.py`.
- **Default Sigma corpora + cross-corpus dedup** (ADR-0010) — the committed registry
  now ships 8 public Sigma repos (SigmaHQ, DFIR-Report, tsale, P4T12ICK,
  RussianPanda95, linkedin, mthcht, Yamato hayabusa) with verified licenses,
  per-corpus `priority`, and `subdir` scoping. A global `dedupe_store` pass folds
  rules that share normalized detection logic into one canonical (by priority),
  losslessly (provenance kept as `also_in`), so a copied rule never inflates the
  coverage score. Registry columns: `detection_rules.dedup_key`, `is_canonical`.
- **Detection coverage matrix** (ADR-0008) — per-report ATT&CK techniques scored
  0–3 for *detection readiness* (not lab validation), in a tactic-column matrix at
  `/coverage/:jobId`.
- **Multi-corpus Sigma ingestion** (ADR-0006) — pluggable `RuleCorpusAdapter`,
  `SigmaAdapter`, a two-tier registry (committed public `detection_corpora.yaml` +
  gitignored private `detection_corpora.local.yaml`), a SQLite rule store, and a
  fork-safe corroboration score. Scripts: `sync_corpora.py`, `build_detection_index.py`.
- **In-app Settings panel** (ADR-0007 Slice 1) — list/add/remove corpora and rebuild
  the rule index from the UI (`/settings`).
- **Evidence labels** (ADR-0009) — every relationship carries `observed` / `reported`
  / `assessed` / `inferred` / `gap`, persisted, exposed on the API, emitted as
  `x_evidence_label` in STIX, and gating the review auto-accept.
- **Cross-model consensus** (ADR-0009, opt-in `ENABLE_CONSENSUS`) — re-runs
  relationship-bearing chunks through a second provider; agreement boosts confidence,
  single-model claims are downgraded.
- **STIX provenance & sharing markings** (ADR-0009) — every object stamped with a
  TLP (and optional PAP) marking and an authoring `Identity` (`created_by_ref`).
  Config: `STIX_TLP`, `STIX_AUTHOR_NAME`; per-job `tlp_level` / `pap_level`.
- **Docs** — `SECURITY.md`, `TESTING.md`, `CONTRIBUTING.md`, an ADR index, and ADRs
  0002–0011.

### Changed
- **Stage 2d NER model → CyNER 2.0 (DeBERTa-v3)** — replaces the removed
  `aiforsec/cyner-xlm-roberta-base` with `PranavaKailash/CyNER-2.0-DeBERTa-v3-base`
  (public, F1 91.88%), re-enabled by default (`CYNER_ENABLED=true`). The new model
  exposes a dedicated `Threat_group` label distinct from `Organization`, so
  threat-actor detection no longer relies on the `_ORG_BLOCKLIST` heuristic (kept
  as a safety net). New dependency: `sentencepiece` (DeBERTa-v2 tokenizer). `setup.sh`
  gains a CyNER pre-download step and clears the stale `.cyner_model_unavailable`
  sentinel. New: `tests/test_stage2d_cyner.py` (mapping + parsing, no model download).
- The relationship policy gained an optional `completion` block
  (`transitive` / `reference` / `alias` / `long_distance` / `fuzzy_alias` /
  `semantic_alias` / `max_new_edges`) — the "let the tool decide" switch for graph
  completion. A `"pin"` rule still always wins, so inference never contradicts an
  explicit analyst choice.
- `build_stix_bundle()` gained `long_distance_infer=`; the API worker supplies it
  via `stage4c_long_distance.default_long_distance_inferer(policy)`, which returns
  `None` unless the policy enables long-distance *and* the LLM provider is ready —
  keeping STIX mapping network-free by default.
- New API routes: `/api/jobs/{id}/coverage`, `/api/detection-corpora`,
  `/api/settings/corpora*`.
- DB schema: `relationships.evidence_label`, `jobs.tlp_level` / `pap_level`,
  and `detection_rules` / `rule_techniques` tables (auto-migrated).
- New dependency: `PyYAML`.

### Security
- Documented the security model (`SECURITY.md`): prompt-injection handling, the
  localhost/CORS posture, secrets/data-at-rest, and the deliberate deferral of the
  LLM-keys settings panel until its security work lands.

---

Earlier history predates this changelog; see `git log` and `docs/adr/`.
