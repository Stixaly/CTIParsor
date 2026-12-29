# Roadmap

What CTIParsor 1.0 delivered, what comes after it, and what is not planned. One
person maintains the project, so this page gives no dates and promises nothing
the documents it links to do not already say. Where this page and those
documents differ, they win.

- **Releases** are on the
  [Releases page](https://github.com/Stixaly/CTIParsor/releases).
  [CHANGELOG.md](CHANGELOG.md) lists what each one shipped, and under
  `[Unreleased]` what is merged on `main` and not yet in a release.
- **1.0.0 was released on 2026-11-15** from `ee7847f`. The
  [support policy](docs/support-policy.md) states the promises; the
  [qualification dossier](docs/releases/1.0-qualification.md) records the
  evidence for that release.

- [1.0](#10)
- [After 1.0](#after-10)
- [Not planned](#not-planned)
- [Proposing something](#proposing-something)

## 1.0

### What 1.0 delivered

Three things, and only these
([support policy](docs/support-policy.md#what-10-promises)):

1. **A stable contract:** the stable surfaces change incompatibly only in a
   new major version.
2. **Data that survives** an upgrade from the previous release and a restore:
   reports, review decisions, baselines and bundles.
3. **Measured, published limits:** each release publishes the extraction
   measured on the bundle it exports, with its denominators and limits.

The [readiness record](docs/releases/1.0-readiness.md#the-record) marks every
blocking gate passed on `ee7847f`. It covers the contract, the browser journey,
the Compose install and upgrade from 0.8.0, restore, and the import into
OpenCTI 7.260930.0 ([install, upgrade, restore and OpenCTI](docs/releases/1.0-qualification.md#install-upgrade-restore-and-opencti)).
Later OpenCTI checks against `main` are recorded separately in the
[compatibility table](docs/support-policy.md#opencti-compatibility).

The [qualified LLM configuration](docs/releases/1.0-qualification.md#the-qualified-configuration-measured)
used local vLLM serving `Inferact/Qwen3.8-27B-NVFP4`. The in-house run scored
IoCs and relationships on the exported bundles with figures on. The
[separate figure check](docs/releases/1.0-qualification.md#figure-reading-with-the-default-provider)
showed `VISION_PROVIDER=auto` following the selected text provider (vLLM)
on one report. Since 2026-12-29 the qualified model is `mistral-5-nano`, because
the former server is gone ([ADR-0159](docs/adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)).
The shipped `anthropic` provider is supported but not qualified; the shipped TLP default blocks external provider calls for
unmarked reports.

The intended audience is one team on one self-hosted Compose install
([ADR-0097](docs/adr/0097-1-0-is-a-shared-service-for-one-team.md)).
Authentication and roles are implemented and opt-in (`AUTH_MODE=off` by
default). The [real-use run](docs/releases/1.0-qualification.md#real-use-on-five-reports)
covered one analyst. After the release, two analysts and a reader were checked at
once, with test accounts and a synthetic report
([multi-analyst qualification](docs/releases/multi-analyst-qualification.md));
real use by several people is not recorded.
The real-use run exercised a French scanned PDF and a non-English text PDF, without
measuring OCR or multilingual extraction accuracy. OCR of scanned
PDFs, reports in languages other than English and a full air-gapped install
remain experimental. The
[support policy](docs/support-policy.md#capabilities-implemented-qualified-limits)
lists the scope and evidence for each capability.

## After 1.0

Milestones describe priorities without promising release dates. Changes on
`main` may still await release. Experimental capabilities can change or
disappear in a minor release. Each
experimental row of the
[capability matrix](docs/support-policy.md#capability-matrix) gives its limits.

Each version is a [GitHub milestone](https://github.com/Stixaly/CTIParsor/milestones)
with an objective and an order of work:
[1.2](https://github.com/Stixaly/CTIParsor/milestone/1) — reliable STIX exports and
fewer unjustified relations, with the review-load measurement first;
[1.3](https://github.com/Stixaly/CTIParsor/milestone/2) — extraction quality, every
change measured separately against the 1.2 reference;
[1.4](https://github.com/Stixaly/CTIParsor/milestone/3) — richer STIX bundles,
explained filtering decisions and a reusable extraction chain;
[1.5](https://github.com/Stixaly/CTIParsor/milestone/5) — integration and day-to-day
report tracking; [2.0](https://github.com/Stixaly/CTIParsor/milestone/4) —
reserved for breaking changes to the STIX contract; and
[Plus tard](https://github.com/Stixaly/CTIParsor/milestone/6) — ideas without a
planned version. Triage and progress are tracked on the
[GitHub Projects board](https://github.com/Stixaly/CTIParsor/projects) through the
columns *À trier*, *Prêt*, *En cours*, *En revue*, *Fait*; the labels used there
(`P0`–`P3`, `area:*`, `needs-adr`, `needs-eval`, `blocked`) are defined in
[CONTRIBUTING.md](CONTRIBUTING.md#the-backlog-labels-milestones-and-language).
The public benches #1156 and #932 and the evaluation #672 publish their results
outside any milestone.

The [initial review-effort measurement](docs/eval/review-effort.md) (#946)
is on `main`. The 1.3 pilot (#1423) will compare assisted and manual work.
The 1.2 fixes cover URL evidence and review decisions (#1421, #1422).
The 1.3 extraction work includes wrapped hashes and filenames (#1375, #1376).
Companion IoC files belong to 1.4 (#1382). Measuring each optional stage,
checking evidence outside CTIParsor and combining independent reports
(#1424–#1426) remain under *Plus tard*.

### Experimental capabilities and open questions

- **LLM providers `gemini`, `mistral`, `lmstudio`, `ollama`, and vLLM with
  another model than the qualified one.** Wired. Each needs a
  recorded run to become supported
  ([ADR-0094](docs/adr/0094-what-1-0-promises.md), decision 13). `anthropic` is
  the exception: supported, not qualified
  ([ADR-0100](docs/adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)).
- **Beyond one team on one host.** Named in
  [ADR-0097](docs/adr/0097-1-0-is-a-shared-service-for-one-team.md) as not
  covered: isolation between teams (an owner per report, filtered queries),
  high availability, object storage, an OpenCTI connector with retries, and
  SAML.
- **An import into MISP.** A target after 1.0
  ([ADR-0094](docs/adr/0094-what-1-0-promises.md), decision 14). There is no
  connector and no import test today; a MISP-shaped STIX 2.1 bundle is
  accepted as a baseline to enrich.
- **Extraction quality research.** The following work spans several milestones.
  1. **CyNER and GLiNER contributions by entity type.** Since #1372, GLiNER on
     `main` defaults to `identity,location,infrastructure`. Keep the 1.1.0
     setting (`identity,location`) as a historical comparison. Calibrate each
     type with sufficient annotations (#671) and measure the exported bundle
     and cost separately (#672). Compare neither model, CyNER alone, GLiNER
     alone and both together. Report correct entities, false positives and
     fusion losses by type.
  2. **ATT&CK retrieval encoders.** The [first trial](docs/eval/encoder-trial-2026-12.md)
     (#1414) retained MiniLM. Neither ATTACK-BERT nor the SecureBERT 2.0
     bi-encoder met the criteria with BM25. The trial measured local recall
     at parent level on AnnoCTR train and dev, with 10 candidates per passage
     and up to 40 per chunk across all enabled domains. No LLM ran.
     Remaining questions include sub-techniques, other cutoffs, candidate
     rank, irrelevant candidates, time and memory. Use
     `python -m evaluation ttp-errors` (ADR-0072) to separate retrieval
     losses from selection errors before measuring the exported bundle.
  3. **Fusion rules by type and by kind of evidence.** No model wins
     everywhere. The fusion keeps each mention's span, type, source, score and
     competing proposals, and separates detection, typing and resolution. Raw
     scores of two models are not compared; thresholds come from annotated
     results.
  4. **GLiNER with explicit category definitions.** Verify candidate checkpoint
     names, licences and integration requirements before comparing them
     with the best configuration from step 1.
  5. **Fine-tuning**, only for the errors that remain after steps 1 to 4. The
     data is split by document into training, calibration and a final test.

  The rule for every step: models and thresholds are chosen on AnnoCTR train
  and dev. AnnoCTR test is read once per decision (ADR-0060), and the in-house
  gold measures the release and stays out of model selection.
- **The air-gapped install.** Experimental; CI checks the bundle image
  round trip with `docker save` and `docker load`, not a full isolated install.
- **Reports in French.** The named-entity models are English, and no gold
  report is in French.
- **OCR of fully scanned PDFs.** No fully scanned report is in the in-house
  set.
- **A second annotator for the in-house set.** Welcome, and not a condition of
  1.0 ([ADR-0094](docs/adr/0094-what-1-0-promises.md), *Consequences*).
- **A warning for a deprecated variable that is still set.** No variable is
  deprecated and no such check exists; the first deprecation adds it
  ([support policy](docs/support-policy.md#breaking-changes-and-deprecation)).
- **The LLM API-keys settings panel.** Deliberately deferred until it ships
  with a loopback-origin guard and write-only key storage
  ([SECURITY.md](SECURITY.md#2-local-web-api-cors--auth)).
- **Evidence the contract snapshot does not have yet.** It records only the
  declared response fields and checks `x_ctiparsor_enrichment` as an object,
  without recording its keys
  ([support policy](docs/support-policy.md#stable-surfaces), *Evidence today*).

## Not planned

Marked not supported by the support policy, or rejected by ADR-0094, for the
reason given. The documents hold no plan to change any of them.

- **An install other than Docker Compose**, a host install included. Docker
  Compose is the only supported install
  ([ADR-0054](docs/adr/0054-full-docker-installation.md)); a host install is
  kept only as a migration path ([upgrading.md](docs/upgrading.md)).
- **A GPU.** The image carries torch's CPU build.
- **A Python package, or `pipeline/` as a library.** There is no sdist, wheel
  or PyPI package ([ADR-0085](docs/adr/0085-releases-promote-the-image-main-built.md)):
  it would be a second install to build and support, without the models,
  corpora, Chromium and PostgreSQL the image carries.
- **Fixes on an older version line, or a support duration.** Only the latest
  minor version gets fixes, because one person maintains the project
  ([Maintenance of 1.x](docs/support-policy.md#maintenance-of-1x)).
- **A precision threshold that blocks a release.** The data cannot support one
  ([ADR-0094](docs/adr/0094-what-1-0-promises.md), decision 1).
- **An `/api/v1` prefix.** Moving every route would itself be the breaking
  change 1.0 must avoid ([ADR-0094](docs/adr/0094-what-1-0-promises.md#options-rejected)).

## Proposing something

A proposal goes through a
[feature request](https://github.com/Stixaly/CTIParsor/issues/new/choose).
Say which of the lists above it touches, and, if it is on *Not planned*, what
changes the reason given there. A bug goes through the bug report form, and a
vulnerability through the private channel of
[SECURITY.md](SECURITY.md#reporting-a-vulnerability). To send the change
yourself, [CONTRIBUTING.md](CONTRIBUTING.md) explains how it gets in.
