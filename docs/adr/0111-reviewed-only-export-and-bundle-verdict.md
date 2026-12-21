# ADR-0111: The reviewed-only export, and the validation verdict that travels with the bundle

**Status:** Accepted (2026-11-24)
**Date:** 2026-11-24
**Deciders:** maintainer
**Relates to:** ADR-0058 (decision origins), ADR-0082 (`SHIPS`, held rows), ADR-0061 (the mapping
ledger), ADR-0086 (bundle builds and revisions), ADR-0090 (baseline objects ship as received),
ADR-0094 (the contract of docs/support-policy.md), issues #929 and #930

## Context

Issue #929. CTIParsor is an atelier: the analyst reads the extractions before they are
exported. Yet the exported file does not carry that guarantee — `decisions.SHIPS` ships a
pending row (`accepted IS NULL`, not held) exactly like an accepted one, and nothing in the
bundle says, object by object, whether a human read it.

Issue #930. The API serves an `unverified` bundle (JSON schemas missing at validation time)
or an `unknown` one (no verdict stored) with only a response header
(`X-Bundle-Validation`). A `curl -o`, an import script or the browser's download button
receives a file indistinguishable from a validated one: the information does not travel with
the file.

Both gaps are about what a *downloaded file* proves on its own.

## Decision

### 1. Two export modes, one predicate family (issue #929)

`pipeline/decisions.py` keeps `SHIPS` as the predicate of the mode `all` (unchanged) and adds,
beside it, `REVIEWED_ONLY = "accepted = 1"` — the predicate of the mode `reviewed_only`. Two
helpers, `ship_predicate(mode)` and `withheld_predicate(mode)`, map a mode to its predicate,
so no reader writes the SQL twice and the readers that already filter with `SHIPS`
(finalize, coverage, rule relevance) cannot drift from the export.

**« Relu » means a positive decision is recorded, whatever made it.** A row with
`accepted = 1` is reviewed — by an analyst (`human`, `human_bulk`) or automatically
(`auto_policy`, `default`, `baseline_stix`, `legacy`; `legacy` cannot be told apart from an
automatic decision and is classed as one). A row with `accepted IS NULL` is **non relu**
(pending — held or not); a row with `accepted = 0` is rejected and ships in neither mode.
Auto-accept is a policy the analyst configured and can audit (the control sample,
ADR-0058); excluding it would empty the reviewed-only export of a fresh report, where most
rows are auto-accepted at 0.90, and the per-object property below lets a consumer filter on
`human` alone when it wants strictly human-vouched content.

### 2. The setting: per installation, overridable per report

- **Installation default:** `EXPORT_MODE` (`all` | `reviewed_only`), read once per call, in
  `.env.example` section 8. **The default is `all`** — the current behaviour, so nothing
  changes for an existing installation and the contract's `default` severity does not apply.
- **Per report:** the `mode` query parameter of `POST /api/jobs/{id}/finalize` chooses the
  mode of the bundle of record for that report (persisted in `bundle_build_json` as
  `export_mode`, stamped in the bundle); `GET /api/jobs/{id}/bundle?mode=…` builds the other
  export on demand from the rows as they stand, without overwriting the stored bundle. The
  stored bundle's mode is the installation default until a finalize names another.

### 3. The review status is readable in the bundle

The finalize/export path (the API worker, not Stage 4) stamps the serialized bundle:

- every object CTIParsor builds from a review row gets `x_ctiparsor_review_status`:
  `human` | `automatic` | `unreviewed` (the three classes of §1, mapped from the row's
  `accepted` + `decision_origin`);
- the Report gets `x_ctiparsor_review_summary`:
  `{"entities": {accepted, rejected, pending, held}, "relationships": {…}}` — the four
  states of the job's rows at build time;
- the Report gets `x_ctiparsor_export_mode`: the mode this bundle was exported in.

Stamping happens after Stage 4's serialization, so the Stage 4 reference surface
(`contract/stix.json`, tests/fixtures/stage4_reference) is unchanged — the status is a
property of the *export*, not of the mapping. Objects kept from a baseline ship as received
(ADR-0090 invariant I2) and are not stamped; edges synthesized by Stage 4b/4c or a pinned
rule are not review rows — their provenance stays `x_inference_rule` / `x_policy_rule`.
When the API serves a stored bundle built before this ADR, it stamps the absent properties
on the fly (mode from the build record, verdict from the stored column) so every downloaded
file is self-describing.

### 4. Dependent objects in `reviewed_only`

The mode filters the rows **before** Stage 4, so unreviewed content is never built:

- a relationship whose either end is not reviewed is not read, and every non-shipping row
  is handed to Stage 4 as a refused triple — a new reason `not_reviewed` beside
  `rejected_by_analyst` and `held_for_review` — so no completion engine, pinned rule or
  targets product adds its triple back;
- an Indicator is built only from a shipped observable (Stage 4 builds indicators from the
  rows it was given), so an Indicator whose observable is not reviewed is never built;
- as defense in depth, a final sweep drops any object that would still reference a missing
  id (an SRO's `source_ref`/`target_ref`, any `object_refs`), intersects the Report's
  `object_refs` with the shipped ids, and records each drop in the ledger with reason
  `dangling_ref`. A `reviewed_only` bundle therefore contains **no dangling reference**.

### 5. Every removal is in the mapping ledger

Rows excluded by the mode are recorded in the `MappingLedger` as `dropped` with reason
`not_reviewed` (entities and relationships alike); sweep drops are `dangling_ref`. The ledger
is stored beside the bundle for the mode of record and rebuilt on demand for the other mode
(`GET /bundle/ledger?mode=…`).

### 6. The verdict travels with the bundle — option A (issue #930)

**Option A is chosen; option B is reserved for a major version.** The verdict
(`validated` / `unverified` / `unknown` / `invalid`) is written **into** the bundle as
`x_ctiparsor_validation` on the Report, and the HTTP behaviour does not change:
`X-Bundle-Validation` on the download, 409 when the verdict is `invalid`.

Stage 5 judges the serialized bundle; the export path then stamps the verdict property on
the Report and stores/serves that text. Adding an `x_` custom property cannot change a
schema verdict (STIX 2.1 JSON schemas allow custom properties on SDOs; the bundles this
repo already validates carry `x_synthesis_stats` on the Report), and a test pins that the
stamped bundle validates to the same verdict as the unstamped one. An `invalid` bundle is
written with its `_invalid` suffix as before, stamped `invalid`; it is still never served.
For a stored bundle from before this ADR (no verdict stored), the download route stamps
`unknown` on the fly. Option B (409 on `unverified`/`unknown` without an explicit parameter)
would break every existing script that downloads a bundle, so per docs/support-policy.md it
is noted here as reserved for the next major version, after a deprecation period.

`/metrics` gains `ctiparsor_bundles{validation=…}` counting stored bundles per verdict
(`unknown` for a NULL verdict), all four labels always emitted, so an installation without
the JSON schemas sees itself.

### 7. The interface

Before the export, `GET /api/jobs/{id}/bundle/meta` answers the verdict, the stored export
mode and the per-state counts, so the Review page shows how many elements would leave
unreviewed and proposes **both** exports (the download button passes `mode`). The verdict is
shown next to the download button; downloading an `unverified` or `unknown` bundle asks for
a confirmation, and an `unknown` bundle offers a revalidation (a quick finalize rebuilds and
re-judges the bundle) instead of leaving it in that state.

## Alternatives rejected

- **`reviewed_only` = human origins only.** It would read "acceptés par un analyste"
  strictly, but it would empty the reviewed-only export of a fresh report (most rows are
  auto-accepted), and the auto-accept policy is the analyst's own, auditable configuration.
  The bundle's per-object `human` class gives consumers the strict filter without paying
  for it in the default mode.
- **Default `reviewed_only`.** It changes what every existing consumer receives on upgrade —
  a `default`-severity contract change at best — and the issue leaves the default to this
  ADR. `all` stays the default; `reviewed_only` is one env var or one click away.
- **Stamping the review status inside Stage 4.** Stage 4 maps inputs that carry no review
  state (the reference scenarios, the CLI); the status belongs to the export, which is where
  the rows are read.
- **Option B now (409 without a parameter).** Incompatible with the download route's
  contract; reserved for a major version.
- **A verdict property at bundle level.** The bundle object has no custom-property surface in
  consumers' minds and the Report is the bundle's own summary object; the issue asks for the
  Report.

## Consequences

- A downloaded file alone says its export mode, its verdict and, object by object, whether
  each claim was reviewed (and by whom, human or automatic); the Report carries the counts.
- The `reviewed_only` export never contains a dangling reference, and every element it left
  out is in the ledger with its reason.
- `GET /bundle`, `GET /bundle/ledger`, `POST /finalize` gain an optional `mode` parameter and
  the download gains an `X-Export-Mode` header; `GET /bundle/meta` is new; `/metrics` gains
  one counter family. All are additions — `contract/openapi.json` records them, no surface
  is removed.
- Stage 4's reference bundles and `contract/stix.json` are untouched.
- The CLI's own export path (main.py → Stage 5) does not stamp: the review workflow lives in
  the API, and a CLI bundle has no review rows to report.
- **Known limit of the self-describing-file guarantee (#930):** in a `reviewed_only` export
  where *no* row is reviewed (a 100 % pending job), Stage 4 emits no Report at all. The
  vendored OASIS STIX 2.1 JSON schemas require `object_refs` on a Report (a required property
  with `minItems: 1` — a Report with the key absent or empty is `invalid`, verified against
  `pipeline/data/stix2_json_schemas`), and bundle-level provenance (the author identity, the
  markings) is deliberately kept out of the Report's `object_refs` (audit B 8.4.2), so there is
  nothing valid to reference. The downloaded file then carries no `x_ctiparsor_*` property;
  the `X-Export-Mode` and `X-Bundle-Validation` headers are the only surfaces that say the mode
  and the verdict. Pointing `object_refs` at the author identity just to satisfy the schema
  would file bundle provenance as report content in OpenCTI, so it is not done.

## Amendment (2026-12-21): the name `reviewed_only` promised a reading

`reviewed_only` ships what the auto-accept policy accepted, so a fresh report nobody opened
gave a "Reviewed only" file with 13 entities, one of them a malware the report says it did
not find. The predicate is unchanged; the words are:

- the interface and the documentation call the mode **Accepted only**, its file ends in
  `_stix_accepted_only.json`, and the button says how many elements nobody read. The
  identifier `reviewed_only` stays: it is in the contract (ADR-0094).
- A third mode, `human_only` ("Human-reviewed only"), ships what a person decided:
  `accepted = 1` with origin `human` or `human_bulk`, plus the analyst's own baseline
  (`baseline_stix`, ADR-0090). The objects Stage 4 builds without a review row (inferred and
  pinned edges, targeted sectors and countries, remediations, embedded rules, IoC
  associations) are dropped, reason `not_reviewed`, since nobody could accept them. This
  reopens the first rejected alternative above: the export of a fresh report is empty, and
  that is the right answer to "what did a person read?". It is an addition, so `all` and
  `reviewed_only` keep their meaning.
- Correcting a row accepted automatically (its type, name, verb, ends or dates) gives the
  acceptance the origin `human_bulk`, since the analyst read it: it used to keep
  `auto_policy`. Not `human`, which calibration (ADR-0058) reads as "the extractor was
  right". Pending, held and rejected rows keep their state, as before.
- A stored bundle older than the review is said to be so when the page opens, and is refused
  by the OpenCTI and TAXII pushes (#1360).
