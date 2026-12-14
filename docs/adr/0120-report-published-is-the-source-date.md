# ADR-0120: A STIX Report uses the source publication date

**Status:** Accepted (2026-12-13)
**Date:** 2026-12-13
**Deciders:** maintainer
**Relates to:** ADR-0061 (mapping ledger), ADR-0066 (STIX ids), ADR-0090
(enrichment), ADR-0118 (direct OpenCTI export), issue #978.
**Supersedes:** [ADR-0063 §7](0063-relationship-dates-keep-what-the-source-said.md)
on the meaning of the Report's `published` property.

## Context

CTIParsor dated each new STIX Report with the time it built the bundle. The
source date, when available, appeared only in `x_source_published`. A consumer
reading the standard STIX property saw the build date; finalizing the same
source again gave it another publication date.

## Decision

1. **`published` dates the source when it can.** Stage 4 uses the same rule
   for `published` and the IoC Indicator's `valid_from`. A publication-grade
   anchor can have any source except `file_metadata`; a missing source in a
   legacy dictionary is accepted. Its value must be a non-empty string whose
   first ten characters are accepted by `date.fromisoformat`. Stage 4 uses
   midnight UTC of that day if its year is 1990 or later and midnight is no
   later than the build time. Otherwise both fields use the build time. Stage 4
   captures that time once per bundle build, so the two fields agree even
   across midnight UTC. A new Report's `created` and `modified` are that same
   build time (a re-issued baseline Report keeps its `created`, and its
   `modified` follows ADR-0090), and `x_source_published` still carries the
   non-empty source string and its provenance.
2. **Every new Report carries `report_types: ["threat-report"]`.** If Stage 4
   has to rebuild a Report after optional fields are refused, it reuses
   `published` and `report_types`. The Report's mapping ledger entry records
   `published_basis` (`report_published` or `build_time`) and a
   `published_reason` for an invalid or future source date or an anchor before
   1990 (`implausible_anchor_date`).
3. **Enrichment keeps the baseline Report's fields.** When the baseline Report
   is re-issued, its `published` and `report_types` are preserved as received.
   Direct OpenCTI export sends both fields from the bundle via `reportAdd`.

## Options rejected

- **Keep `published` at build time.** It would continue changing across
  finalizes of a dated source, and consumers would need to read a custom
  property to see the date.
- **Infer `report_types` from the document.** Report classification would add
  inference where the export needs one consistent type for its own Reports.

## Consequences

- Finalizing a dated report again keeps its `published` value. The STIX Report
  id still uses a random UUIDv4. A source can still claim a false date in the
  past; the date check bounds what can be carried into `published`, it does
  not authenticate the date.
- Without a usable source date, `published` is the build time and changes
  with each build, as before.
- pycti 7.260930.0 (`Report.generate_id`) derives a Report's standard id from
  its title (trimmed and lowercased) and `published`; this is read from its
  source, not measured. Two different documents with the same title
  after normalization and the same source date therefore share a standard id.
  With build time in `published`, separate builds rarely shared this value.
  OpenCTI treats them as one Report. Measured on OpenCTI 7.260930.0 in the
  throwaway instance (`docker/opencti-test`, 2026-12-13): bundle A (title
  `ctiparsor-978-collision`, source date 2023-05-04, WellMess and one IPv4)
  then bundle B (title `CTIParsor-978-Collision `, same date, SUNBURST and
  another IPv4), each imported with `scripts/opencti_import_bundle.py`, left
  one Report holding the four objects of both, named as B; bundle C (same title,
  source date 2023-05-05) made a second Report. A bundle import can therefore
  add objects to an existing Report of the same title and source date, and
  rename it. The direct export (`reportAdd`, ADR-0118) does the same: two jobs
  titled `apt-978-trial`, both with the source date 2023-06-01, one with
  WellMess and one with Carbanak, each finalized and exported by
  `POST /api/jobs/{id}/export/opencti` to the same instance, left one Report
  holding both malware. OpenCTI also set that Report's `created` to its
  `published`.
  The Report's title is the job's file name (`api/worker.py`: its stem, with
  every character outside letters, digits, `_` and `-` replaced by `_`), which
  is the uploaded file's name or the title given to a paste, and its date is the
  one the document claims: whoever supplies the document can choose both,
  so the merge can be aimed at a known Report whose title fits those
  characters (not tried). CTIParsor accepts this risk and does not add a
  collision guard. The same import kept `published`
  (`2023-05-04T00:00:00.000Z`) and `report_types` (`threat-report`).
- Existing bundles get the new mapping on finalize; the staleness registry
  identifies bundles built before the change.
