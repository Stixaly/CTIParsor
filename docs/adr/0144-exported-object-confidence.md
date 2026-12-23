# ADR-0144 — The confidence stamped on exported SDOs: where the value comes from, and its bound

**Status:** Accepted (implemented 2026-12-22, issue #1149)
**Date:** 2026-12-22
**Deciders:** maintainer
**Relates to:** [ADR-0090](0090-enriching-an-existing-stix-bundle.md) (enrich mode never touches a received
confidence, §6 upsert rule), [ADR-0132](0132-object-aliases-come-from-attack-spellings-the-report-writes.md)
(an import can rename an existing object through an alias), [ADR-0134](0134-confidence-score-policy.md)
(a confidence is a producer's score, never a calibrated probability; inferred edges never reach the
auto-accept tier), issue #934 (a confidence is not a measured probability),
`pipeline/bundle_export.py`, `docs/stix-output.md`

## Context

OpenCTI decides whether an import may rewrite a stored object with the **applied
confidence**: the minimum of the imported object's `confidence` and the importing
user's maximum, compared to the stored object's confidence (ADR-0090 §6, read in
OpenCTI's source `src/utils/confidence-level.ts`,
`controlUpsertInputWithUserConfidence`). Stage 4 wrote `confidence` on the bundle's
**relations** only — never on the SDOs (actors, malware, tools, locations,
identities, …) — and the export sent each object with `update: true`, transmitting
a confidence only when the object carried one. An SDO sent **without** confidence
therefore gets the importing user's maximum applied: imported by an admin
(maximum 100), it can rename, re-describe and re-alias an object an analyst had
curated at a lower confidence. ADR-0132 had already measured that an import can
rename an existing object by an alias.

## Measurement (live, OpenCTI 7.261215.0, throwaway instance `ctiparsor-opencti-test`)

Instance: `docker/opencti-test/compose.yaml` (platform pinned
`opencti/platform:7.261215.0@sha256:83ffb14f…`, port 127.0.0.1:4000), started by hand
with its `.env`; import path the worker's: pycti `OpenCTIStix2Splitter` +
`stix2.import_item(item, update=True)` per object, in the pycti venv
`~/.cache/ctiparsor-pycti-7.261215.0`.

Harness (throwaway, kept out of the repo): a script importing one
`threat-actor` under a fixed id through six steps and reading the object back in
GraphQL (`name`, `description`, `confidence`, `toStix` aliases, `modified`) once two
consecutive readings agree:

```
wsl -e bash -lc '~/.cache/ctiparsor-pycti-7.261215.0/bin/python \
  _coord/tmp-1149/measure_1149.py <docker/opencti-test/.env> <out.json> [from_step]'
```

Results (2026-12-22, admin = max confidence 100; the low-confidence user is
created with `group_confidence_level.max_confidence = 50`):

| step | import of the same `threat-actor` id | stored object afterwards |
|---|---|---|
| 1 | `confidence: 90`, name `Obj1149`, alias `AliasAnalyste`, as admin | name `Obj1149`, **confidence 90**, aliases `[AliasAnalyste]` |
| 2 | **no `confidence` field**, name `Obj1149 RENOMME`, new description, extra alias `AliasSansConf`, as admin | **name `Obj1149 RENOMME`, description replaced, aliases `[AliasAnalyste, AliasSansConf, Obj1149]`** — confidence kept 90, `modified` bumped |
| 3 | `confidence: 10`, another name/description/alias, as admin | **nothing changed** (name, description, aliases, `modified` all as after step 2) |
| 4 | second object, `confidence: 90`, as admin | confidence 90 |
| 5 | same id, **no `confidence`**, rename attempt, as the **max-50 user** | **nothing changed** (only `modified` bumped) |
| 6 | same id, `confidence: 95`, as admin | **renamed, description replaced, alias added, stored confidence raised 90 → 95** |

**The risk is confirmed.** Without a `confidence` field, the applied confidence
is the importing user's maximum: as admin (100) it rewrites an object curated at
90 (step 2 — name, description and aliases all changed); with an explicit low
`confidence: 10` the same admin import changes nothing (step 3), and a max-50
user without a confidence changes nothing either (step 5). A higher explicit
confidence (95) does rewrite and raises the stored value (step 6). So the
protection is exactly to give every exported SDO a confidence of its own:
`applied = min(export's confidence, user max)` then stays below a curated
object's confidence whenever the export is the less sure one.

## Decision

**Every SDO the export builds from a review row carries a `confidence` (0-100),
computed by `pipeline/bundle_export.py` (`sdo_confidence`) from the row alone:**

1. **The review decision first.** A row an analyst accepted on its own
   (`accepted = 1` and `decision_origin` in `HUMAN_ORIGINS`) ships at
   **95** — the one pipeline source allowed above the auto-accept tier, because
   a person vouched for that exact name. A rejected row (which does not ship,
   ADR-0082) would ship at 10, defensively.
2. **Else the row's `source`:** a deterministic ATT&CK dictionary
   (`gazetteer`, `cyner`) starts at **80**; the LLM at **50** — or **30** when
   the name has no mention in the report text ("no proof", #966); any other or
   unknown source fails closed at **40**.
3. **The mentions raise it:** +5 per mention of the value in the report's
   original text (`entities.mentions_json`), capped per source at **89**
   (dictionary), **69** (LLM), **59** (other) — every non-human cap sits below
   `AUTO_ACCEPT_LEVEL` (0.90), the same policy ADR-0134 applies to inferred edges.
4. **The bound is OpenCTI's axis, 0-100**, clamped; the value is a policy
   constant, **not a measured probability** (#934, ADR-0134): nothing is promised
   about what any tranche measures.

The value is stamped where the other export properties are stamped
(`stamp_export_props`), on the serialized bundle, from the ledger entry matched
to the shipping row by `(value, entity_type)` — several rows merged onto one
object (an alias merge) keep the highest confidence. Only SDOs are stamped:
SROs already carry Stage 4's score, SCOs/sightings/markings never do, and the
Report and the author identity (no row) keep none.

**Invariants:**

- **Enrich mode never touches a received confidence (ADR-0090 I2):** objects kept
  from a baseline (`ledger.objects[id].origin` starting `baseline`) are skipped,
  exactly like the review-status stamping — they ship as received, confidence
  included; the re-issued Report keeps R's `confidence` (ADR-0090 D1).
- The stamping is an export stamp: Stage 4's own output (the
  `contract/stix.json` reference surface) does not move.
- `api/opencti_client.py` already forwards `confidence` when the object carries
  one (`_common_input`), so the stamped value is what OpenCTI applies.

### Consequences

- A downloaded/exported bundle's SDOs now carry `confidence`; an import by a
  high-ceiling user can no longer rewrite a curated object of higher confidence
  with a less-sure bundle (the measured step-2 behaviour disappears; step 3 is
  what a CTIParsor bundle now does by itself).
- A stored bundle built before this ADR has no `confidence` on its SDOs and its
  ledger has no `sdo_confidence` entries: the download re-stamp leaves it as it
  was (backward compatible); a rebuilt bundle gets the stamps.
- `docs/stix-output.md` documents the property and what it decides.
