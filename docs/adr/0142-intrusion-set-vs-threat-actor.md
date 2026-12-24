# ADR-0142: intrusion-set or threat-actor for a group — the ATT&CK gazetteer decides

**Status:** Accepted (2026-12-24, the maintainer's choice, #1509: in service, delivered with #977)
**Date:** 2026-12-21
**Deciders:** maintainer
**Relates to:** ADR-0066 (STIX ids are OpenCTI standard ids), ADR-0090 (enriching an
an existing bundle keeps the received type), ADR-0092 (one type per name, by source
rank), ADR-0021 (type-aware alias resolution), ADR-0035/ADR-0086 (bundle staleness)

## Context

Stage 4 knows how to build an `intrusion-set` SDO (`pipeline/stage4_stix_mapping.py`
`_entity_to_sdo`), and the relation tables (`pipeline/stix_rel_spec.py`), the alias
canonicalisation (`pipeline/aliases.py`), the baseline merge (`pipeline/baseline_stix.py`)
and the graph completion (`pipeline/stage4b_graph_completion.py`) all treat
`intrusion-set` and `threat-actor` as one "actor" family. But no producer ever emitted
`EntityType.INTRUSION_SET`: the gazetteer, CyNER, GLiNER and the LLM's `threat_actors`
list all type a group `threat_actor`, so every group shipped as a `threat-actor` and the
rules written for `intrusion-set` never fired. OpenCTI, which imports a STIX
`threat-actor` as a *Threat-Actor-Group*, warns on import when the same name (APT29)
exists there as both an intrusion-set and a threat-actor — the 1.0 qualification
flagged exactly that.

ATT&CK's and OpenCTI's practice: a **named group tracked over time** (APT29, FIN7) is
an `intrusion-set`; a `threat-actor` is an identified **person or organisation**.
The shipped gazetteer (`pipeline/data/gazetteer.json`, 1 827 entries) holds 597
`threat_actor` entries, every one with a group id `G…` (ATT&CK files groups under
`G…`, software under `S…`). A gazetteer hit with a `G…` id is therefore exactly
"a group ATT&CK tracks": it is the operational definition of an intrusion-set.

## Decision

**A group the ATT&CK gazetteer recognises with a group id (`G…`) ships as
`intrusion-set`; every other group ships as `threat-actor`.**

- The rule is applied where the SDO type is chosen, in Stage 4's registration of the
  LLM's `threat_actors` list and of the raw `THREAT_ACTOR` entities:
  `actor_stix_type(name, mitre_id)` returns `"intrusion-set"` when the name resolves
  to a `G…` id (via the entity's `mitre_id` when the gazetteer found it, else
  `aliases.mitre_id_for(name, "intrusion-set")`), else `"threat-actor"`.
- **Unknown groups stay `threat-actor`.** A report naming a group once does not
  establish that anyone tracks it over time, which is what makes an intrusion-set an
  intrusion-set; inventing that property from one mention would be an inference, and
  the conservative default also keeps the change's blast radius to the 597 known
  groups. An analyst can still accept a row typed `intrusion_set` by hand (the type
  exists in `EntityType` and in the overrides' `NAMED_TYPES`).
- Software is untouched: `S…` ids keep the malware/tool family rules of ADR-0021.
- ADR-0092 is unchanged: `intrusion_set` does **not** join the compared detector types.
  It is a re-typing of `threat_actor` inside the same "actor" family
  (`aliases._STIX_FAMILY`), applied after the rank comparison, not a new detector.

### Consequences for the bundle (BUNDLE_AFFECTING, breaking-change)

- **The id changes.** ADR-0066: `threat-actor` hashes `{name, opencti_type:
  "Threat-Actor-Group"}`, `intrusion-set` hashes the name alone, so a re-typed group
  gets a new deterministic id. A stored bundle rebuilt after this change carries the
  new id: **BUNDLE_AFFECTING entry required** (`pipeline/bundle_revisions.py`,
  coordinator's file), migration note in the release notes.
- **Enrich mode keeps the received type** (ADR-0090): a baseline that holds APT29 as
  `threat-actor` still matches CTIParsor's new `intrusion-set` APT29 — both are the
  `actor` family in `baseline_stix._FAMILY`, so the merge still meets — but the kept
  object stays a threat-actor. Full mode and enrich mode therefore diverge on the
  type (not on the identity) for a re-typed group; documented here and in
  `docs/stix-output.md`.
- **OpenCTI import:** the "same name as both types" warning disappears for re-typed
  groups, and the name-based id lands on ATT&CK's own intrusion-set on import.
- The stage4_reference fixture `apt_report` (threat-actor Cozy Bear → intrusion-set)
  is regenerated deliberately (`UPDATE_STAGE4_REFERENCE=1`).

## Sibling changes of issue #977 (recorded here, detailed in docs/stix-output.md)

The same issue lands three output changes, all BUNDLE_AFFECTING:

1. **Infrastructure is produced** when GLiNER is asked for `attack infrastructure`
   (now the default of `GLINER_ENTITY_TYPES`) and finds one; `consists-of` to the
   observables, `beacons-to` / `exfiltrates-to` to the malware ship as typed (the
   spec tables already list those pairs). When no infrastructure object exists, a
   `beacons-to` / `exfiltrates-to` towards a bare observable keeps a typed edge:
   `communicates-with`, which STIX lists for `malware → <SCO>`, instead of degrading
   to `related-to` (`stix_rel_spec.fallback_verb`).
2. **Several campaigns per report**: the LLM answers a `campaigns` list, one entry per
   operation with the sentence that names it; the inter-chunk merge groups by
   normalised name instead of voting. `campaign_name` stays as the primary campaign.
3. **Downgrades are counted and published**: every relation Stage 4 rewrites to
   `related-to` because STIX does not suggest its verb for the pair is counted by
   (source type, verb, target type) in the Report's `x_synthesis_stats`
   (`related_to_downgrades`, #963).
