# ADR-0117: An analyst chooses the STIX types a report extracts

**Status:** Accepted (2026-12-19; proposed 2026-12-11 — delivered on main: `jobs.extraction_scope_json`, `pipeline/extraction_scope.py`, migration v0024, `tests/test_extraction_scope.py`)
**Date:** 2026-12-11
**Deciders:** maintainer
**Relates to:** ADR-0059 (one orchestrator, `RunOptions`), ADR-0061 (the mapping
ledger), ADR-0062 (an observable is routed through its Indicator), ADR-0072
(Stage 2c retrieves, Stage 3f selects), ADR-0090 (enrich mode), ADR-0092 (a name
typed several ways keeps its best source's type), ADR-0098 (the types GLiNER is
asked for), ADR-0109 (the funnel accounts for every loss)

## Context

Every report is extracted in full: an analyst who only wants the IOCs also gets
actors, sectors, countries and mitigations, and rejects them by hand. The
maintainer asked for a choice of the SDO and SCO types when a report is created,
and decided on 2026-12-11:

- the choice is made in the New report dialog, as checkboxes under four presets
  (mockup X2);
- an unselected type is **not extracted**. It is not extracted, then hidden, with
  a button to bring it back. Getting it later means running the report again.

Three facts of the code at `890b6ba` shape how this can be done.

1. **Stage 3 asks for every type in one prompt.** `_SYSTEM_PROMPT` and
   `_USER_PROMPT_TEMPLATE` name actors, malware, tools, techniques, sectors,
   countries, the campaign, mitigations and relationships together. A prompt per
   selection would be a new prompt to measure for each one. Techniques are the
   exception: Stage 3f is a separate call per chunk.
2. **The types depend on each other.** `resolve_type_conflicts` and ADR-0092
   decide between two types of one name. `chunk_has_signals` sends a chunk to the
   model when it holds a name Stages 2b, 2d or 2e found, of any type. Removing a
   type early therefore changes the types that stay.
3. **Not every type the bundle can hold is extracted.** No stage produces a
   mutex, a user account, network traffic, an intrusion set or an incident: they
   exist only when an analyst adds them. Infrastructure comes only from GLiNER,
   which is not asked for it by default.

## Decision

1. **The scope is a set of STIX types, chosen per report.** It lists the types to
   extract. No scope means every type, and a run without a scope is the run of
   today: same stages, same prompts, same bundle.

2. **Only types a stage extracts are offered: 19 by default.**

   | SDO (10) | SCO (9) |
   |---|---|
   | `attack-pattern`, `campaign`, `course-of-action`, `identity`, `indicator`, `location`, `malware`, `threat-actor`, `tool`, `vulnerability` | `autonomous-system`, `domain-name`, `email-addr`, `file`, `ipv4-addr`, `ipv6-addr`, `mac-addr`, `url`, `windows-registry-key` |

   `infrastructure` is offered as a twentieth type only where
   `GLINER_ENTITY_TYPES` names it and GLiNER can run. The list is computed by the
   server, in one module, and the page reads it from there.

3. **The types that stay are those of a full run.** A scope removes types; it must
   not change the others. So the scope is applied at one point, after Stage 3r and
   before the first write (`extraction_ready`), once the conflicts between types
   are resolved, those of ADR-0092 included (Stage 4 settles them today). A name
   whose winning type is outside the scope leaves with it: it does not come back
   under the losing type. What is removed is not stored, so a rebuild of the
   bundle cannot bring it back.

4. **A stage is skipped only when nothing in the scope needs it.**

   | Out of the scope | Skipped |
   |---|---|
   | `attack-pattern` | 3f; and 2c in `select` mode with a model |
   | every type but the SCOs, `indicator` and `vulnerability` | 3, 3d, 3e, 3f, 3doc, 4c, 2b, 2c, 2d, 2e, 2g |

   The stage report gives the reason `outside the extraction scope`, distinct
   from `disabled`. In the second row nothing of the report's text goes to the
   extraction model. Stage 1f still follows its own setting: a figure can hold an
   IOC.

5. **The Stage 3 prompts do not change.** The model still names the unselected
   types, and point 3 removes them. A prompt cut to the scope is a later
   decision, to take on a measurement.

6. **A relationship goes with its ends.** It is kept when each end is in the
   scope or is an object of the analyst's baseline. A policy rule that names a
   type out of the scope has no pair to link.

7. **`indicator` is read by Stage 4.** Without it Stage 4 builds no Indicator:
   the SCO ships alone, with `no_indicator: "out_of_scope"` in the ledger, and a
   detection rule quoted in the report is not exported as one; the ledger says so. With `indicator`
   and no SCO type, only the quoted rules give Indicators. Every rebuild of the
   bundle reads the report's scope for this.

8. **What the scope never removes:** the Report, its author, its markings and the
   source file's `artifact`; the objects of the baseline in enrich mode; and what
   an analyst adds by hand, whatever its type.

9. **The scope is stored with the report and shown.** `jobs.extraction_scope_json`
   holds the preset's name and its types as they were that day; NULL means every
   type. It is returned by the API and written in the run manifest. The review
   page lists the types left out, so an absence is not read as "the report does
   not say". The stage report counts what was removed, per type, without the
   values: the funnel must still account for it (ADR-0109).

10. **"Run again" makes a new report.** It starts a new job on the same source
    file, with the same markings and, in enrich mode, the same baseline. The
    first report and its review do not change. When the source file is gone, it is
    refused with the reason.

11. **Four presets, then a team setting.** Everything (19), IOCs only (10: the
    SCOs and `indicator`), Technical (14: adds malware, tools, techniques,
    vulnerabilities), Threat profile (8: actors, campaigns, identities, locations,
    malware, tools, techniques, vulnerabilities). They are constants at first. The
    Policy page later lets an administrator edit them, set the default, and decide
    whether analysts may depart from it.

## Consequences

- The gain in time depends on the choice, and is **not measured yet**. IOCs only
  removes every call that sends the report's text to the extraction model.
  Leaving out techniques removes the Stage 3f calls. Leaving out only locations
  saves nothing, and the page must not promise otherwise.
- With IOCs only, the relationships the model would have stated between two
  observables are lost.
- Two other relationships of a full run are lost with a type. Stage 4b infers
  "actor targets vulnerability" from "actor uses malware" and "malware exploits
  vulnerability": without `malware` there is nothing to infer it from, and it is
  not shipped without its grounds. Without `indicator`, a relationship that
  STIX only allows on the Indicator goes too.
- Without `attack-pattern`, Stage 3f does not check the techniques the model
  names. A name read both as a tool and as a technique ("PowerShell") can then
  lose a relationship that a full run keeps.
- Without `attack-pattern`, the Coverage page has no technique to show. It must
  say the type was left out.
- A bundle no longer says by itself that the report was read in full. The review
  page and the manifest do. Whether the Report SDO should carry the scope for the
  consumer is left open.
- Two reports on one file can now differ by scope, so the dashboard shows the
  scope on the card.

## Alternatives rejected

- **Extract everything, then filter in the review page.** It would allow a type
  to be brought back at once. The maintainer rejected it: an unselected type is
  not wanted in the store.
- **Drop the unselected types inside each stage.** It looks simpler, but it
  changes the types that stay (fact 2).
- **A Stage 3 prompt built from the scope.** Faster in theory, but each selection
  would be an unmeasured prompt.
- **Offer all 25 types Stage 4 can map.** Six would be boxes that never return
  anything on a default installation.
- **Use `PIPELINE_DISABLED_STAGES`.** It is per process, not per report, and it
  names stages, not types.
