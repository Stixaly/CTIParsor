# ADR-0132: An object's aliases are the ATT&CK spellings the report writes, never a claim of the report

**Status:** Accepted (2026-12-17)
**Date:** 2026-12-17
**Deciders:** maintainer
**Relates to:** issue #975 (lot 1), ADR-0021 and ADR-0061 (Stage 4 mapping and its ledger), ADR-0052 (deny rows), ADR-0082 (held rows), ADR-0086 (bundle revisions), ADR-0090 (baseline), ADR-0111 (export modes)

## Context

A report that says "Cozy Bear" ships an object named `APT29`, and the name the
report used is lost. STIX has `aliases` for it on threat actors, malware and
tools.

OpenCTI matches imported objects by name and alias. Measured on a test
instance: when only an object named like the alias exists, the import
**renames** it to the bundle's name; when both objects exist, they stay
separate and the alias is not added. A wrong alias therefore changes an
existing object.

## Decision

1. **Candidates come from ATT&CK only:** the other spellings of the object's
   single ATT&CK identifier, when the report writes them as whole words or a
   shipping row carries them. `id` and `name` do not change.
2. **The report cannot add an alias.** "APT29 (aka X)" with an X unknown to
   ATT&CK gives none. On 24 reports this source added no alias, and it is the
   one a hostile report could use to rename an object.
3. **Any doubt refuses.** A spelling is refused when it belongs to several
   ATT&CK objects (`Snake`), is the name or alias of another object of the
   bundle (case, spaces and punctuation ignored), is an ordinary word under the
   gazetteer policy, is in a URL or in a longer name of another object, or holds
   look-alike or invisible characters.
4. **The analyst decides last.** The run and the finalize give Stage 4 the
   names that do not ship: rejected, held, not reviewed in `reviewed_only`, or
   on the deny list. None of them becomes an alias.
5. **Every candidate is in the mapping ledger** (`object_aliases`), with its
   sentence or its refusal reason.

## Alternatives rejected

- **Publish "aka" names unknown to ATT&CK:** see point 2. It would need the
  analyst's validation before export.
- **Publish every ATT&CK alias of the object:** the bundle would state names
  the report never used.

## Consequences

- On 24 reports (8 in-house, 16 AnnoCTR dev), 22 aliases ship on 17 of 4,215
  objects, and nothing else changes (`docs/eval/object-aliases-975.md`).
- A stored bundle gets its aliases at the next finalize.
- To keep a name out of the aliases, reject its row or add a deny row. Deleting
  the row, or merging it into the object, leaves no decision against the name:
  if the report writes it, it ships as an alias.
- A missing alias is preferred to a wrong one: `Luminous Moth` is refused while
  another group named `LuminousMoth` is in the bundle.
