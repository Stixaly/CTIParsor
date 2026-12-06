# ADR-0107: An exported technique carries its tactics and the report sentence that justifies it

**Status:** Accepted (2026-12-05)
**Date:** 2026-12-05
**Deciders:** maintainer
**Relates to:** ADR-0093 (context in STIX descriptions — the Markdown format and
the mention machinery this reuses), ADR-0066 (object ids are OpenCTI's — the
`x_mitre_id` property does not change the id), ADR-0028 (a quote, not a summary,
is evidence), ADR-0087 (the run's ATT&CK release), ADR-0011 (parent/sub-technique
subsumption, kept), issues #976 (this change), #935 (selection quality, measured
separately), #947 (technique order), #703 (the Navigator layer reads the bundle)

## Context

Issue #976. A technique exported by Stage 4 shipped with its name, its ATT&CK id
in `external_references`, and a `description` — nothing else:

- no `kill_chain_phases`: a consumer (OpenCTI's attack-pattern view, the
  Navigator layer of #703) saw a technique with no tactic, although the pipeline
  knows them — the index of the run's ATT&CK release holds them, and Stage 3c/3f
  already use them to verify a technique;
- the `description` was the extractor's summary (its reason), not a sentence of
  the report. The verbatim quote Stage 3f verified (`evidence_text`, checked
  against the report text, #493) stayed on the `entities` row in the database and
  never reached the bundle — a technique verified by 3f exported with no portable
  proof. A technique with no summary exported with an empty description;
- `MENTION_TYPES` in `pipeline/object_mentions.py` did not contain
  `attack-pattern`, so the ADR-0093 rule (describe an object by the report's
  sentences that name it) did not apply to techniques.

STIX 2.1 has no "procedure" object: what the actor did concretely lives in the
`uses` relationship (actor or malware → technique), whose `description` already
carries its own quoted evidence (ADR-0093).

## Decision

**1. Every exported technique carries all its ATT&CK tactics, as MITRE's official
bundle lists them.** `kill_chain_phases` is built from the index of the run's
ATT&CK release (`ATTACK_RELEASE`, ADR-0087): one phase per tactic of the
technique, `phase_name` as the release writes it, `kill_chain_name` per domain
(`mitre-attack`, `mitre-mobile-attack`, `mitre-ics-attack`). A technique with
several tactics (T1078 has four) gets all of them. A tactic id (`TA…`), a CAPEC
id or an id the release does not hold gets none, and ships otherwise unchanged.

**2. The report's sentence is in the description, the summary after it, marked.**
`attack-pattern` joins `MENTION_TYPES`: the mention machinery now also searches
the report for a technique, by its name, its aliases, a form ATT&CK knows for it,
and its bare ATT&CK id ("T1059.001"). The `description` of an attack-pattern is
built at stamp time, in the ADR-0093 Markdown form:

1. `Mentioned in *<report name>*:` and up to three sentences that justify the
   technique, each a blockquote, escaped and defanged as ADR-0093 does, cut at
   400 characters. The quote Stage 3f verified (`evidence_text`) comes first;
   the mention sentences follow, deduplicated against it;
2. then `**Model summary:** <the extractor's summary>`, marked as the model's —
   a quote and a summary are not the same claim, and a reader of the Markdown
   must tell them apart. The summary is the model's prose, not report text, so
   it is not escaped (ADR-0093, Consequences).

A technique with neither a quote nor a summary keeps an empty description, as
before; a failure to compute the mentions costs the quote, never the object
(ADR-0093 §6).

**3. The procedure stays on the `uses` relationship.** What the actor did
concretely is described on the `uses` edge (actor/malware → technique), whose
`description` already quotes its own sentence (ADR-0093). It is not duplicated on
the shared technique object, which several actors may use with different
procedures.

**4. `x_mitre_*` properties, as MITRE writes them.** A technique the release holds
also carries `x_mitre_id` (the ATT&CK id), `x_mitre_is_subtechnique` and
`x_mitre_domains`. `x_mitre_platforms` is emitted when the index record carries
`platforms`: `scripts/build_indexes.py` records them since this ADR, and the
committed indexes predate the field, so platforms appear once the indexes are
rebuilt — the runtime reads them tolerantly and omits the property meanwhile.

**Id collision (ADR-0066).** The object's STIX id is unchanged:
`stix_ids.attack_pattern_id` already derives it from the ATT&CK id exactly as
pycti does, and the new `x_mitre_id` property carries the same value — it is
declarative, it does not feed the id. On import, OpenCTI reads the id from the
external reference whose source starts with `mitre-` (already present), so the
imported object is the same one, with its tactics attached.

**5. Parent and sub-technique: the existing decision stands.** Stage 3c keeps
removing the parent technique when a sub-technique is retained, and no
`subtechnique-of` relationship is emitted; `x_mitre_is_subtechnique` marks the
sub-technique instead. Whether that is the right trade is measured by #935, out
of scope here.

## Options considered

| Option | Verdict |
|---|---|
| Only the tactic the report passage shows, in `kill_chain_phases` | Rejected. A technique's tactics are a property of the technique, not of one use; the passage shows one tactic, MITRE's bundle lists all, and a Navigator layer built from the bundle alone (#703) needs the full set. If the pipeline ever chose one, the citation would have to justify it — it cannot. |
| All the technique's tactics, as MITRE lists them | Chosen (decision 1). |
| The quote in a separate custom property (`x_evidence_text` on the attack-pattern) | Rejected. ADR-0093 chose the `description` for report context; OpenCTI shows it as Markdown, and a second property would render nowhere. The database row keeps the offsets (`evidence_start`/`evidence_end`) for the API. |
| Quote only, dropping the model's summary | Rejected. The summary is the extractor's reason; measured 38.9% locatable in the report, but it is not evidence and is now marked as such. Keeping both, marked, loses nothing. |
| Summary only (status quo) | Rejected. The 3f-verified quote is the portable proof (#976's "fini quand": every technique verified by 3f carries its citation); a summary alone is not it. |
| The procedure on the technique object | Rejected. The technique is shared between actors; the procedure is per use, and STIX puts it on the `uses` relationship (decision 3). |
| Emit the parent with `subtechnique-of` instead of removing it | Not chosen. Kept as is (decision 5); #935 measures the selection quality separately. |

## Consequences

- **Bundle size.** Each technique's description gains up to three 400-character
  blockquotes plus the summary. Bounded and small next to the source file the
  bundle already carries twice (ADR-0093).
- **OpenCTI upsert.** `description` is upsertable, so a later report's quote can
  replace an earlier one on the same technique (same id, ADR-0066) — the risk
  ADR-0093 already accepted for named objects; it applies to techniques now.
- **Import rights.** Setting kill chain phases needs `SETTINGS_SETKILLCHAINPHASES`
  for a non-admin importer (already listed in `docs/stix-output.md`); an admin
  import sets them, and the OpenCTI candidate check now expects every phased
  attack-pattern to keep its tactics after import
  (`scripts/opencti_expectations.py`).
- **Stored bundles.** Bundles built before this change have no
  `kill_chain_phases` on their techniques and a summary-only description. The
  landing commit is listed in `BUNDLE_AFFECTING` with scope `mapping`
  (ADR-0086), so the next finalize rebuilds them.
- **The Graph page.** An attack-pattern's panel shows its `description` as
  Markdown, as OpenCTI does — quote blocks and the marked summary render as
  written. No frontend change.

## Validation

Checked on 2026-12-05:

1. **Unit and bundle tests.** `tests/test_stage4_attackpattern_tactics_issue_976.py`
   (tactics of a multi-tactic technique, `x_mitre_*` of a sub-technique, no
   properties for an unknown id / a tactic / a CAPEC id, the 3f quote in the
   description before the marked summary, mention sentences by name and by bare
   id, empty description kept when there is nothing to write, unchanged OpenCTI
   id) and the new `technique_description` tests in `tests/test_object_mentions.py`
   pass, with the existing Stage 4, context, revoked-id, stix-ids and mitre-db
   suites (216 tests green in the targeted runs).
2. **Reference bundles.** The Stage 4 reference fixtures
   (`tests/fixtures/stage4_reference/expected/`) were regenerated with
   `UPDATE_STAGE4_REFERENCE=1` for this deliberate output change and pass frozen
   (`tests/test_stage4_reference.py`, 26 passed); `contract/stix.json` was
   rewritten with `scripts/contract.py write` (three new `property attack-pattern
   x_mitre_*` entries, all COMPATIBLE) and the contract tests pass.
3. **Lint and types.** ruff and mypy pass on the changed modules.

Not checked:

- a real import into a throwaway OpenCTI (`docker/opencti-test`,
  `scripts/check_opencti_candidate.sh` — not launched here, it starts two stacks
  and needs ~4 GB for OpenCTI): the new expectation "every attack-pattern keeps
  its tactics after import" runs with it.
- the size of a real bundle before and after.

## Implementation

- `pipeline/mitre_db.py`: `technique_stix_fields()` — the `kill_chain_phases` and
  `x_mitre_*` properties of a technique, from the run's release's index.
- `pipeline/object_mentions.py`: `attack-pattern` in `MENTION_TYPES`;
  `technique_description()` — the quote blocks, then the marked summary.
- `pipeline/stage4_stix_mapping.py`: `_attack_pattern_kwargs()` (used by both
  AttackPattern constructors, LLM TTPs and annotated entities), the bare ATT&CK
  id as a mention name, the evidence map (`ttp_evidence`), and the
  attack-pattern branch of the stamp-time `describe`.
- `scripts/build_indexes.py`: the index records `platforms` (for the next rebuild).
- `scripts/opencti_expectations.py`: the tactics-after-import expectation.
- `pipeline/bundle_revisions.py`: the `BUNDLE_AFFECTING` entry, scope `mapping`.
- `contract/stix.json`, `tests/fixtures/stage4_reference/expected/`,
  `docs/stix-output.md`, `CHANGELOG.md`.

## Amendment 2026-12-05 (review of #976)

Known limitations, recorded as they were found in review:

- **One domain per technique.** The MITRE index deduplicates by id (`seen_ids` in
  `scripts/build_indexes.py`), so a technique several domains carry keeps one
  record: `x_mitre_domains` is a singleton and `kill_chain_phases` carries a single
  `kill_chain_name`. A technique that exists in Enterprise and ICS ships with one of
  the two — the same one Stage 3c resolves by domain rank, so the bundle agrees
  with the verification stage.
- **Platforms land with the next index rebuild.** When `mitre_index.json` is rebuilt
  with the `platforms` field this ADR added to `scripts/build_indexes.py`,
  `contract/stix.json` must be regenerated **in the same commit** as the reference
  fixtures (`tests/fixtures/stage4_reference/expected/`), otherwise
  `test_contract` fails on the new `property attack-pattern x_mitre_platforms`
  entry the rebuilt fixtures produce.
- **The `**Model summary:**` block is escaped, defanged and bounded like a quote.**
  Supersedes the first version of this ADR, which left it unescaped as model prose
  (risk accepted). The security review of #976 (2026-12-05) found the model can copy
  hostile report content into its summary — raw HTML (`<img onerror=…>`), a
  `javascript:` link — and OpenCTI renders the description as Markdown, so the
  summary now goes through the same `escape_line` + defang as the report's own text
  and is cut at 400 characters like a quote.

Also in this amendment: two quotes are deduplicated on a key that ignores trailing
punctuation (`quote_key` in `pipeline/object_mentions.py`), so the extractor's quote
ending without its final period and the report's sentence carrying it are shown
once, not twice.

**Index builder, fail closed on the manifest (Sunfire CWE-345, 2026-12-05).**
`scripts/build_indexes.py` no longer searches `/tmp` for ATT&CK bundles, and
`check_bundle_sha` is fail closed: when the output track's `attack_manifest.json`
exists, EVERY bundle used must be pinned in it — a sha256 mismatch is refused, and
so is a bundle with no entry (the default track's manifest pins Enterprise, Mobile
and ICS but not CAPEC, so a `capec.json` from a search directory is refused with a
message saying to pin its sha256 in `attack_manifest.json`). Without a manifest,
nothing is checked, as before.
