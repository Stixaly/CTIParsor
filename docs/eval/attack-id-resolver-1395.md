# Bare ATT&CK Group and Software ID Resolver Harness (#1395)

`evaluation/attack_id_resolver_eval.py` and `scripts/eval_attack_id_resolver.py`
provide a standalone, pure-stdlib offline resolver and evaluation harness for
bare MITRE ATT&CK Group (`G####`) and Software (`S####`) identifiers cited in
report text. Related context: [ADR-0021](../adr/0021-type-aware-alias-resolution.md),
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0142](../adr/0142-intrusion-set-vs-threat-actor.md), and
[README.md](README.md).

> **Offline only:** Default runs execute against bundled synthetic fixtures with
> `source="synthetic_offline_fixture"`, `real_llm_executed=False`, and an
> offline local catalog snapshot (`attack-offline-snapshot-v19.2-synthetic`). No
> network requests are performed, no live LLM calls are executed, and no live
> Stage 2 or Stage 4 pipeline defaults are modified.

## Context rules

A bare `G####` or `S####` token is eligible for lookup only when it is **not**
embedded inside a longer alphanumeric/underscore token (for example `PKG0007X`
or `abS0002cd`) and appears inside one of three explicit ATT&CK contexts:

1. **Table header (`table_header`):** a cell in a Markdown pipe table column
   whose header identifies ATT&CK (such as `ATT&CK ID`, `ATT&CK Group ID`, or
   `ATT&CK Software ID`). Unrelated columns in the same table (such as
   `Part ID`) do not grant context.
2. **Explicit label or prose (`explicit_label`):** an explicit ATT&CK context
   marker (such as `MITRE ATT&CK`, `ATT&CK group`, or `ATT&CK software`) on the
   same line or inside the same table cell.
3. **Official ATT&CK URL (`official_url`):** a URL already present in the text
   whose parsed scheme is `http` or `https`, whose exact parsed hostname from
   `urllib.parse.urlsplit` equals `attack.mitre.org` (case-insensitive), and
   whose path matches `/groups/G####` or `/software/S####`. Spoofed hosts such
   as `evil.example/attack.mitre.org/groups/G0007`,
   `attack.mitre.org.evil.example/software/S0002`, or
   `attack.mitre.org@evil.example/groups/G0046` are rejected even when the line
   also mentions `MITRE ATT&CK`.

## Provenance separation and offline catalog lookup

The harness consults only an in-memory offline catalog snapshot
(`AttackCatalogEntry`) keyed by normalized ID and stamped with
`catalog_version`. Each `ResolvedIdRecord` keeps the source-cited surface form
separate from catalog metadata:

- **Source citation:** `cited_id` (exact written case), `normalized_id`,
  `start`, `end`, `quote`, `context_kind`, and `context_detail`.
- **Catalog resolution:** `catalog_name`, `catalog_type`, and
  `catalog_version` (all `None` when unresolved, except `catalog_version` when
  a deprecated, revoked, or ambiguous entry is found in the snapshot).

## Abstention reasons

Every non-resolved candidate records one explicit abstention reason:

| Reason | Meaning |
|---|---|
| `embedded_in_token` | Token is adjacent to alphanumeric or underscore characters (e.g., `PKG0007X`, `abS0002cd`). |
| `no_attack_context` | No ATT&CK table column, explicit label/prose, or verified `attack.mitre.org` URL authorizes the token (including spoofed URL hosts and ordinary hardware/product codes). |
| `index_unavailable` | The offline local catalog index is marked unavailable for the case. |
| `unknown_id` | Valid context, but the ID is absent from the offline catalog snapshot. |
| `deprecated_id` | Catalog entry status is `deprecated`. |
| `revoked_id` | Catalog entry status is `revoked`. |
| `ambiguous_id` | Catalog entry status is `ambiguous`, or its `G`/`S` prefix conflicts with its catalog `entity_type`. |

## Merging, contradiction flagging, and zero relations

- **Merge with matching named mentions:** When a resolved bare ID matches a
  supplied `NamedMention` of the same family (canonical name or alias,
  case-insensitive), the resolver merges the cited ID into that existing entity
  with no duplicate entity created (`merged_with_mention` records the mention
  name).
- **Name/ID contradiction flag:** When a compatible `NamedMention` appears on
  the same line/quote as a resolved bare ID but disagrees with the catalog
  entry's canonical name and aliases (for example `ATT&CK group APT29 (G0007)`
  where `G0007` resolves to `APT28`), the resolver sets
  `contradiction_flagged=True`, records `contradiction_reason`, refuses silent
  overwrite, and preserves both entities with the contradiction flagged.
- **Zero emitted relations:** A bare ID alone never emits a STIX relationship.
  Every `ResolvedIdRecord`, `ResolvedEntity`, and `CaseEvaluation` keeps
  `emitted_relations == ()`.

## `intrusion-set` vs `threat-actor` mapping (#977 / ADR-0142)

Consistent with [ADR-0142](../adr/0142-intrusion-set-vs-threat-actor.md)
(`#977`), `actor_stix_type()` maps recognized active ATT&CK groups from the
offline catalog snapshot to `intrusion-set`. Unknown groups (and actor mentions
evaluated while `index_available=False`) remain `threat-actor`. Software entries
keep `malware` or `tool`.

## Synthetic fixture summary (`real_llm_executed=False`)

Running `scripts/eval_attack_id_resolver.py` on the 13 bundled offline
synthetic cases (`synthetic-attack-id-resolver-v1`, catalog
`attack-offline-snapshot-v19.2-synthetic`) produces:

| Metric | Value |
|---|---|
| Bare ID precision | `1.0000 (7/7)` |
| Bare ID recall | `1.0000 (7/7)` |
| Type-error rate | `0.0000 (0/8)` |
| Hardware/product code FP rate | `0.0000 (0/2)` |
| Named-mention merges | `2` |
| Name/ID contradictions flagged | `1` |
| Relations emitted from bare IDs | `0` |

Abstention counts across the synthetic suite: `unknown_id` (1),
`deprecated_id` (2), `revoked_id` (2), `ambiguous_id` (2),
`no_attack_context` (4), `embedded_in_token` (2), and `index_unavailable` (2).
Empty denominators in custom inputs emit `None` in JSON and
`not_measurable (0/0)` in Markdown.

## CLI usage

Print the Markdown summary on bundled synthetic fixtures:

```bash
python scripts/eval_attack_id_resolver.py
```

Emit JSON to stdout and write both JSON and Markdown artifacts:

```bash
python scripts/eval_attack_id_resolver.py --json --out-json /tmp/attack_id_1395.json --out-md /tmp/attack_id_1395.md
```

Replay an archived JSON payload (optional `catalog` list overrides the default
offline snapshot):

```bash
python scripts/eval_attack_id_resolver.py --input path/to/cases.json --json
```

Malformed or missing input files print a concise message to `stderr` and exit
with code `1`.

## Limitations

- Offline evaluation harness only: no live LLM calls or pipeline runs are
  executed (`real_llm_executed=False`).
- Uses an offline local catalog snapshot with zero network calls; results do not
  query live MITRE ATT&CK endpoints.
- Synthetic fixtures validate context gating, abstention reasons, merging,
  contradiction flags, and typing rules; they do not measure real-world corpus
  recall or precision.
- No live Stage 2 or Stage 4 pipeline defaults are modified by this harness.

## Pipeline wiring (Stage 2b, `pipeline/attack_refs.py`)

The production run applies the same context rules. Stage 2b calls
`find_attack_refs` right after the gazetteer match (`pipeline/orchestrator.py`),
on the bundled `gazetteer.json` of the ATT&CK release the run reads, with no
network and no LLM. A resolved id becomes a gazetteer-style entity (canonical
name, the gazetteer type, `mitre_id`, confidence 0.92) with the id's spans as
mentions; an id the gazetteer already holds is merged into that entity. No
relationship is created from a bare id. The stage report of 2b carries
`attack_refs` (found, created, merged, no_context, unknown_id, name_mismatch,
denied, index_unavailable, examples) only when an id was found in an ATT&CK context.

Differences from the harness:

- The harness reads a synthetic catalog with statuses. The gazetteer has none:
  a deprecated, revoked or ambiguous id resolves when the index holds it (G0088,
  S0222, G0099, S0333, S0444 are in it) and is `unknown_id` only when absent.
  Fixtures `id-09` to `id-11` therefore do not apply to the pipeline.
- A label followed by several ids gives context to the first id only: in
  `MITRE ATT&CK group G0007 and software S0002` the id S0002 has no context,
  because another ATT&CK code sits between the label and it.
- The label gap is counted from the end of the label to the start of the id
  (at most 40 characters). Only an ATT&CK-shaped code (`G`, `S`, `T` or `TA`
  followed by digits) between them refuses the label; a name such as `APT29`
  does not.
- A label and its id are in the same sentence.
- A name clash is read in the same table row, in the four words directly before
  `(ID)`, `[ID]`, `(ID: ID)` or the address of a Markdown link, or in the
  parentheses right after the id. It is a clash
  when no name found there belongs to the id. Only names of the same family (G or S) clash: `Cobalt Strike`
  (S0154) clashes with S0002, and `APT29` does not. A name that is also an
  ordinary word (`Ping`, `Play`; the forms of
  `docs/gazetteer-ordinary-words.md`) never clashes: a wrong `Play (G0007)` is
  read as G0007.
- Stage 4 writes no `mitre-attack` external reference on a group or a software
  (it writes one on TTPs only), so the bundle carries the id in the mention
  sentence (`x_ctiparsor_mentions`), not in `external_references`.

Limits: the resolution depends on the bundled release (an id newer than it is
`unknown_id`, and a deprecated id of that release is not told apart); a name
that is not in the gazetteer cannot clash; the mention cap (50 per entity) is
logged when it cuts.
