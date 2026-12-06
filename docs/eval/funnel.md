# The funnel: losses and noise per stage (ADR-0109, issue #967)

Which stage lost an element, and which stage let a wrong one through — for every
layer, not only techniques. Two commands, both reading the journals the pipeline
already writes (the stage report, ADR-0059, and the mapping ledger, ADR-0061 —
both stored in every run record):

```bash
# a run on an AnnoCTR split -> runs/<name>/funnel.json, tables printed
python -m evaluation funnel --name sel-dev

# a run on the in-house set (IoCs, entities, techniques, relations)
python -m evaluation inhouse-run --name inhouse-2026-11
python -m evaluation funnel --inhouse inhouse-2026-11

# also write the tables as Markdown, to publish under docs/eval/
python -m evaluation funnel --name sel-dev --markdown docs/eval/funnel-sel-dev.md

# what a change moved, line by line -> data/eval/compare/funnel__A__vs__B.json
python -m evaluation funnel-compare --a sel-dev --b sel-dev-v2     # names, or funnel.json paths
```

## The two tables, per layer

Layers: `entities`, `iocs`, `techniques`, `relations`. AnnoCTR scores techniques
and entities only; the in-house set adds IoCs and relations.

- **pertes** — a gold element absent from the run's output, with the last stage
  where it existed (`last_stage`), a stable `cause`, the free-text `reason`, and
  the element's `trace` (proposed by 2b/3/..., held by 3d, kept by 3f, dropped by 4
  with the ledger's reason, ...).
- **bruit** — a run element absent from the gold, with the stage and source that
  introduced it (`introduced_by`, `source`) and the barriers it passed
  (`barriers`).

The `cause` of a perte is one of:

| cause | meaning |
|---|---|
| `jamais_proposé` | no stage ever proposed it (techniques: no 2c candidate) |
| `filtré_2` | the Stage 2 regex pass refused the value (reason named, value in `discarded_ioc_examples`) |
| `filtré_3b` | Stage 3b's hallucination filter dropped it (`dropped_by_3b`) |
| `non_vérifié_3d` | Stage 3d held the relation for review (its reason) |
| `non_retenu_3f` | a 2c candidate 3f did not select (review reason when it was held) |
| `retiré_adr0091` | the mapping dropped it as `ambiguous_name` (ADR-0091) |
| `perdu_au_mappage` | Stage 4 dropped it, ledger reason named (denied, outranked_type, no_iso_country, ...) |
| `écart_de_normalisation` | it exists under another spelling — the predicted form is in `reason` |
| `hors_taxonomie` | the gold id is out of the ATT&CK mapping |

Matching follows the scores: techniques at parent level through the run's ATT&CK
release; entities by normalised forms (label or alias); IoCs by (type, refanged
value); relations by the normalised triple.

## Output formats

- `funnel.json` beside the run: `format: funnel/1`, `layers.<layer>.pertes[]` /
  `.bruit[]`, `volumes` (per-stage volumes summed over the documents),
  `removal_audit`, `per_document`. A gold mapped with another ATT&CK release is
  written to `funnel-attack-<release>.json`, as `score` and `ttp-errors` do.
- `--markdown`: the same tables as Markdown, ready for `docs/eval/`.
- `funnel-compare`: `format: funnel-compare/1`, per layer and table the rows
  `only_a`, `only_b` and `changed` (the fields that moved: stage, cause, reason,
  source, barriers).

## The invariant: no removal without a reason

`pipeline.funnel.audit_removals(stages, ledger)` names every removal in the stage
report or the ledger that carries no reason. `funnel` prints them under
"RETRAITS SANS RAISON ENREGISTRÉE", and `tests/test_funnel.py` fails on any — the
issue's "no stage removes an element without a recorded reason".

## Without a gold: volumes per stage, on any report

`GET /api/jobs/{id}/funnel` returns one row per stage (status, `out`, `removed`
by reason) computed from the stored stage report and ledger; the Review page shows
it in the `StageVolumes` panel, under the stage refusals. A brutal gap between two
versions of the code is a regression signal — compare the `volumes` block of two
`funnel.json` too.

## Usage

A PR labelled `needs-eval` that touches extraction attaches the before/after
`funnel-compare` (see .github/PULL_REQUEST_TEMPLATE.md). The first pertes/bruit
table of the current release is published under `docs/eval/` via `--markdown`.

Out of scope here: correcting what the tables reveal — each dominant cause is its
own ticket (#935, #936, #958).
