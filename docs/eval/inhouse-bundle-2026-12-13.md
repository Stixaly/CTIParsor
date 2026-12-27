# In-house reference re-measure, 2026-12-13: gold v2, run `inhouse-ref-20261213-qwen4`

The reference re-measurement of the exported bundle after two changes at once:
the in-house gold migrated to format v2 on 2026-12-13 (issue #933, PR #1088,
commit `739be178` on `main`), and the local vLLM server stopped serving the
ADR-0100 qualified model (issue #1022). The run recorded here,
`inhouse-ref-20261213-qwen4`, is the new baseline: 8 of 8 reports of the
in-house set, scored on the exported bundles against gold v2. The taxonomy of
its relation false positives, the analysis of its false negatives and the
improvement plan are in
[relation-fp-taxonomy-2026-12-13.md](relation-fp-taxonomy-2026-12-13.md).

**Result.** 8 of 8 reports ran and scored (`RUN_EXIT=0`, `SCORE_EXIT=0`, score
format `inhouse-score/3`, source `bundle`; `documents_failed`,
`documents_missing` and `documents_unscored` all empty). Relations score
`relations.stated` precision **0.2075**, recall **0.4000**, F1 **0.2732**
(tp 128, fp 489, fn 192 of 320 gold relations). `relations.with_enrichment` is
**identical, figure for figure**: no enrichment relation is annotated in the
current gold v2 — all 320 gold relations carry `assertion: "stated"` — so the
two metrics are equal by construction, not by coincidence. Every figure below
comes from the run directory cited under each table.

## Setup

| | |
|---|---|
| Branch / worktree | `vibe/issue-1022-relations-precision` at `d3744be4`, dedicated worktree `CTIParsor-wt-1022`; base commit `739be178` (`main`, PR #1088 merged) |
| Commits on top of the base | 3, evaluation tooling only — `git diff 739be178..d3744be4 --stat`: `evaluation/verifier_bench.py`, `scripts/relation_fp_breakdown.py`, `scripts/relation_fp_taxonomy.py`, 2 test files; no `pipeline/` change. `run.json` records no commit, as in November |
| Run | `inhouse-ref-20261213-qwen4`, 2026-12-13 20:35:10 → 22:53:51 UTC (`run-ref2.log`), `RUN_EXIT=0`; `inhouse-score --from bundle` then `SCORE_EXIT=0` |
| Score | format `inhouse-score/3`, 8/8 documents scored, none failed, missing or unscored |
| Gold | format v2: the 8 reports migrated on 2026-12-13 by `inhouse-migrate-v2` — 8 entries in `data/eval/inhouse/GOLDCHANGELOG.jsonl` (`migration v1 -> v2 : ...`), archive `data/eval/inhouse/.archive/20261213T200541`; per-document `guide_version` stays `"1"`; the gold sha256 in `score-bundle.json` equal the `sha256_après` of the journal |
| LLM | `LLM_PROVIDER=vllm`, `VLLM_BASE_URL=http://192.168.0.29:8000`, `VLLM_MODEL=qwen4-35b-a3b` (RadixArk/Qwen4-35B-A3B-NVFP4), `VLLM_ENABLE_THINKING=false`; `run.json` manifest: model `vLLM/qwen4-35b-a3b`, prompt fingerprint `272c6150c08be785` |
| Sampling | `LLM_TEMPERATURE=0`, `LLM_SEED=13`, `LLM_TIMEOUT=600` (`docs/configuration.md`) |
| Vision | `VISION_PROVIDER=vllm`: Stage 1f ran on 7 reports with backend `vllm/qwen4-35b-a3b` (`Vision backend ready` in `run-ref2.log`); the per-report `counts` record the figures found and `read: 0` (`docs/*.json`); intelsq1-day0-html has 1f `skipped` |
| ATT&CK | release 19.2, default track (`pipeline/data`), manifest sha256 `abeca3c2ddea9e34`, no modified files |
| Embedding | `all-MiniLM-L6-v2` loaded (no fallback), corpus `both`, method `rrf`, cache on (`run.json`) |
| Models | CyNER `PranavaKailash/CyNER-2.0-DeBERTa-v3-base`, GLiNER `urchade/gliner_large-v2.1` (`run.json`) |
| Commands | `python -m evaluation inhouse-run --name inhouse-ref-20261213-qwen4`, then `python -m evaluation inhouse-score --name inhouse-ref-20261213-qwen4 --from bundle`, then `inhouse-compare` against the rescored `qualified-vllm-inhouse-2` (below) |

**This configuration is NOT the qualified one.** The server at
`http://192.168.0.29:8000` no longer serves the ADR-0100 qualified model
`Inferact/Qwen3.8-27B-NVFP4`: the first attempt (run `inhouse-ref-20261213`,
2026-12-13 20:20 UTC) got HTTP 404 on every LLM call —
`The model 'Qwen3.8-27B-NVFP4' does not exist. Valid aliases: qwen4-35b-a3b.`
(`run-ref.log`) — and all 8 reports failed with a processing error. The run
above uses the valid alias `qwen4-35b-a3b`. The 1.0 qualified LLM
configuration of [ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md)
is therefore **not** what is measured here; this page is a reference
re-measure under an unqualified model, and the gate `default_provider_measured`
still needs its qualified configuration re-served.

Seconds per report (top-level `seconds` of each `docs/<doc>.json`):

| Report | seconds |
|---|--:|
| apt44-mandiant-2024 | 1975.6 |
| cert-polska-energy-2025 | 1047.5 |
| cert-ua | 403.2 |
| greyvibe-withsecure-2026 | 2648.9 |
| greyvibe-withsecure-web | 619.9 |
| industroyer2-eset-2022 | 520.5 |
| intelsq1-day0-html | 222.8 |
| shinyhunters-gcb-2026 | 578.3 |
| **total** | **8016.7** (≈ 2 h 13 min) |

Source: `data/eval/inhouse-runs/inhouse-ref-20261213-qwen4/docs/*.json`.

## The denominators

8 reports scored, none failed, missing or unscored. Each declares the 4
layers. The gold counts: 249 IoCs, 258 entities (23 threat actors, 104
malware, 119 tools, 12 campaigns), 320 relations, 36 negative cases, 15
observables. `gold_docs.layer_counts` records 282 technique annotations, of
which 229 are in the scored scope (tp 139 + fn 90) after the default track's
ATT&CK mapping. The gold was annotated by ChatGPT, reread by Claude and
arbitrated on 40 points by the maintainer (`data/eval/inhouse/manifest.json`):
AI-assisted, one maintainer, a pilot. Eight reports do not detect a small
difference between two configurations; they do measure a change of gold or of
model.

## Aggregate (micro)

| Layer | Gold | Found | TP | FP | FN | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| IoCs | 249 | 315 | 159 | 156 | 90 | 0.5048 | 0.6386 | 0.5638 |
| Entities: threat actors | 23 | 76 | 22 | 54 | 1 | 0.2895 | 0.9565 | 0.4444 |
| Entities: malware | 104 | 403 | 92 | 311 | 12 | 0.2283 | 0.8846 | 0.3629 |
| Entities: tools | 119 | 89 | 60 | 29 | 59 | 0.6742 | 0.5042 | 0.5769 |
| Entities: campaigns | 12 | 4 | 0 | 4 | 12 | 0.000 | 0.000 | 0.000 |
| Techniques | 229 | 180 | 139 | 41 | 90 | 0.7722 | 0.6070 | 0.6797 |
| Relations (stated) | 320 | 617 | 128 | 489 | 192 | 0.2075 | 0.4000 | 0.2732 |
| Relations (with enrichment) | 320 | 617 | 128 | 489 | 192 | 0.2075 | 0.4000 | 0.2732 |

Source: `data/eval/inhouse-runs/inhouse-ref-20261213-qwen4/score-bundle.json`
(`micro`; Gold = tp + fn, the scored denominator, as on the November page).

`relations.stated` and `relations.with_enrichment` are equal because the
current gold v2 annotates **no enrichment relation**: all 320 gold relations
carry `assertion: "stated"` (verified in `data/eval/inhouse/*/gold.json`). The
two metrics will diverge only when enrichments are annotated in the gold.

Negative cases: 9 of 36 violated (per report: apt44 0/7, cert-polska 1/7,
cert-ua 0/0, greyvibe-withsecure-2026 6/13, greyvibe-withsecure-web 2/3,
industroyer2 0/2, intelsq1 0/0, shinyhunters 0/4). Observables: 0 of 15
exported as an Indicator. Source: same file (`negatives`, `observables`,
`per_document`).

## Relations (stated) by type, micro

| relationship_type | TP | FP | FN | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|
| uses | 76 | 92 | 98 | 0.4524 | 0.4368 | 0.4444 |
| indicates | 41 | 173 | 20 | 0.1916 | 0.6721 | 0.2982 |
| related-to | 3 | 162 | 29 | 0.0182 | 0.0938 | 0.0305 |
| attributed-to | 0 | 0 | 13 | 0.000 | 0.000 | 0.000 |
| downloads | 0 | 0 | 11 | 0.000 | 0.000 | 0.000 |
| communicates-with | 3 | 10 | 8 | 0.2308 | 0.2727 | 0.2500 |
| drops | 1 | 0 | 7 | 1.000 | 0.1250 | 0.2222 |
| variant-of | 4 | 6 | 3 | 0.400 | 0.5714 | 0.4706 |
| targets | 0 | 43 | 1 | 0.000 | 0.000 | 0.000 |
| authored-by | 0 | 2 | 0 | 0.000 | 0.000 | 0.000 |
| exploits | 0 | 0 | 2 | 0.000 | 0.000 | 0.000 |
| located-at | 0 | 1 | 0 | 0.000 | 0.000 | 0.000 |

Macro over the 8 documents: precision 0.1846, recall 0.3390, F1 0.2278.
Source: `score-bundle.json` (`relations.stated.by_type`, `relations.stated.macro`).

## Per report (F1, with true positives over gold and false positives)

| Report | IoCs | Threat actors | Malware | Tools | Techniques | Relations (stated) |
|---|--:|--:|--:|--:|--:|--:|
| apt44-mandiant-2024 | 0.21 (5/8, FP 35) | 0.57 (10/11, FP 14) | 0.46 (60/66, FP 135) | 0.53 (10/22, FP 6) | 0.61 (25/53, FP 4) | 0.43 (60/121, FP 95) |
| cert-polska-energy-2025 | 0.60 (32/40, FP 35) | 0.80 (2/2, FP 1) | 0.25 (5/6, FP 29) | 0.79 (17/22, FP 4) | 0.78 (38/44, FP 16) | 0.29 (13/27, FP 50) |
| cert-ua | 0.70 (35/51, FP 14) | 0.29 (1/1, FP 5) | 0.54 (7/8, FP 11) | 0.50 (1/2, FP 1) | 0.46 (3/9, FP 1) | 0.42 (17/35, FP 29) |
| greyvibe-withsecure-2026 | 0.36 (27/67, FP 54) | 0.40 (5/5, FP 15) | 0.14 (7/9, FP 86) | 0.55 (15/32, FP 8) | 0.66 (31/55, FP 8) | 0.16 (15/71, FP 105) |
| greyvibe-withsecure-web | 0.50 (1/3, FP 0) | 0.40 (2/2, FP 6) | 0.25 (4/4, FP 24) | 0.50 (6/16, FP 2) | 0.60 (12/24, FP 4) | 0.30 (13/36, FP 38) |
| industroyer2-eset-2022 | 0.67 (13/18, FP 8) | 0.14 (1/1, FP 12) | 0.59 (8/8, FP 11) | 0.63 (5/8, FP 3) | 0.71 (10/16, FP 2) | 0.20 (9/15, FP 67) |
| intelsq1-day0-html | 0.82 (30/41, FP 2) | 0.00 (0/0, FP 0) | 0.25 (1/3, FP 4) | 0.17 (1/9, FP 2) | 0.76 (8/11, FP 2) | 0.00 (0/2, FP 41) |
| shinyhunters-gcb-2026 | 0.71 (16/21, FP 8) | 0.67 (1/1, FP 1) | 0.00 (0/0, FP 11) | 0.63 (5/8, FP 3) | 0.73 (12/17, FP 4) | 0.03 (1/13, FP 64) |

Source: `score-bundle.json` (`per_document`; relations = `relations.stated.strict`).
Campaigns are 0 everywhere (F1 0, 4 FP, 12 FN in total). A cell with a gold of
0 (`0/0`) has an F1 of 0 by convention: its false positives are what it
measures.

## Comparison with the previous qualified run, rescored on the same gold v2

`qualified-vllm-inhouse-2` (old code, `vLLM/Inferact/Qwen3.8-27B-NVFP4`, prompt
fingerprint `606528fb5beba5c6`) was rescored against gold v2
(`data/eval/inhouse-runs/qualified-vllm-inhouse-2/score-bundle.json`, format
`inhouse-score/3`, gold sha256 identical to the reference run's), then compared
with `inhouse-ref-20261213-qwen4` (`inhouse-compare`, log `compare-ref.log` at
the worktree root; `only_in_a` / `only_in_b` empty):

| Layer | P A → B | ΔP | R A → B | ΔR | F1 A → B | ΔF1 |
|---|---|---|---|---|---|---|
| relations.stated | 0.0573 → 0.2075 | +0.1502 | 0.4000 → 0.4000 | 0.0000 | 0.1002 → 0.2732 | +0.1730 |
| relations.with_enrichment | 0.0573 → 0.2075 | +0.1502 | 0.4000 → 0.4000 | 0.0000 | 0.1002 → 0.2732 | +0.1730 |
| iocs | 0.3897 → 0.5048 | +0.1151 | 0.6667 → 0.6386 | −0.0281 | 0.4919 → 0.5638 | +0.0719 |
| techniques | 0.6282 → 0.7722 | +0.1440 | 0.6419 → 0.6070 | −0.0349 | 0.6350 → 0.6797 | +0.0447 |
| entity:malware | 0.2207 → 0.2283 | +0.0076 | 0.9038 → 0.8846 | −0.0192 | 0.3547 → 0.3629 | +0.0082 |
| entity:threat_actor | 0.2639 → 0.2895 | +0.0256 | 0.8261 → 0.9565 | +0.1304 | 0.4000 → 0.4444 | +0.0444 |
| entity:tool | 0.6465 → 0.6742 | +0.0277 | 0.5378 → 0.5042 | −0.0336 | 0.5872 → 0.5769 | −0.0103 |
| entity:campaign | 0.0000 → 0.0000 | 0.0000 | 0.0000 → 0.0000 | 0.0000 | 0.0000 → 0.0000 | 0.0000 |

Run A raw counts (`qualified-vllm-inhouse-2/score-bundle.json`): relations.stated
tp 128 / fp 2107 / fn 192; iocs 166 / 260 / 83; techniques 147 / 87 / 82.
Source: `compare-ref.log` (micro deltas) and the two `score-bundle.json` files.

### Paired intervals (added on 2026-12-27, #1022)

The table above gives simple differences. These are the same differences with the 95 % interval of a paired
bootstrap: 2,000 draws of whole reports, the same draw on both sides. **Bold** means that the interval leaves
zero out.

| Layer | ΔP | ΔR | ΔF1 |
|---|---|---|---|
| relations.stated | **+0.150 [+0.043; +0.238]** | 0.000 [−0.046; +0.072] | **+0.173 [+0.057; +0.249]** |
| iocs | **+0.115 [+0.020; +0.153]** | −0.028 [−0.082; +0.005] | +0.072 [−0.001; +0.103] |
| techniques | **+0.144 [+0.096; +0.175]** | −0.035 [−0.096; +0.083] | +0.045 [−0.010; +0.120] |
| entity:malware | +0.008 [−0.010; +0.014] | −0.019 [−0.150; 0.000] | +0.008 [−0.023; +0.020] |
| entity:threat_actor | +0.026 [−0.038; +0.075] | **+0.130 [+0.048; +0.286]** | +0.044 [−0.042; +0.115] |
| entity:tool | +0.028 [−0.069; +0.090] | −0.034 [−0.098; +0.025] | −0.010 [−0.084; +0.036] |

Campaigns are 0 on both sides. So the F1 gain is shown for the relations only. For the IoCs and the
techniques, the precision rose, and the F1 gain is not shown. Eight reports are few: an interval drawn from
them is itself uncertain, and 18 intervals are read here without a correction for their number.

Then from this run to `main` at `14f155d8` (run `main-14f155d8`, same gold, same model, code of 2026-12-23),
and from version 1.1.0 (run `inhouse-rel-1.1.0-b60d6d07`) to the same `main`:

| Change | Layer | ΔP | ΔR | ΔF1 |
|---|---|---|---|---|
| 2026-12-13 → `14f155d8` | relations.stated | **+0.184 [+0.065; +0.300]** | −0.019 [−0.138; +0.085] | +0.113 [−0.003; +0.228] |
| 2026-12-13 → `14f155d8` | techniques | +0.026 [−0.017; +0.084] | +0.048 [−0.044; +0.152] | +0.040 [−0.004; +0.098] |
| 1.1.0 → `14f155d8` | relations.stated | **+0.169 [+0.059; +0.297]** | −0.069 [−0.148; +0.052] | +0.088 [−0.007; +0.215] |
| 1.1.0 → `14f155d8` | techniques | +0.008 [−0.029; +0.049] | +0.013 [−0.045; +0.064] | +0.011 [−0.019; +0.042] |

The precision of the relations rose. **The F1 gain is not shown**: both intervals hold zero, by little. Under
ADR-0060 these two F1 differences cannot be given as gains.

```bash
# the "bootstrap" key of the output; two runs of one draw each, so the noise of the model is not in the interval
python -m evaluation inhouse-compare \
  data/eval/inhouse-runs/qualified-vllm-inhouse-2-gold2-20261221/score-bundle.json \
  docs/eval/inhouse-bundle-2026-12-13-counts.json
```

The run `inhouse-ref-20261213-qwen4` is no longer kept. The file of counts holds the counts of the table
"Per report" above, which add up to the totals of this page.

**This delta is not attributable.** It mixes at least two changes between the
two runs: the code (the commits merged between the qualified run's code and
`739be178` — ADR-0101 on the `targets` product of 2026-11-14, ADR-0106 on the
ATT&CK reference edges of 2026-12-05, among others) **and** the model
(`qwen3.8` → `qwen4-35b-a3b`, different prompt fingerprint). It must never be
presented as a pure engine gain; it is a same-gold, different-pipeline-and-model
comparison (type 2 confounded with the model).

## Historical reference (descriptive only)

Quoted only as history: the 1.0 qualification measured the in-house set (8
gold reports, gold **v1**, code of the qualified candidate, `qwen3.8`, figures
read) at relations precision 0.057 / recall 0.400 / F1 0.100
(`docs/releases/1.0-qualification.md`, in-house table, Relations row), and the
November page measured the `fe0b0f3` candidate on gold v1 with figures off at
relations precision 0.063 / recall 0.428 / F1 0.110, tp 137 / fp 2041 /
fn 183 of 320 (`inhouse-bundle-2026-11.md`). Gold, model and code have all
changed since (gold v1 → v2 on 2026-12-13, `qwen3.8` → `qwen4-35b-a3b`,
`fe0b0f3` → `739be178`), so these figures are not comparable to the tables
above as engine progress.

## Reading

- **Relations remain the weakest layer**: 617 distinct triples found for 320
  in the gold, precision 0.2075, recall 0.4000. The 489 false positives and the
  192 false negatives are classified in
  [relation-fp-taxonomy-2026-12-13.md](relation-fp-taxonomy-2026-12-13.md).
- **The `targets` cross-product is gone from the bundle**: 43 `targets` false
  positives here against 1,379 on the November run (gold v1, `fe0b0f3`) —
  ADR-0101 (one actor per report) and ADR-0106 (reference edges opt-in) landed
  in between; the comparison above mixes those code changes with the model
  change, so no share is attributed to either.
- **IoCs**: recall 0.6386, precision 0.5048; per-report spread 0.21 to 0.82.
- **Techniques**: precision 0.7722, recall 0.6070 on the scored scope (229 of the
  282 gold annotations).
- **Entities**: threat actors and malware are found (recall 0.96 and 0.88) at
  low precision (0.29 and 0.23); tools are the best entity layer (F1 0.5769);
  campaigns are not found (F1 0).
- **Negative cases**: 9 of 36 violated on gold v2 (17 of 36 were violated on
  gold v1 in November — different gold, not an engine delta).

## Reproducing the figures

The run directory `data/eval/inhouse-runs/inhouse-ref-20261213-qwen4/`
(`run.json`, `docs/*.json`, `bundles/*.json`, `score-bundle.json`,
`taxonomy/`) and the in-house gold are git-ignored; this page holds only the
aggregates. The comparison log is `compare-ref.log` at the worktree root; the
run logs are `run-ref.log` (the failed 404 attempt) and `run-ref2.log` (the
scored run). The taxonomy outputs are produced by
`scripts/relation_fp_taxonomy.py` (see the companion page).
