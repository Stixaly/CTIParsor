# The measurement of 1.2.0 (2026-12-30)

What the notes of the release 1.2.0 rest on. Two runs of the in-house set with the qualified configuration
([ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md)), figures read, seeds 13 and 14, ATT&CK 19.2, on commit
`75914cf3` of the release branch. The commits added after it bring notes, evaluation tools, the optional vLLM settings of
#1436, which are not set by default, and one change of what is exported, #1835 (see the limits). No report failed, and Stage 5 validated the 14 bundles of each run.

Each cell is precision / recall / F1, scored from the exported bundle.

## The 8 reports measured for 1.1.0

The three columns are scored against the same annotation, with the same code. The 1.1.0 run is the one its notes
published; its figures differ from those notes, for the techniques most of all, because the annotation has changed since.

| Layer | In the annotation | 1.1.0 | 1.2.0, seed 13 | 1.2.0, seed 14 |
|---|--:|---|---|---|
| Indicators of compromise | 249 | 0.502 / 0.639 / 0.562 | 0.516 / 0.727 / 0.603 | 0.516 / 0.727 / 0.603 |
| ATT&CK techniques | 305 | 0.914 / 0.557 / 0.692 | 0.861 / 0.630 / 0.727 | 0.837 / 0.672 / 0.745 |
| Threat actors | 23 | 0.263 / 0.913 / 0.408 | 0.287 / 1.000 / 0.447 | 0.266 / 0.913 / 0.412 |
| Malware | 104 | 0.230 / 0.904 / 0.367 | 0.218 / 0.894 / 0.350 | 0.212 / 0.865 / 0.341 |
| Tools | 119 | 0.686 / 0.496 / 0.576 | 0.728 / 0.496 / 0.590 | 0.716 / 0.445 / 0.549 |
| Campaigns | 12 | 0.000 / 0.000 / 0.000 | 0.111 / 0.167 / 0.133 | 0.091 / 0.167 / 0.118 |
| Stated relationships | 345 | 0.229 / 0.429 / 0.298 | 0.377 / 0.336 / 0.355 | 0.368 / 0.362 / 0.365 |
| Those of the kinds the annotation covers | 344 | 0.256 / 0.430 / 0.321 | 0.518 / 0.337 / 0.408 | 0.500 / 0.363 / 0.421 |

Of the 34 claims the annotation says must not come out, 1.1.0 lets 8 through, 1.2.0 lets 6 and 9 through.

- **Better:** more indicators and more techniques are found; there are less than half as many false relationships (499, then
  192 and 215).
- **Worse:** 148 right relationships were found, then 116 and 125. Techniques lose precision (16 false, then 31 and 40).
- **The model changed too.** 1.1.0 ran Qwen4 35B-A3B at temperature 0 without figures. These runs do not say what comes from
  the code and what comes from the model.

Stated relationships, right / false / missed, per report:

| Report | 1.1.0 | Seed 13 | Seed 14 |
|---|---|---|---|
| `apt44-mandiant-2024` | 74 / 123 / 50 | 55 / 89 / 69 | 66 / 86 / 58 |
| `cert-polska-energy-2025` | 13 / 52 / 15 | 8 / 16 / 20 | 8 / 47 / 20 |
| `cert-ua` | 18 / 34 / 26 | 25 / 3 / 19 | 23 / 6 / 21 |
| `greyvibe-withsecure-2026` | 17 / 97 / 62 | 13 / 39 / 66 | 11 / 25 / 68 |
| `greyvibe-withsecure-web` | 14 / 40 / 22 | 9 / 25 / 27 | 9 / 31 / 27 |
| `industroyer2-eset-2022` | 10 / 57 / 6 | 5 / 12 / 11 | 7 / 13 / 9 |
| `intelsq1-day0-html` | 1 / 39 / 4 | 0 / 5 / 5 | 0 / 4 / 5 |
| `shinyhunters-gcb-2026` | 1 / 57 / 12 | 1 / 3 / 12 | 1 / 3 / 12 |

The two GREYVIBE files are one report in two forms, so these 8 files are not 8 independent observations.

## All 14 files

The set has six more files since version 3 ([inhouse-set.md](inhouse-set.md)). 1.1.0 was not run on them.

| Layer | Seed 13 | Seed 14 |
|---|---|---|
| Indicators of compromise | 0.581 / 0.812 / 0.677 | 0.581 / 0.812 / 0.677 |
| ATT&CK techniques | 0.814 / 0.625 / 0.707 | 0.799 / 0.651 / 0.717 |
| Threat actors | 0.342 / 0.780 / 0.476 | 0.302 / 0.700 / 0.422 |
| Malware | 0.199 / 0.898 / 0.326 | 0.194 / 0.870 / 0.317 |
| Tools | 0.727 / 0.481 / 0.579 | 0.716 / 0.436 / 0.542 |
| Campaigns | 0.081 / 0.214 / 0.118 | 0.079 / 0.214 / 0.115 |
| Stated relationships | 0.322 / 0.325 / 0.324 | 0.324 / 0.350 / 0.337 |
| Those of the kinds the annotation covers | 0.464 / 0.326 / 0.383 | 0.449 / 0.351 / 0.394 |

## Limits

- **This is not the published image.** The runs used a development environment: CyNER and the English spaCy model on, which the
  images ship without, `transformers` 5.16.1 and `gliner` 0.2.29 where the images have 5.27.1 and 0.2.24, and no
  `google-re2`.
- **AnnoCTR was not read again.** Its test split was read once for this model, on 2026-12-29
  ([mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md)), and a second reading would spend it for nothing.
- **The annotation was prepared with an AI** and arbitrated by one person.
- Two runs give a first idea of the spread, not its bounds.
- **The check of relationships changed after these runs** (#1835), and the whole set was not run again. The effect of that
  change on this check alone is in [relation-checks-960.md](relation-checks-960.md#after-the-correction-of-1835).

## Commands

```bash
LLM_SEED=13 python -m evaluation inhouse-run --name inhouse-rel-1.2.0-75914cf3-s13      # then 14
python -m evaluation inhouse-score --name inhouse-rel-1.2.0-75914cf3-s13 --from bundle
```
