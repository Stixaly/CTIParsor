# The measurement that qualified Mistral 5 Nano (2026-12-29)

What [ADR-0159](../adr/0159-mistral-5-nano-is-the-qualified-llm-configuration.md) rests on. The runs were made while the model was a candidate, on 2026-12-28 and
2026-12-29, with the code of `1cae1991` and ATT&CK 19.2. No report failed in any of them.

## Settings

Those of [configuration.md](../configuration.md#qualified-for-10). They were frozen before the test split was read. Also on: CyNER, GLiNER, the
verification of the relationships and that of the techniques. The image ships without CyNER ([ADR-0099](../adr/0099-cyner-off-by-default.md)).

## AnnoCTR: ATT&CK techniques

| Split | Reports | Level | Right | Wrong | Missed | Precision | Recall | F1 |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Test, read once | 34 | parent technique | 232 | 94 | 100 | 0.712 | 0.699 | 0.705 |
| Test, read once | 34 | exact id | 162 | 216 | 170 | 0.429 | 0.488 | 0.456 |
| Dev | 16 | parent technique | 79 | 56 | 50 | 0.585 | 0.612 | 0.599 |
| Dev | 16 | exact id | 35 | 114 | 94 | 0.235 | 0.271 | 0.252 |

A report of the test split took 244 s on average.

## In-house set: the exported bundle

8 reports, figures on, against the annotation of 2026-11-07. Seed 13, then seed 14:

| Layer | Precision | Recall | F1 | Difference in F1 |
|---|---|---|---|---:|
| Indicators of compromise | 0.516, 0.516 | 0.727, 0.727 | 0.603, 0.603 | 0.000 |
| Techniques | 0.703, 0.684 | 0.755, 0.729 | 0.728, 0.706 | −0.022 |
| Threat actors | 0.287, 0.266 | 1.000, 0.913 | 0.447, 0.412 | −0.035 |
| Malware | 0.217, 0.215 | 0.894, 0.885 | 0.350, 0.347 | −0.003 |
| Tools | 0.722, 0.729 | 0.479, 0.429 | 0.576, 0.540 | −0.036 |
| Campaigns | 0.125, 0.091 | 0.167, 0.167 | 0.143, 0.118 | −0.025 |
| Relationships, kinds the annotation covers | 0.449, 0.458 | 0.301, 0.361 | 0.360, 0.403 | +0.043 |
| Relationships, all | 0.314, 0.337 | 0.300, 0.359 | 0.307, 0.348 | +0.041 |

Two runs give a first idea of the spread, not its bounds.

## What it does not show

- **A better model than the former one.** The code, the prompts and the settings changed too. The comparison is in the ADR.
- **What the image gives by default**: see the CyNER setting above (#1377).
- **The reading of figures alone**, and any hardware, server or quantisation other than the maintainer's.
- **The annotation is not neutral**: it was prepared with an AI and arbitrated by one person.

## Commands

The first two are those of the candidate, at `1cae1991`. The script now refuses `--candidate` for this model: it is
the qualified one.

```bash
python scripts/measure_default_provider.py --candidate mistral-5-nano          # the in-house set, before the ADR
python -m evaluation run --split test --name candidate-mistral-5-nano-test     # once
python scripts/measure_default_provider.py --dry-run                           # the next measurement, for a release
```
