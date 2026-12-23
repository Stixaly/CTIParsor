# Generic `related-to` relationships, by origin (#1153)

What [ADR-0146](../adr/0146-retain-llm-related-to.md) changes, computed on recorded results.

**This is not a new run.** The bundles and the mapping ledger of `inhouse-rel-1.1.0-b60d6d07` (version 1.1, 8 reports,
gold v2) are read again, and the score is computed with and without the relationships the rule holds. The language model
was not called. Eight reports annotated by one maintainer with AI assistance do not detect a small difference.

```bash
python -m evaluation.relation_origin_1153 --run-dir data/eval/inhouse-runs/inhouse-rel-1.1.0-b60d6d07
```

## Where they come from

| Origin | Right | Wrong |
|---|--:|--:|
| `asked`: the model answered `related-to` | 7 | 68 |
| `not_suggested`: a verb STIX does not list for the two types | 2 | 125 |
| `unknown_verb`: a verb STIX does not have | 0 | 0 |
| **Held by the rule** | **9** | **193** |
| No row: written by another step of Stage 4 | 0 | 1 |

The verbs behind `not_suggested`: `delivers` 30, `uses` 29, `characterizes` 15, `drops` 6, `hosts` 6,
`communicates-with` 6, and 35 others. The most frequent pair is a malware that `delivers` a malware (23 times), a pair
for which STIX has `downloads` and `drops`.

## Effect on the score

| Relationships | Right | Wrong | Missed | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|
| Shipped by 1.1 | 144 | 503 | 176 | 0.223 | 0.450 | 0.298 |
| Without the held ones | 135 | 310 | 185 | 0.303 | 0.422 | 0.353 |

## Held per report

| Report | Relationships | Held |
|---|--:|--:|
| apt44-mandiant-2024 | 197 | 49 |
| cert-polska-energy-2025 | 65 | 10 |
| cert-ua | 52 | 24 |
| greyvibe-withsecure-2026 | 114 | 32 |
| greyvibe-withsecure-web | 54 | 17 |
| industroyer2-eset-2022 | 67 | 20 |
| intelsq1-day0-html | 40 | 30 |
| shinyhunters-gcb-2026 | 58 | 20 |

## The nine right ones it holds

| Report | Relationship | Origin |
|---|---|---|
| apt44-mandiant-2024 | FREETOW, METASPLOIT | `asked` |
| apt44-mandiant-2024 | TANKTRAP, NEARMISS | `asked` |
| apt44-mandiant-2024 | TANKTRAP, SDELETE | `asked` |
| apt44-mandiant-2024 | TANKTRAP, PARTYTICKET | `asked` |
| apt44-mandiant-2024 | TANKTRAP, CADDYWIPER | `asked` |
| apt44-mandiant-2024 | PIVOTNACCI, REGEORG | `not_suggested` (`based-on`) |
| greyvibe-withsecure-web | UAC-0098, TrickBot | `asked` |
| greyvibe-withsecure-web | LegionRelay, XMRig | `not_suggested` (`delivers`) |
| industroyer2-eset-2022 | CaddyWiper, Industroyer2 | `asked` |

They are in Review with their quote; one click ships each.

## Not measured

- A full run with a language model before and after. The model's answers do not change with this rule, but the
  long-distance step, off by default, would ask other questions.
- The time an analyst spends on these cards.
