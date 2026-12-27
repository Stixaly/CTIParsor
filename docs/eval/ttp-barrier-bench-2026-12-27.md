# What Stage 3f keeps and refuses, by kind of error (2026-12-27, #960)

Stage 3f judges the ATT&CK techniques. The bench of Stages 3b, 3d and 3e works on relationships, so 3f has its
own pairs, its own command and its own table. This page is a first measurement. No setting changes with it.

## The pairs

Each quote of the in-house gold gives a passage: the quote and 600 characters on each side, cut at a word. A
passage is judged in one call, with its true techniques and with false ones made by fixed rules, in an order
that says nothing of which is which.

- **near**: a technique of the same tactic, with the closest ATT&CK definition;
- **parent_or_sub**: the parent of the true technique, or its nearest sub-technique;
- **other_tactic**: a technique that shares no tactic with the true one;
- **revoked**: the old id that ATT&CK replaced by the true technique;
- **elsewhere**: a technique that the report states, in another passage;
- **not_stated**: a technique that the annotators refused for this passage (negated, recommended or generic).

8 reports give 170 passages. 98 quotes are not used, because less than 90 % of the quote is found in the text
in one piece. 22 techniques are not used, because they are not in ATT&CK Enterprise.

## Result

Model `qwen4-35b-a3b`, temperature 0, one draw. The interval is at 95 %, over whole reports. An answer that
could not be read is an error, and is left out of the shares.

**Select mode** (`select_ttps`, the default): 170 calls, 2.0 s for the median call.

| Pairs | Number | Kept | To review | Refused | Share kept |
|---|--:|--:|--:|--:|---|
| **true** | 459 | 301 | 41 | 117 | 0.656 [0.486; 0.791] |
| near | 166 | 14 | 1 | 151 | 0.084 [0.050; 0.126] |
| parent_or_sub | 109 | 12 | 5 | 92 | 0.110 [0.074; 0.135] |
| other_tactic | 169 | 5 | 0 | 164 | 0.030 [0.007; 0.050] |
| revoked | 31 | 0 | 0 | 31 | 0 of 31 |
| elsewhere | 143 | 5 | 0 | 138 | 0.035 [0.011; 0.060] |
| not_stated | 17 | 3 | 0 | 14 | 0.176 [0.000; 0.462] |

**Verify mode** (`verify_ttps`, the older check): 170 calls, 2.1 s for the median call.

| Pairs | Number | Kept | Refused | Error | Share kept |
|---|--:|--:|--:|--:|---|
| **true** | 459 | 392 | 51 | 16 | 0.885 [0.829; 0.936] |
| near | 166 | 15 | 145 | 6 | 0.094 [0.044; 0.140] |
| parent_or_sub | 109 | 64 | 41 | 4 | 0.610 [0.500; 0.744] |
| other_tactic | 169 | 5 | 158 | 6 | 0.031 [0.007; 0.051] |
| revoked | 31 | 0 | 27 | 4 | 0 of 27 |
| elsewhere | 143 | 7 | 130 | 6 | 0.051 [0.018; 0.084] |
| not_stated | 17 | 6 | 11 | 0 | 0.353 [0.067; 0.615] |

## What it says

- **False techniques are not the weak point of Stage 3f here.** Both modes stop more than 90 % of the
  near ones, and more of the ones from another tactic or from another passage.
- **The selector loses true techniques.** It refuses one true pair in four (117 of 459) and sends 41 to review.
  The verifier refuses 51.
- **The verifier does not choose the level.** It keeps 61 % of the parents and sub-techniques that the gold does
  not give; the selector keeps 11 %. This is expected: a passage that shows a sub-technique also shows its parent,
  and the verifier judges each claim alone.

## Some false pairs are not false

An AI assistant, not an analyst, read the 39 false pairs that the selector kept. This is no arbitration of the gold.

Of the 27 that are not a question of level, it would accept 17. Examples: a memory dump made with `comsvcs.dll`,
where the gold has other techniques for that command list; or the wipe of a boot record. These are techniques that
the passage does show and that the gold does not give there. The other 10 are errors: a name of a language that is
not in the text, or RDP hijacking for the creation of an account.

So the shares of the table are upper bounds. The pairs were left in: to take out only those that the model kept
would lower its error by construction. A reader must judge all of them, kept or refused, before any is excluded.

## Limits

- The model is not the qualified one (`Qwen3.8-27B-NVFP4`), whose server did not answer. The table must be run again there.
- One draw, eight reports, and a prompt shorter than in a run: no retrieved passage, no ATT&CK example, about
  seven candidates instead of twenty. The shares are not those of a report.
- Passages overlap: the 459 true pairs are 160 techniques of a report. The intervals resample whole reports, so they allow for it.
- `not_stated` has 17 pairs: too few to conclude.
- The effect of 3f on the bundle is not measured here.

## Command

```bash
python -m evaluation.ttp_barrier_bench --out docs/eval/ttp-barrier-bench-2026-12-27.json --pairs /tmp/pairs.jsonl
python -m evaluation.ttp_barrier_bench --dry-run --out /tmp/pairs-count.json     # builds the pairs, calls no model
```

`--pairs` writes the passages, for a reader. That file holds the text of the reports: it stays local. The counts
are in `ttp-barrier-bench-2026-12-27.json`. The command needs the in-house gold and its reports, which are not in
the repository; `tests/test_ttp_barrier_bench_960.py` runs the same code on a made-up report with a simulated model.
