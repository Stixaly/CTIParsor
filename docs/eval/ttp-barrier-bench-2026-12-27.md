# What Stage 3f keeps and refuses, by kind of error (2026-12-27, #960)

Stage 3f judges the ATT&CK techniques. The bench of Stages 3b, 3d and 3e works on relationships, so 3f has its
own pairs, its own command and its own table. No setting changes with this page.

The first measure below used a model whose server no longer exists. The current figures are in
[the second measure](#second-measure-2026-12-28).

## The pairs

Each quote of the in-house gold gives a passage: the quote and 600 characters on each side, cut at a word. A
passage is judged in one call, with its true techniques and with false ones made by fixed rules, in an order
that says nothing of which is which.

- **near**: a technique of the same tactic, with the closest ATT&CK definition;
- **parent_or_sub**: the parent of the true technique, or its nearest sub-technique;
- **other_tactic**: a technique that shares no tactic with the true one;
- **elsewhere**: a technique that the report states, in another passage;
- **not_stated**: a technique that the annotators refused (negated, recommended or generic). It is judged **alone**, in a
  passage of its own, so its line cannot be compared with the others.

An id that ATT&CK revoked makes no pair: Stage 3 replaces it by the current one before 3f, and a test checks it.

8 reports give 170 passages. 98 quotes are not used, because less than 90 % of the quote is found in the text
in one piece. 22 techniques are not used, because they are not in ATT&CK Enterprise.

## Result

Model `qwen4-35b-a3b`, temperature 0, one draw. The interval is at 95 %, over whole reports. An answer that
could not be read is an error, and is left out of the shares.

**Select mode** (`select_ttps`, the default): 170 calls, 2.1 s for the median call.

| Pairs | Number | Kept | To review | Refused | Share kept |
|---|--:|--:|--:|--:|---|
| **true** | 468 | 321 | 41 | 106 | 0.686 [0.592; 0.790] |
| near | 166 | 11 | 2 | 153 | 0.066 [0.029; 0.115] |
| parent_or_sub | 109 | 10 | 5 | 94 | 0.092 [0.056; 0.164] |
| other_tactic | 169 | 4 | 4 | 161 | 0.024 [0.000; 0.048] |
| elsewhere | 148 | 6 | 1 | 141 | 0.041 [0.009; 0.102] |
| not_stated | 17 | 3 | 0 | 14 | 0.176 [0.000; 0.462] |

**Verify mode** (`verify_ttps`, the older check): 170 calls, 2.1 s for the median call.

| Pairs | Number | Kept | Refused | Error | Share kept |
|---|--:|--:|--:|--:|---|
| **true** | 468 | 394 | 64 | 10 | 0.860 [0.803; 0.919] |
| near | 166 | 13 | 147 | 6 | 0.081 [0.050; 0.117] |
| parent_or_sub | 109 | 61 | 43 | 5 | 0.587 [0.467; 0.714] |
| other_tactic | 169 | 5 | 158 | 6 | 0.031 [0.005; 0.058] |
| elsewhere | 148 | 10 | 132 | 6 | 0.070 [0.025; 0.147] |
| not_stated | 17 | 4 | 11 | 2 | 0.267 [0.133; 0.429] |

## What it says

- **False techniques are not the weak point of Stage 3f here.** Both modes stop more than 90 % of the
  near ones, and more of the ones from another tactic or from another passage.
- **The selector loses true techniques.** It refuses one true pair in four (106 of 468) and sends 41 to review.
  The verifier refuses 64.
- **The verifier does not choose the level.** It keeps 59 % of the parents and sub-techniques that the gold does
  not give; the selector keeps 9 %. This is expected: a passage that shows a sub-technique also shows its parent,
  and the verifier judges each claim alone.

## Some false pairs are not false

An AI assistant, not an analyst, read the 34 false pairs that the selector kept. This is no arbitration of the gold.

Of the 24 that are not a question of level, it would accept 15. Examples: a memory dump made with `comsvcs.dll`,
where the gold has other techniques for that command list; or the wipe of a boot record. These are techniques that
the passage does show and that the gold does not give there. The other 9 are errors or in doubt:
encryption for a disk filled with random data, or RDP hijacking for the creation of an account.

So the shares of the table are upper bounds. The pairs were left in: to take out only those that the model kept
would lower its error by construction. A reader must judge all of them, kept or refused, before any is excluded.

## Limits of the first measure

- The model is not the qualified one (`Qwen3.8-27B-NVFP4`), whose server no longer exists. The second measure uses the
  model that is a candidate to replace it (#944).
- One draw, eight reports, and a prompt shorter than in a run: no retrieved passage, no ATT&CK example, about
  six candidates instead of twenty. The shares are not those of a report.
- Passages overlap: the 468 true pairs are 169 techniques of a report. The intervals resample whole reports, so they allow for it.
- `not_stated` has 17 pairs: too few to conclude.
- The effect of 3f on the bundle is not measured here.

## Second measure (2026-12-28)

Model `mistral-5-nano`, temperature 0.6, thinking on, one draw, no error. The annotation is version 3: 13 reports, 291
passages. 92 quotes are not used because the text does not hold them in one piece, and 75 techniques because they are not
in ATT&CK Enterprise. The 14th file of the set, a scan, is not used. The intervals now draw events, so two reports of one
event are drawn together.

**Select mode**: 291 calls, 13.5 s for the median call.

| Pairs | Number | Kept | To review | Refused | Share kept |
|---|--:|--:|--:|--:|---|
| **true** | 1,064 | 822 | 15 | 227 | 0.773 [0.746; 0.808] |
| near | 297 | 9 | 1 | 287 | 0.030 [0.012; 0.047] |
| parent_or_sub | 195 | 24 | 1 | 170 | 0.123 [0.073; 0.187] |
| other_tactic | 301 | 3 | 0 | 298 | 0.010 [0.000; 0.017] |
| elsewhere | 265 | 12 | 0 | 253 | 0.045 [0.021; 0.092] |
| not_stated | 18 | 3 | 0 | 15 | 0.167 [0.000; 0.294] |

**Verify mode**: 291 calls, 14.1 s for the median call.

| Pairs | Number | Kept | Refused | Share kept |
|---|--:|--:|--:|---|
| **true** | 1,064 | 844 | 220 | 0.793 [0.756; 0.830] |
| near | 297 | 14 | 283 | 0.047 [0.018; 0.077] |
| parent_or_sub | 195 | 111 | 84 | 0.569 [0.494; 0.653] |
| other_tactic | 301 | 4 | 297 | 0.013 [0.005; 0.021] |
| elsewhere | 265 | 15 | 250 | 0.057 [0.023; 0.122] |
| not_stated | 18 | 3 | 15 | 0.167 [0.045; 0.333] |

The same model also ran on the previous annotation (8 reports, 181 passages, 508 true pairs; 80 quotes
are not found there, and 98 in the first measure). It kept 0.829 [0.792; 0.878] of the true pairs in select mode and 0.819 [0.781; 0.874] in verify mode.

- The findings of the first measure hold: false techniques are stopped, and what 3f costs is true ones, about one in
  five on version 3. Only the verifier keeps many parents and sub-techniques.
- The verifier keeps 0.793 of the true techniques and the selector 0.773. The interval of the difference was not computed.
- **Do not read the two measures as a comparison of two models.** The model, the temperature, the annotation and the
  number of passages all differ.
- Nobody read the false pairs of this measure one by one, so their shares are upper bounds, as above. It is
  one draw, with the same short prompt, and `not_stated` still has too few pairs to conclude.

## Command

```bash
python -m evaluation.ttp_barrier_bench --out docs/eval/ttp-barrier-bench-2026-12-27.json --pairs /tmp/pairs.jsonl
python -m evaluation.ttp_barrier_bench --dry-run --out /tmp/pairs-count.json     # builds the pairs, calls no model
```

`--pairs` writes the passages, for a reader. That file holds the text of the reports: it stays local. The counts
are in `ttp-barrier-bench-2026-12-27.json` and `ttp-barrier-bench-2026-12-28.json`. The command needs the in-house gold and its reports, which are not in
the repository; `tests/test_ttp_barrier_bench_960.py` runs the same code on a made-up report with a simulated model.
