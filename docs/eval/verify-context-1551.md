# The Stage 3d prompt with the context option off (#1551)

Date: 2026-12-26.

## Question

Since #670, the prompt that verifies relations carried a rule and a field about the
context of a claim, even with `hold_non_statement` off. The option is off by default,
so the prompt of every analysis had changed with no entry in the registry of bundle
changes. With the option off, the prompt is now again the one from before #670, byte
for byte (`tests/test_issue_1551.py` freezes it). This page measures what that changes.

## Method

- Tool: `python -m evaluation.verify3d_forms --variants temoin --batch-sizes 40`, the
  neutral variant only, on the code before and after the change, with the option off.
- 618 relations of five reports of the in-house set: 101 true ones, and 517 false ones
  made from them. The sample is the same for every run.
- Eight model seeds (`LLM_SEED`), each run on both sides, 18 calls per run.
- Model: Qwen4 35B on a local server, reasoning off.
- The reports over 18,000 characters were left out: on their long prompts this model
  gives answers that cannot be parsed.

## Result

| Seed | False stopped, before | False stopped, after | True kept, before | True kept, after | Unreadable answers, before / after |
|--:|--:|--:|--:|--:|--:|
| 13 | 349 | 358 | 89 | 62 | 0 / 0 |
| 962 | 385 | 351 | 55 | 77 | 2 / 0 |
| 7 | 356 | 349 | 78 | 93 | 0 / 0 |
| 1 | 415 | 360 | 44 | 87 | 4 / 1 |
| 2 | 372 | 364 | 76 | 84 | 1 / 0 |
| 3 | 356 | 346 | 84 | 84 | 0 / 0 |
| 4 | 370 | 373 | 82 | 62 | 3 / 1 |
| 5 | 361 | 360 | 87 | 85 | 0 / 0 |
| **Mean** | **370.5 / 517** | **357.6 / 517** | **74.4 / 101** | **79.3 / 101** | **10 / 2 in all, of 144** |

Mean difference by seed, after minus before: −12.9 false relations stopped (standard
error 7.5) and +4.9 true relations kept (standard error 8.0).

## Reading

- **No difference is shown.** Both means are within what the seed alone changes: the
  same code keeps between 44 and 89 true relations.
- The relations of an unreadable answer are not kept, true or false. The code before had
  more of them, which raises its false relations stopped and lowers its true ones kept.
  On the four seeds where neither side had one (13, 7, 3 and 5), the means are 355.5 and 353.3
  false relations stopped, 84.5 and 81.0 true ones kept.
- The change is made for the contract, an option that is off changes nothing, and not
  for a gain.

## Limits

One local model, five short reports, false relations made by rule and not taken from
real errors. The option turned on was not measured here.
