# Passage size, answer ceiling and parallel calls, on AnnoCTR dev (#1435)

[llm-inference-live-2026-12.md](llm-inference-live-2026-12.md) ran the comparison tool on three synthetic texts. This
page is a run on real annotated reports: the 16 of the AnnoCTR **dev** split, on 2026-12-27.

**No default changes.** Larger passages look better and faster in the extraction alone. The whole pipeline does not
confirm the gain in quality ([below](#the-whole-pipeline-with-passages-of-6000-characters)), so passages stay at 3,000
characters.

## What ran

- **What is measured:** the Stage 3 extraction alone. Stage 2 does not run, so nothing it finds is in the figures or
  in the prompt. The techniques are those the extraction proposes, before the selection of Stage 3f. The scores are
  not those of a bundle.
- **What is scored:** malware, threat actors, tools and techniques (exact id), summed over the documents.
  Relationships are not: AnnoCTR does not annotate them.
- **Baseline:** passages of 3,000 characters (5,000 for the one report longer than 60,000), an answer ceiling of
  8,192 tokens, one call at a time, temperature 0, a fixed seed. It ran three times, each variant once, with one
  factor changed at a time.
- **Model:** `qwen4-35b-a3b` on a local server that answers in the OpenAI form. The server reports neither its
  quantization nor its hardware. It is not the qualified configuration of
  [ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md), whose server did not answer.
- **Other settings:** `LLM_JSON_SCHEMA=true`, `VLLM_ENABLE_THINKING=false`, `COREF_RESOLUTION=off`.

192 readings of a report were planned: all were scored, with no retry, no time-out and no unreadable answer.

## Quality

The interval is a paired bootstrap over the 16 reports (4,000 draws, 95 %).

| Variant | Precision | Recall | F1 | F1 against the baseline |
|---|--:|--:|--:|--:|
| **Baseline** | 0.318 | 0.497 | 0.388 | |
| Ceiling of 1,024 tokens | 0.331 | 0.447 | 0.380 | −0.008 [−0.028; +0.014] |
| Ceiling of 2,048 or 4,096 tokens | 0.318 | 0.497 | 0.388 | 0, the same score on each report |
| Passages of 1,500 characters | 0.303 | 0.528 | 0.385 | −0.004 [−0.034; +0.026] |
| Passages of 6,000 characters | 0.353 | 0.492 | 0.411 | +0.023 [−0.003; +0.047] |
| Passages of 12,000 characters | 0.361 | 0.457 | 0.404 | +0.015 [−0.020; +0.048] |
| 2, 4 or 8 calls at a time | 0.318 | 0.497 | 0.388 | 0, the same score on each report |

## Time and tokens

Seconds are for the extraction of one report, not for one call. The tokens are for one reading of the 16 reports.

| Variant | Median | p95 | Total time against the baseline | Tokens read | Tokens written | Reports with a cut answer |
|---|--:|--:|--:|--:|--:|--:|
| **Baseline** | 43.5 | 157.7 | | 514,178 | 98,935 | 0 |
| Ceiling of 1,024 | 29.1 | 146.5 | −33 % [−44; −22] | 514,178 | 59,137 | 15 of 16 |
| Ceiling of 2,048 | 36.8 | 157.9 | −9 % [−16; −4] | 514,178 | 87,523 | 8 of 16 |
| Ceiling of 4,096 | 43.5 | 158.7 | 0 % | 514,178 | 98,935 | 0 |
| Passages of 1,500 | 64.3 | 365.2 | +58 % [+36; +84] | 1,012,392 | 142,944 | 0 |
| Passages of 6,000 | 26.9 | 147.3 | −29 % [−35; −21] | 412,419 | 68,988 | 0 |
| Passages of 12,000 | 25.0 | 112.7 | −42 % [−49; −36] | 321,298 | 57,611 | 0 |
| 2 calls at a time | 37.7 | 136.3 | −17 % [−19; −15] | 514,178 | 98,935 | 0 |
| 4 calls at a time | 37.7 | 122.7 | −25 % [−28; −21] | 514,178 | 98,935 | 0 |
| 8 calls at a time | 37.7 | 122.4 | −25 % [−28; −22] | 514,178 | 98,935 | 0 |

The first call after the model loads took 15.8 s. It is made before the comparison and kept out of the table. After
it, the three readings of the baseline took 990, 993 and 994 s: the second and the third gained nothing from the first.

## What it tells

- **The server gives the same scores each time.** The three readings of the baseline have the same score and the same
  number of tokens on every report. A difference between two rows therefore comes from the setting. The interval says
  something else: whether other reports would show it too.
- **Larger passages raise precision and cut the time.** At 6,000 characters, precision gains 0.034 [+0.009; +0.063],
  recall does not move (−0.005 [−0.042; +0.040]) and the extraction takes 29 % less time. The interval of the F1 still
  holds zero. At 12,000, precision gains 0.043 [+0.009; +0.075] but recall drops by 0.040 [−0.086; 0.000].
- **Smaller passages cost more and prove nothing:** twice the tokens read, 58 % more time, no clear change in F1.
- **A low ceiling cuts true entities.** At 1,024 tokens, 15 reports out of 16 have a cut answer and recall loses 0.050
  [−0.084; −0.016]. At 2,048, 8 reports have one, and no scored entity is lost here. What was cut there, such as
  relationships, is not scored, so this does not make 2,048 a safe value.
- **Parallel calls change the time only**, and this server gains nothing past 4.

## What it does not tell

- **Whether to change the passage size.** It is not a setting today: `chunk_size_for` (`pipeline/orchestrator.py`) picks
  it, and `CHUNK_MAX_CHARS` has no effect on a run. Relationships are not scored here, and a passage of 6,000
  characters may lose some. The other stages also catch part of what the extraction misses. The run of the
  whole pipeline is in the next section.
- **How another model or server behaves**, the qualified one first.
- **Memory, time per call and time to the first token:** the server does not report them, or the tool does not.
- Combined settings: one factor changed at a time.

Several variants were compared on the same 16 reports, with no correction for it. The best of them is flattered by
the choice, which is one more reason to confirm it elsewhere. Other work ran on the computer that sent the requests;
the model runs on another machine.

## The whole pipeline with passages of 6,000 characters

The same model and server, every stage of an evaluation run, 4 calls at a time, on 2026-12-27 and 28. The only
difference between the two runs is the passage size. Two sets of reports:

- **AnnoCTR dev, 14 reports of 16.** The run at 6,000 characters was stopped in the 15th report, the longest: the server
  was changing its model. Both sizes are compared on the 14 reports that both finished. The interval is a paired
  bootstrap over those reports (4,000 draws, 95 %).
- **The 8 in-house reports**, scored on the bundle. They have relationships. The run at 3,000 characters was made twice
  and gave the same scores. This set is a check, not a set to choose a setting on
  ([ADR-0060](../adr/0060-evaluation-protocol.md)).

| AnnoCTR dev, F1 | 3,000 | 6,000 | Difference |
|---|--:|--:|--:|
| Techniques | 0.540 | 0.536 | −0.005 [−0.058; +0.062] |
| Malware | 0.333 | 0.333 | 0 |
| Threat actors | 0.538 | 0.538 | 0 |
| Tools | 0.488 | 0.500 | +0.012 [−0.043; +0.102] |
| Identities | 0.418 | 0.413 | −0.005 [−0.043; +0.021] |
| Locations | 0.481 | 0.447 | −0.034 [−0.097; 0.000] |

| In-house reports, F1 | 3,000 | 6,000 | Difference |
|---|--:|--:|--:|
| Relationships | 0.369 | 0.377 | +0.008 |
| Techniques | 0.729 | 0.708 | −0.020 |
| Malware | 0.367 | 0.360 | −0.007 |
| Tools | 0.549 | 0.482 | −0.067 |
| Threat actors | 0.427 | 0.427 | 0 |

- **The gain in precision of the extraction does not reach the result.** No F1 of the dev split moves beyond what the
  choice of reports explains. In-house, relationships win 0.008 (fewer false ones, 183 against 223, and fewer true ones,
  117 against 123), while tools and techniques lose more.
- **The time gain is smaller:** 19 % on the 14 dev reports, 14 % on the in-house reports, against 29 % for the
  extraction alone. The other stages take the same time.
- **Longer answers are cut.** On the dev split, 3 answers reached the ceiling of 8,192 tokens at 6,000 characters, and
  none at 3,000. As many answers of the relationship check could not be read, against none.

The passages stay at 3,000 characters: 14 to 19 % of time does not pay for cut answers with no gain in quality.

**Not run:** 12,000 characters on the whole pipeline, another server, another quantization, and the full report in one
call. The memory of the server and the time to the first token are not reported by it.

## To run it again

`scripts/compare_llm_inference.py` takes a matrix and a corpus
([llm-inference-comparison.md](llm-inference-comparison.md)). AnnoCTR is not in the repository, so its texts are not
either.

```bash
python scripts/compare_llm_inference.py --matrix matrix.json --corpus corpus.json \
    --out-dir data/eval/llm-bench/dev --max-passes 400 --max-total-tokens 20000000 --max-wall-seconds 28800
```
