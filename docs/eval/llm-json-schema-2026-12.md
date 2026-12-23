# The JSON schema of the model's answers, on and off (#955)

What `LLM_JSON_SCHEMA` changes: the form of the answers, the repairs they need, the score of the bundle and the speed.
The decision taken from it is in [ADR-0153](../adr/0153-json-schema-default.md).

## What was run

Four full runs of the 8 in-house reports (gold v2) on 2026-12-23, at commit `aa7ab4cc`: with and without the schema,
and each of the two again with a **neutral control**, one more blank line at the end of every prompt. The control asks
nothing new. What it moves is what any change of the request moves, and an effect of the schema has to exceed it.

Model `qwen4-35b-a3b` behind an OpenAI-compatible server on the local network, temperature 0, seed 13, one call at a
time, no vision. The runs with and without the schema were each made twice, and the two gave the same answers to the
byte (381 of 381 and 374 of 374): the differences below are not run-to-run noise.

```bash
LLM_JSON_SCHEMA=true  python -m evaluation.llm_schema_955 run --name <run> [--control]
python -m evaluation.llm_schema_955 report  <run> ...
python -m evaluation.llm_schema_955 repairs <run> ...
python -m evaluation inhouse-score --name <run> --from bundle
```

## The form of the answers

Answers valid against the schema of their call, before any repair:

| Step | With | With, control | Without | Without, control |
|---|--:|--:|--:|--:|
| Extraction, by chunk | 121 / 121 | 121 / 121 | 95 / 121 | 100 / 121 |
| Relationships of the whole document | 3 / 8 | 1 / 8 | 1 / 8 | 1 / 8 |
| Technique selection (3f) | 115 / 115 | 115 / 115 | 114 / 115 | 113 / 115 |
| Relationship verification (3d), never constrained | 129 / 137 | 133 / 139 | 126 / 130 | 119 / 128 |

- **Extraction is where the schema counts**: every answer is valid, against about four in five without it.
- **The document pass fails at the token limit, with or without the schema**: 5 to 7 answers of 8 are cut. The schema
  does not prevent that. Closed by the repair, they are all read with the schema; without it, 3 or 4 of the
  8 could not be read at all.
- **3d answers a list**, and `response_format` takes an object only: no schema is sent for it. Its server also returned
  an empty answer 0 to 5 times per run, in both arms. Those relationships are held for review, not lost.

## The repairs

Answers each repair path had to mend, over the 121 extraction, 8 document and 115 selection answers of a run:

| Repair | With | With, control | Without | Without, control |
|---|--:|--:|--:|--:|
| Extraction: a cut answer closed | 0 | 0 | 2 | 1 |
| Extraction: read, with a key, a shape or a value outside the schema | 0 | 0 | 24 | 20 |
| Document pass: a cut answer closed | 5 | 7 | 7 | 7 |
| Document pass: not readable | 0 | 0 | 3 | 4 |
| Selection: complete choices of a cut answer kept | 0 | 0 | 0 | 0 |

`_normalize_llm_json` is what makes the 24 and 20 usable. It also adds default values to nearly every answer, the
constrained ones included. No run needed `_try_extract_complete_items`, `_drop_invalid_entries` or `salvage_selection`.

## The score of the bundle

F1, with the true, false and missed counts of the relationships:

| | With | With, control | Without | Without, control |
|---|--:|--:|--:|--:|
| Relationships | 0.282 (108 / 339 / 212) | 0.271 (103 / 337 / 217) | 0.287 (106 / 312 / 214) | 0.265 (96 / 308 / 224) |
| Techniques | 0.719 | 0.724 | 0.735 | 0.723 |
| Malware | 0.370 | 0.368 | 0.364 | 0.368 |
| Threat actors | 0.423 | 0.438 | 0.408 | 0.423 |
| Tools | 0.545 | 0.541 | 0.561 | 0.566 |
| Observables | 0.562 | 0.562 | 0.562 | 0.562 |

| Change of F1 | Relationships | Techniques |
|---|--:|--:|
| Schema, on the normal prompts | −0.006 | −0.016 |
| Schema, on the control prompts | +0.006 | +0.001 |
| Blank line, with the schema | −0.011 | +0.005 |
| Blank line, without the schema | −0.022 | −0.012 |

**No effect of the schema on the relationships can be told apart.** A blank line moves the relationships more than the schema
does, and the schema's own effect changes sign from one pair of runs to the other. This is not proof of no effect: eight
reports annotated by one maintainer with AI assistance do not detect a small one. Tools are a little lower with the
schema in both pairs (−0.017 and −0.025), which is more than the blank line moves them (at most 0.005): 0 to 3
right ones fewer and 1 to 6 false ones more, on 119.

## Speed

| | With | With, control | Without | Without, control |
|---|--:|--:|--:|--:|
| Tokens per second | 74.6 | 77.0 | 78.5 | 79.3 |
| Tokens written | 464,240 | 474,017 | 483,313 | 482,050 |
| Seconds in the model, 8 reports | 6,221 | 6,156 | 6,153 | 6,080 |

The schema slows decoding by 3 to 5 % and the model writes 2 to 4 % less: the time per report is the same within about 1 %.
Two runs shared the server at a time, so these are comparisons between arms, not the speed of the server.

## What is not covered

- **Hosted providers (Anthropic, Mistral, Gemini) were not measured**, by a decision of the maintainer: no report leaves
  the installation for a measurement. Nor were Ollama and LM Studio.
- **AnnoCTR dev was not run.**
- The runs carry a defect of that day's `main`: an infrastructure doubled the malware, tool or actor of its name (#977,
  fixed since). It is in the four runs alike, and the scores above must not be compared with another version's.
