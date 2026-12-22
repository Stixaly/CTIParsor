# ATT&CK retrieval encoder, December 2026: MiniLM, ATTACK-BERT and SecureBERT 2.0

**Result.** Neither candidate meets the criteria fixed before the run, so
`all-MiniLM-L6-v2` stays. In the shipped fusion with BM25, ATTACK-BERT finds as
many techniques as MiniLM (+0.28 points, interval across 0) and SecureBERT 2.0
finds fewer (−1.93, interval across 0). On its own, without BM25, SecureBERT 2.0
is clearly worse (−7.98 [−10.75, −5.08]). No default changes and no code was
written, so there is no ADR.

## Question

Stage 3f lets the LLM choose techniques from a list of candidates (ADR-0072). A
technique missing from the list cannot be chosen. Does an encoder trained on
security text put more of the right techniques in that list than MiniLM, a
general-purpose one? This is step 2 of the quality track in
[ROADMAP.md](../../ROADMAP.md#after-10).

## Setup

2026-12-22, `main` `d04fdd12`, CPU only (5 threads), no LLM. Only the encoder
changes: the texts are those of the shipped corpus
(`pipeline/data/attack_retrieval_corpus.json`, version `retrieval-33710de00d29`,
19,179 descriptions and procedure examples, ATT&CK 19.2), encoded again with
each candidate.

| Encoder | Revision | Vector size | Longest input |
|---|---|--:|--:|
| `all-MiniLM-L6-v2` (shipped vectors) | `1110a243` | 384 | 256 tokens |
| `basel/ATTACK-BERT` | `81e30f98` | 768 | 384 tokens |
| `cisco-ai/SecureBERT2.0-biencoder` (Apache-2.0) | `b42d43ac` | 768 | 1,024 tokens |

- **Data.** AnnoCTR train and dev: 86 reports, 727 techniques with a located
  mention. The test split was not read (ADR-0060).
- **Retrieval.** Corpus `both`, keyword gate on, 10 candidates per passage and 40
  per chunk: the shipped values. Procedure examples that MITRE wrote from AnnoCTR
  reports are left out.
- **One difference from production.** Every enabled ATT&CK domain is searched for
  every report, as `evaluation retrieval` does. A production run narrows the
  domains by report (`TTP_RETRIEVAL_DOMAINS=auto`).

## Criteria, fixed before the run

The measure is the **local recall per chunk** at parent level: the share of the
annotated techniques present in the candidate list of a chunk that carries their
mention. A candidate goes on to an end-to-end trial only if, with the shipped
fusion (`rrf`):

1. it gains at least 3 points on train and dev together;
2. the lower bound of the paired 95% interval is above 0 (bootstrap over
   reports, 10,000 draws, seed 13);
3. it does not fall on dev alone.

Dense retrieval alone is reported for information and decides nothing.

## Results

Fusion with BM25 (`rrf`), the shipped method:

| Encoder | Train + dev (727) | Difference from MiniLM | Gained / lost | Train (598) | Dev (129) |
|---|--:|---|--:|--:|--:|
| MiniLM | 72.76 | — | — | 69.73 | 86.82 |
| ATTACK-BERT | 73.04 | +0.28 [−2.72, +3.04] | 35 / 33 | 70.23 | 86.05 |
| SecureBERT 2.0 | 70.84 | −1.93 [−4.41, +0.38] | 40 / 54 | 67.73 | 85.27 |

| Criterion | ATTACK-BERT | SecureBERT 2.0 |
|---|---|---|
| 1. At least +3 points | **fail** | **fail** |
| 2. Interval above 0 | **fail** | **fail** |
| 3. Dev does not fall | **fail** (−0.78) | **fail** (−1.55) |

Dense retrieval alone:

| Encoder | Train + dev | Difference from MiniLM | Train | Dev |
|---|--:|---|--:|--:|
| MiniLM | 69.46 | — | 67.22 | 79.84 |
| ATTACK-BERT | 67.40 | −2.06 [−4.66, +0.74] | 64.55 | 80.62 |
| SecureBERT 2.0 | 61.49 | −7.98 [−10.75, −5.08] | 59.87 | 68.99 |

BM25 alone, with no encoder, gives 66.72 on train and 78.29 on dev.

## Reading

- The fusion hides most of what separates the encoders: SecureBERT 2.0 is 8
  points behind on its own and 2 points behind once BM25 is added.
- On dev, the criterion fails by one technique for ATTACK-BERT and two for
  SecureBERT 2.0. Those gaps are noise; the rejection rests on criteria 1 and 2.
- A pretrained swap does not pay here. This says nothing about an encoder
  fine-tuned on ATT&CK annotations.

## Limits

- Candidate lists only: no LLM ran, so the effect on the exported techniques is
  not measured.
- Parent level only. AnnoCTR annotates almost no sub-technique.
- The encoders were used as published, with no prompt or prefix.
- Durations are not compared: another measurement was running on the machine.

## Reproduce

For each candidate, with the bundles of the default track in place
([Setup](README.md#setup)):

```bash
export TTP_EMBEDDING_MODEL=basel/ATTACK-BERT
python scripts/build_indexes.py --only retrieval --enterprise E --mobile M --ics I \
  --retrieval-out DIR
python -m evaluation retrieval --split dev --corpus both --method rrf,dense \
  --gate on --chunk 10:40 --corpus-dir DIR --name attack-bert
```

Then the same with `--split train`. For MiniLM, leave out `TTP_EMBEDDING_MODEL` and
`--corpus-dir`, and give another `--name`. The `per chunk` lines give the local
recall of each split.

This run encoded the shipped corpus texts directly instead of rebuilding them from the
bundles. The per-report counts and the paired intervals came from a script that
is not in the repository.
