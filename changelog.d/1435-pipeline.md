- **Passages stay at 3,000 characters (#1435).** On the whole pipeline, passages of 6,000 characters
  save 14 to 19 % of the time but bring no gain in quality, and 3 answers were cut on the AnnoCTR dev
  reports against none. `docs/eval/llm-inference-settings-dev-2026-12.md` gives the scores of both sizes.
