- **The type check is measured on one name in four uses (#949).** `python -m evaluation.type_context_949` uses an everyday
  word as that word, a legitimate tool, a malware and a cited vendor, in 24 short texts. No word, vendor or legitimate
  tool leaves as a malware (36 claims of 36). A malware claimed as a tool is corrected in 4 cases of 6. The check stays
  off by default. The figures are in `docs/eval/type-citations-949.md`.
