- **The type check is measured on one name in four uses (#949).** `python -m evaluation.type_context_949` uses invented
  names as an ordinary word, a legitimate tool, a malware and a cited vendor. The first, second and fourth uses are right
  in 36 cases of 36, and none leaves as a malware. One malware of six texts is typed as a tool. The check stays off by
  default. The figures are in `docs/eval/type-citations-949.md`.
