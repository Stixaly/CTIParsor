- **`transformers` moves to 5.27.1, which fixes CVE-2026-145808.** The flaw is in the `transformers serve`
  command, which CTIParsor never runs. `huggingface-hub` moves to 2.8.0 with it. `gliner` goes back from
  0.2.29 to 0.2.24, because the later releases refuse this `transformers`. The new `kernels` package can
  run compiled code downloaded from the Hugging Face Hub: that is off unless `USE_HUB_KERNELS=YES` is set.
- **A non-breaking hyphen (U+2011) is now read as a hyphen by CyNER and GLiNER.** `transformers` 5.16 gave
  the models an unknown token instead. Scores can move slightly on PDFs that use it to split words.
