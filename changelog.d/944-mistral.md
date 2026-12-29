- **The qualified LLM configuration is now a local server of `mistral-5-nano` (#944, ADR-0159).** It replaces
  `Inferact/Qwen3.8-27B-NVFP4`, whose server is gone. The settings to copy are in `docs/configuration.md` and on the
  Installation page: thinking on, temperature 0.6, longer answers, four calls at a time. An installation that uses
  another model keeps its settings.
- **The tutorial has an expected bundle with an LLM (#944).** It comes from one run of this configuration on the sample
  report.
- **`scripts/measure_default_provider.py` measures this configuration (#944).** The second run of each set takes another
  seed, its runs are named after the model, and the summary records the seeds and the limits.
