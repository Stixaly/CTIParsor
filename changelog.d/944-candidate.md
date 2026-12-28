- **Another local model can be measured before it is qualified (#944).** `scripts/measure_default_provider.py --candidate
  MODEL` runs it twice on the in-house set, never on AnnoCTR test, and records its thinking, temperature and limits. The
  measurement of the qualified model now also refuses a `VISION_MODEL` that would have the figures read by another model.
