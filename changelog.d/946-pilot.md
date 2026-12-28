- **The review effort command also scores an exported bundle (#946).** `python -m evaluation review-effort --bundle
  FILE --doc ID` compares it with the annotation of the report: indicators, entities, techniques, relationships. An
  export made before the review and one made after it give the quality on both sides. A report loaded under the name
  `source.pdf` is no longer scored against an unrelated annotation. The rules of the first trial with a person are fixed
  beforehand.
