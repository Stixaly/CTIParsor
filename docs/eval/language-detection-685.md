# Language Detection and Extraction Scope Warnings (#685)

Offline, zero-dependency language detection and actionable scope warnings for
CTIParsor. This report documents the design of `pipeline/language.py`, its
contract-neutral placement decision, fallback semantics, validation matrix for
`#1389`, and locally measured benchmark results from
`scripts/benchmark_language_detection.py`.

For the surrounding extraction stages, see [pipeline.md](../pipeline.md). For
what CTIParsor promises regarding language and extraction scope, see
[support-policy.md](../support-policy.md).

## Design and Air-Gap Guarantee

`pipeline/language.py` uses only the Python standard library (`math`, `re`,
`unicodedata`, `collections`, `dataclasses`, `typing`). It requires no model
downloads, no network calls, and no optional third-party packages.

Key invariants:

- **Source-text immutability.** `detect_language()` never modifies the input
  string. Every `SegmentLanguageSpan` records exact `(start, end)` character
  offsets into the untouched input so `text[span.start:span.end]` always
  reproduces the original slice, including `\r\n` line endings, Unicode accents,
  and typographic apostrophes (`’`).
- **Temporary scoring-copy sanitization.** Defanged/live URLs, email addresses,
  IPv4/IPv6 addresses, hex hashes, CVE identifiers, ATT&CK IDs, file paths, and
  table border rules are stripped from a *temporary scoring copy* only so CTI
  indicators do not distort lexical scoring.
- **Global and local classification.** Input is segmented on blank lines and
  when transitioning between prose and pipe-delimited or tab-separated tables.
  Local segments keep their own language, confidence, short-text, and poor-OCR
  flags. At document level, a report is classified as `mixed` when at least two
  languages each hold at least `mixed_threshold` (default `0.20`) of classified
  alphabetic characters; otherwise the dominant language wins and any other
  detected local language appears in `secondary_languages`.
- **Short-text and poor-OCR caution.** Rather than guessing on sparse prose,
  IoC-only blocks, or garbled OCR (mixed alphanumeric gibberish, symbol noise,
  repeated pipe artifacts, abnormal Latin vowel ratio, or fragmented
  single-character tokens), the detector returns `language="unknown"` with low
  confidence (`<= 0.30`).
- **Deterministic scoring.** The default method (`trigram_stopword_v1`) combines
  non-Latin script detection (`ru`, `uk`, `zh`, `ja`, `ko`, `ar`) with curated
  high-precision function words, French elision handling (`l'`, `d'`, `n'`,
  `qu'`, `c'`, `j'`, `s'`, `m'`, `t'`, including `’`), diacritic clues, and
  ranked character-trigram cosine profiles for `en`, `fr`, `de`, `es`, `it`, and
  `pt`.

## Contract Placement Decision

This change is intentionally **contract-neutral**:

- It does **not** add `x_lang` or any other custom property to STIX 2.1 bundles.
- It does **not** modify `contract/` or `pipeline/stage4_stix_mapping.py`.
- Adding a STIX custom property is a stable-surface contract decision
  ([support-policy.md](../support-policy.md)) and is deferred to `#657` and a
  dedicated ADR once consumer interoperability (OpenCTI drops custom `x_`
  properties) and persistence placement are decided.

## Fallback Behavior

Built-in backends:

- `builtin` (default): `trigram_stopword_v1`
- `stopword_only`: stopword and elision ablation (no trigrams or diacritics)
- `script_only`: script detection only (returns `unknown` for Latin-script prose)

If a caller requests an optional external backend (such as `langdetect`,
`lingua`, `fasttext`, or any unavailable backend name), `detect_language()` never
raises or refuses: it cleanly falls back to `trigram_stopword_v1`, sets
`fallback_used=True`, sets `fallback_reason` to explain the fallback, and
records a warning in `warnings`.

## Extraction Limitation Warnings (No Systematic Refusal)

`LanguageDetectionResult.refused` is **always `False`**. CTIParsor warns the
analyst rather than systematically rejecting non-English, mixed, or uncertain
reports:

- **`language != "en"` (known non-English):** notes that the detected language
  is outside CTIParsor's qualified English scope (`en`) and that NER and rule
  quality are not promised for non-English reports.
- **`mixed`:** lists the detected languages and explains that non-English
  segments require manual review.
- **`en` with local non-English segments:** flags the secondary language(s)
  present in `segments`.
- **`unknown` / `is_short` / `is_poor_ocr`:** explains why detection was
  uncertain (insufficient prose, IoC-only content, or poor OCR referencing
  `#679`) and reiterates the English-only qualification.

## Validation Matrix for `#1389`

| Case | Fixture ID | Expected Global | Expected Local | Offset Check | Status |
| --- | --- | --- | --- | --- | --- |
| English report with French excerpt | `en_with_fr_excerpt` | `en` | `fr` span in `segments` | exact slice equality (`\r\n` and `’` preserved) | Observed pass (`conf=0.7511`, `secondary=["fr"]`) |
| French report with English IoC table | `fr_with_en_table` | `fr` | `en` span in `segments` | exact slice equality (markdown table isolated) | Observed pass (`conf=0.6546`, `secondary=["en"]`) |
| Short indeterminate OCR excerpt | `short_ocr_excerpt` | `unknown` (`is_short=True`) | none | exact slice equality | Observed pass (`conf=0.2`, `warning_count=1`) |

## Local Benchmark Results

Command executed on the worktree:

```bash
~/.cache/ctiparsor-ci312/bin/python scripts/benchmark_language_detection.py
```

Observed results (`12` fixtures, `5` repeats per fixture):

| Backend | Global Acc | Local Span Acc | Offset Invariant | Avg ms | P95 ms | Chars/sec | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `trigram_stopword_v1` | 12/12 (100.0%) | 3/3 (100.0%) | 17/17 (100.0%) | 1.4959 | 3.8012 | 279044.4 | 139.12 |
| `stopword_only` | 12/12 (100.0%) | 3/3 (100.0%) | 17/17 (100.0%) | 0.9844 | 2.3939 | 424050.5 | 39.92 |
| `script_only` | 5/12 (41.7%) | 0/3 (0.0%) | 17/17 (100.0%) | 0.8868 | 2.0818 | 470675.9 | 38.31 |

Per-category accuracy (`trigram_stopword_v1`):

| Category | Correct / Total | Accuracy |
| --- | ---: | ---: |
| `clean` | 6/6 | 100.0% |
| `local_excerpt` | 2/2 | 100.0% |
| `mixed` | 1/1 | 100.0% |
| `poor_ocr` | 1/1 | 100.0% |
| `short` | 2/2 | 100.0% |

Optional third-party detectors probed in this environment:

| Detector | Available | Status |
| --- | --- | --- |
| `langdetect` | `False` | unavailable (built-in fallback used) |
| `lingua` | `False` | unavailable (built-in fallback used) |

### Interpretation

- `trigram_stopword_v1` and `stopword_only` both score 12/12 on the curated
  offline CTI fixture suite; `trigram_stopword_v1` adds character-trigram and
  diacritic signals for short or stopword-light Latin passages at roughly 1.5 ms
  average latency per report and 139.12 KiB peak traced memory.
- `script_only` correctly separates Cyrillic (`ru`), Han (`zh`), poor OCR, and
  short/IoC-only blocks (5/12 = 41.7%) but cannot distinguish Latin-script
  languages or local excerpts (0/3 local span accuracy).
- These numbers come from a small, hand-authored synthetic fixture suite; they
  validate functional behavior and invariants rather than real-world corpus
  accuracy.

## Explicit Limits

- **OCR quality is tracked separately (`#679`).** This module flags noisy or
  garbled OCR output when lexical/symbol heuristics trip, but it does not repair
  OCR errors or evaluate Tesseract output quality.
- **French negation and alias rules are tracked separately (`#1389`).**
  Detecting French text or French excerpts does not enable French-specific NER,
  negation, or alias extraction rules.
- **Multilingual extraction quality is unmeasured.** CTIParsor's entity and
  relationship extraction models remain qualified for English only. Quality on
  non-English or mixed-language reports must be measured separately with
  annotated gold sets.
- **No external detector benchmark in this environment.** Neither `langdetect`
  nor `lingua` is installed locally; their accuracy and latency are not measured
  here.
- **No automatic pipeline wiring yet.** Integrating `detect_language()` warnings
  into job metadata, API responses, or STIX extensions is intentionally left to
  follow-up work (`#657` / ADR).
