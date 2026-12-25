# Multilingual OCR Qualification and Offline Harness (#679)

Offline multilingual OCR qualification model, resolution diagnostics, and
synthetic fixture harness for CTIParsor (`pipeline/ocr_qualification.py` and
`scripts/qualify_multilingual_ocr.py`).

For the surrounding ingestion stage, see [pipeline.md](../pipeline.md). For
what CTIParsor promises regarding OCR and language scope, see
[support-policy.md](../support-policy.md). For the optional, read-only language
detector referenced only in gated `auto` mode, see
[language-detection-685.md](language-detection-685.md).

## Scope and Runtime Invariants

- **`OCR_LANG_DEFAULT` is unchanged.** `pipeline/stage1_ingestion.py` was not
  modified and retains `OCR_LANG_DEFAULT = "auto"`.
- **Qualification baseline constants.** `pipeline/ocr_qualification.py` defines
  `QUALIFIED_DEFAULT_LANG = "eng"` and `AUTO_FALLBACK_LANG = "eng"` to reflect
  CTIParsor's English-qualified extraction baseline and deterministic fallback.
- **Explicit configuration is independent of `#685`.** Calling
  `resolve_ocr_configuration()` with `mode="explicit"` (or with `mode="auto"`
  and `allow_auto_language=False`) never imports or calls
  `pipeline.language.detect_language`.
- **Gated `auto` mode.** Only when `mode="auto"` and `allow_auto_language=True`
  does the resolver perform a read-only call to
  `pipeline.language.detect_language`. Low confidence, unknown language, blank
  sample text, or a missing detected pack fall back deterministically to
  `AUTO_FALLBACK_LANG` (`"eng"`).
- **No real scanned PDF benchmarks were executed.** All scored outputs below
  carry `source="synthetic_offline_fixture"` and `real_scans_executed=False`.

## Observed CLI Output

Command executed from the worktree:

```bash
~/.cache/ctiparsor-ci312/bin/python scripts/qualify_multilingual_ocr.py
```

Environment metadata probed locally:

- **Source:** `synthetic_offline_fixture`
- **Real scans executed:** `False`
- **Runtime `OCR_LANG_DEFAULT` changed:** `False` (remains `auto` in
  `pipeline/stage1_ingestion.py`)
- **Engine provenance:** `tesseract` (`tesseract 5.5.0`)
- **Local Leptonica:** `leptonica-1.86.0`
- **Local tessdata path:** `/usr/share/tesseract-ocr/5/tessdata/`
- **Local installed packs:** `eng, fra, osd, pol, rus, ukr`
- **Matrix configured packs (CLI default):** `eng, fra, deu, spa, ukr, rus, pol, osd`
- **Configured pack footprint:** `30.62 MiB`

### Candidate Configuration Scores (Synthetic Offline Fixtures)

| Config | Status | Resolved | Missing | Mean CER | Mean WER | IoC Recall | Latency (ms) | Footprint (MiB) |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `eng` | `resolved` | `eng` | `-` | 0.1860 | 0.3786 | 1.0000 | 442.0 | 3.92 |
| `eng+fra` | `resolved` | `eng+fra` | `-` | 0.1685 | 0.2714 | 1.0000 | 554.0 | 5.00 |
| `eng+fra+deu` | `resolved` | `eng+fra+deu` | `-` | 0.1641 | 0.2286 | 1.0000 | 654.0 | 6.46 |
| `eng+fra+ukr+rus+pol` | `resolved` | `eng+fra+ukr+rus+pol` | `-` | 0.0030 | 0.0286 | 1.0000 | 1036.0 | 16.87 |
| `eng+fra+jpn` | `partial_packs_missing` | `eng+fra` | `jpn` | 0.1685 | 0.2714 | 1.0000 | 554.0 | 5.00 |

Per-language synthetic CER breakdown (from `--json`):

| Config | `en` | `fr` | `de` | `uk` | `mixed` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `eng` | 0.000000 | 0.038674 | 0.044776 | 0.570312 | 0.276316 |
| `eng+fra` | 0.000000 | 0.000000 | 0.022388 | 0.570312 | 0.250000 |
| `eng+fra+deu` | 0.000000 | 0.000000 | 0.000000 | 0.570312 | 0.250000 |
| `eng+fra+ukr+rus+pol` | 0.000000 | 0.000000 | 0.014925 | 0.000000 | 0.000000 |
| `eng+fra+jpn` | 0.000000 | 0.000000 | 0.022388 | 0.570312 | 0.250000 |

`eng+fra+jpn` resolves cleanly to `eng+fra` (`hypothesis_source="resolved_config"`),
records `missing_packs=["jpn"]`, and emits a warning naming the missing pack.
Because all five synthetic fixtures use ASCII IoCs, IoC recall stays `1.0000`
across configurations even when Cyrillic prose is garbled. Real scanned PDFs can
corrupt ASCII IoCs through blur, skew, or font confusion; that failure mode is
not measured here.

### Resolution Diagnostic Matrix

| Case | Status | Resolved | Missing | Auto #685 | Fallback | Mixed |
| --- | --- | --- | --- | --- | --- | --- |
| `explicit_eng_fra_no_685` | `resolved` | `eng+fra` | `-` | `False` | `False` | `False` |
| `engine_missing` | `engine_missing` | `none` | `eng, fra` | `False` | `False` | `False` |
| `partial_missing_pack_jpn` | `partial_packs_missing` | `eng+fra` | `jpn` | `False` | `False` | `False` |
| `complete_missing_packs` | `all_packs_missing` | `none` | `jpn, ara` | `False` | `False` | `False` |
| `mixed_script_warning_eng_only` | `resolved` | `eng` | `-` | `False` | `False` | `True` |
| `auto_disabled_fallback` | `auto_fallback_disabled` | `eng` | `-` | `False` | `True` | `False` |
| `auto_enabled_french_sample` | `auto_resolved` | `fra` | `-` | `True` | `False` | `False` |
| `auto_enabled_low_confidence_fallback` | `auto_fallback_low_confidence` | `eng` | `-` | `True` | `True` | `False` |

Observed diagnostic highlights from `--json`:

- `mixed_script_warning_eng_only` detected `["Cyrillic", "Latin"]` and emitted
  both a mixed-script warning and an uncovered-script warning for `Cyrillic`.
- `auto_enabled_french_sample` detected `language="fr"` with
  `confidence=0.6922` (above the `0.60` default threshold) and resolved to `fra`.
- `auto_enabled_low_confidence_fallback` inspected `"198.51.100.42"`, received
  `language="unknown"` with `confidence=0.0000`, and fell back to `eng`.

## Diagnostic Status Semantics

| Status | Meaning | `resolved_langs` | `fallback_used` |
| --- | --- | --- | --- |
| `resolved` | Engine available and every explicitly requested pack is installed. | All requested packs | `False` |
| `partial_packs_missing` | Engine available; at least one requested (or mixed-detected) pack is installed and at least one is missing. | Installed subset | `False` |
| `all_packs_missing` | Engine available, but none of the requested packs are installed. | `None` | `False` |
| `engine_missing` | OCR engine binary reported unavailable (`available=False`). | `None` | `False` |
| `auto_fallback_disabled` | `mode="auto"` with `allow_auto_language=False`; `#685` was not called. | Installed fallback subset (or `None`) | `True` |
| `auto_fallback_low_confidence` | `mode="auto"` with `allow_auto_language=True`, but sample text was blank, `unknown`, or below `auto_min_confidence`. | Installed fallback subset (or `None`) | `True` |
| `auto_fallback_pack_missing` | `mode="auto"` detected a language whose Tesseract pack is not mapped or not installed. | Installed fallback subset (or `None`) | `True` |
| `auto_resolved` | `mode="auto"` detected a language above threshold with installed pack(s). | Mapped pack(s) | `False` |

## Pack Footprint Trade-offs

Six candidate packs were measured directly against local `tessdata_fast` files
under `/usr/share/tesseract-ocr/5/tessdata/`; `deu` and `spa` are not installed
locally and carry clearly labeled estimated sizes.

| Pack | Language / Script | ISO-639-1 | Apt Package | Footprint (MiB) | Source | Installed Locally |
| --- | --- | --- | --- | ---: | --- | --- |
| `eng` | English (`Latin`) | `en` | `tesseract-ocr` | 3.92 | `measured_local_tessdata` | `True` |
| `fra` | French (`Latin`) | `fr` | `tesseract-ocr-fra` | 1.08 | `measured_local_tessdata` | `True` |
| `deu` | German (`Latin`) | `de` | `tesseract-ocr-deu` | 1.46 | `estimated_tessdata_fast` | `False` |
| `spa` | Spanish (`Latin`) | `es` | `tesseract-ocr-spa` | 2.22 | `estimated_tessdata_fast` | `False` |
| `ukr` | Ukrainian (`Cyrillic`) | `uk` | `tesseract-ocr-ukr` | 3.65 | `measured_local_tessdata` | `True` |
| `rus` | Russian (`Cyrillic`) | `ru` | `tesseract-ocr-rus` | 3.68 | `measured_local_tessdata` | `True` |
| `pol` | Polish (`Latin`) | `pl` | `tesseract-ocr-pol` | 4.54 | `measured_local_tessdata` | `True` |
| `osd` | Orientation and script detection (`OSD`) | `-` | `tesseract-ocr-osd` | 10.07 | `measured_local_tessdata` | `True` |

Adding `fra` (+1.08 MiB) or `deu` (+1.46 MiB) is inexpensive on disk, while
adding `ukr+rus+pol` increases footprint to 16.87 MiB (excluding `osd`, which
adds another 10.07 MiB when orientation/script detection is enabled). Enabling
more packs simultaneously also raises per-page OCR runtime latency in real
Tesseract deployments.

## Mixed-Document Behavior

- Script detection inspects alphabetic characters of `sample_text` (ignoring
  digits, punctuation, and whitespace). When two or more scripts appear (such
  as `Cyrillic` and `Latin`), `mixed_document` is set to `True` and a warning is
  emitted noting that single-language OCR packs can drop diacritics or
  non-Latin characters.
- Whenever a detected script is uncovered by `resolved_packs`, an additional
  warning names the uncovered script(s) and the effective pack string.
- In gated `auto` mode (`allow_auto_language=True`), if
  `pipeline.language.detect_language` classifies a document as `"mixed"` above
  threshold, all mapped installed packs from `secondary_languages` are selected
  (returning `partial_packs_missing` if any mapped pack is absent, or falling
  back to `fallback_lang` if none are installed).

## Engine and Pack Provenance

Every `OcrResolutionDiagnostic` and `OcrConfigScore` embeds an
`engine_provenance` snapshot (`engine`, `version`, `available`,
`installed_packs`, `leptonica_version`, `tessdata_path`, `pack_versions`). The
CLI report additionally records `local_environment_probe` separately from the
matrix's `--installed-packs` override so simulated pack-availability tests
cannot be confused with the host's installed Tesseract binaries.

## Explicit Caveats

- **Synthetic offline fixtures only.** `DEFAULT_OCR_QUALIFICATION_SAMPLES`
  contains five hand-authored CTI snippets with pre-recorded synthetic OCR
  hypotheses and synthetic latencies. It validates metric math, diagnostic
  semantics, pack trade-off accounting, and provenance plumbing; it is **not**
  an empirical Tesseract accuracy benchmark.
- **Real scanned PDFs were not executed.** No PDF rendering (`pdftoppm`),
  Tesseract `image_to_string`, or real-world multilingual scan corpus was run
  for `#679`.
- **Runtime defaults unchanged.** Neither `pipeline/stage1_ingestion.py` nor
  `OCR_LANG_DEFAULT` (`"auto"`) was modified.
- **Downstream extraction remains English-qualified.** Even when non-English
  OCR packs are installed and evaluated, named-entity extraction and rule
  quality remain qualified for English only
  ([support-policy.md](../support-policy.md)).
