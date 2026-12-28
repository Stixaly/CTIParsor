# Office and Input Format Qualification Harness (#678)

`evaluation/office_format_qualification.py` and
`scripts/qualify_office_formats.py` provide a standalone, pure-stdlib offline
qualification harness for prioritizing and verifying input formats one at a
time under [ADR-0060](../adr/0060-evaluation-protocol.md) and
[ADR-0113](../adr/0113-office-formats-ingestion.md). See also the evaluation
overview in [README.md](README.md).

> **Important:** `real_pipeline_executed=False`. No live changes were made to
> `pipeline/*`, `api/*`, `frontend/`, or production defaults. All fixture
> payloads are synthetic RFC 5737 / RFC 2606 bytes built strictly in memory,
> with no archive extraction to disk, no macro execution, no untrusted XML
> parser calls, and no network access.

## Repository reality (static check)

Read-only inspection of `pipeline/stage1_ingestion.py`,
`api/routes/upload.py`, `main.py`, and `frontend/src/components/dropFiles.ts`
establishes two distinct states across the four candidate formats:

- **Already wired (ADR-0113):** `.xlsx` (`openpyxl`, `data_only=True`,
  streaming external-formula check) and `.pptx` (`python-pptx`, slide text,
  tables, speaker notes) are live behind `_check_ooxml_size` (50 MiB input,
  512 MiB decompressed, 50 000 entries, 1 MiB `ZipExtFile.MAX_N`, depth-1
  nested archive refusal, VBA member refusal).
- **Not yet implemented:** `.eml` / `.msg` (email) and standalone images
  (`.png`, `.jpg`, etc.) are not in `main.py` `SUPPORTED_EXTENSIONS`,
  `api/routes/upload.py` `SUPPORTED`, or `dropFiles.ts` `REPORT_ACCEPT`.
  Stage 1f figure triage and optional OCR (`pytesseract`, `pdf2image`) apply
  to PDF pages only.

The harness verifies the live literal constants in `pipeline/stage1_ingestion.py`
via read-only AST inspection (`inspect_stage1_limits()`), without importing
`pipeline` or optional dependencies.

## Prioritization rubric

Scores use a deterministic 1-5 scale across five weighted criteria:
`cti_demand` (0.30), `semantic_fidelity_ease` (0.20),
`offline_readiness` (0.20), `security_risk_control` (0.20), and
`maintenance_cost_efficiency` (0.10).

| Rank | Format | Weighted | Demand | Fidelity | Offline | Security | Maint. | Repo state |
|---:|---|---:|---:|---:|---:|---:|---:|---|
| 1 | `xlsx` | 4.800 | 5 | 5 | 5 | 4 | 5 | `live_in_stage1_adr0113` |
| 2 | `pptx` | 4.000 | 4 | 4 | 4 | 4 | 4 | `live_in_stage1_adr0113` |
| 3 | `eml` | 3.700 | 4 | 3 | 5 | 3 | 3 | `not_implemented` |
| 4 | `image` | 2.300 | 3 | 2 | 2 | 2 | 2 | `not_implemented_standalone` |

**Recommendation:**

- **First format to qualify completely (existing parser):** `xlsx`. It carries
  the highest CTI IoC-table density, deterministic `Sheet!Cell` provenance,
  external-formula filtering, and zero OCR/VLM dependency.
- **First brand-new format to add next (unimplemented):** `eml`. Python's
  stdlib `email` module enables air-gapped RFC 5322 parsing with zero new
  dependencies once non-recursive attachment and HTML-sanitization gates are
  agreed. Standalone images remain last due to optional OCR/VLM binary weight,
  decompression-bomb risk, and non-deterministic text recovery.

## Qualification summary

Synthetic offline run (`scripts/qualify_office_formats.py`, `--seed 678`,
`real_pipeline_executed=False`):

| Format | Repo state | Fidelity | Hostile blocked | Documented loss items |
|---|---|---:|---:|---:|
| `xlsx` | `live_in_stage1_adr0113` | 6/6 | 7/7 | 3 |
| `pptx` | `live_in_stage1_adr0113` | 4/4 | 8/8 | 1 |
| `eml` | `not_implemented` | 4/4 | 6/6 | 2 |
| `image` | `not_implemented_standalone` | 3/3 | 6/6 | 2 |

Covered hostile and corrupt vectors:

- **OOXML (`xlsx`, `pptx`):** zip bomb compression ratio, path traversal
  (`../`), VBA macro member (`xl/vbaProject.bin`, `ppt/vbaProject.bin`),
  XML `DOCTYPE`/`ENTITY` marker blocking, nested archive depth-1 refusal,
  entry-count cap (`pptx`), corrupt ZIP header, and timeout budget enforcement.
- **Email (`eml`):** recursive nested `message/rfc822` attachment skipped at
  depth 1, path-traversal attachment filename, dangerous attachment suffix,
  attachment-count cap, corrupt header, and timeout budget enforcement.
- **Image (`image`):** excessive PNG `IHDR` dimensions and pixel-count cap
  (without raster allocation), corrupt magic signature, truncated stream,
  invalid CRC32 checksum, oversized declared payload, and timeout budget
  enforcement.

## CLI / API / UI parity matrix

Runtime end-to-end execution is explicitly marked `not_executed` so static
allowlist verification is never conflated with full pipeline qualification.

| Format | `cli` | `api` | `ui` | `runtime_e2e_pipeline` |
|---|---|---|---|---|
| `xlsx` | `verified_static` | `verified_static` | `verified_static` | `not_executed` |
| `pptx` | `verified_static` | `verified_static` | `verified_static` | `not_executed` |
| `eml` | `unsupported` | `unsupported` | `unsupported` | `not_executed` |
| `image` | `unsupported` | `unsupported` | `unsupported` | `not_executed` |

## Offline packaging and optional dependencies

- **Pure-stdlib harness:** `zipfile`, `email`, `struct`, `zlib`, `ast`,
  `re`, `random` (no network or optional imports).
- **Production manifests:**
  - `requirements/requirements.txt`: `openpyxl>=3.1.0,<4`,
    `python-pptx>=1.0.2,<2`, `defusedxml>=0.7.1` (hash-locked in
    `requirements/requirements.lock.txt`).
  - `requirements/requirements-full.txt`: `pdf2image>=1.17.0`,
    `pytesseract>=0.3.10` (requires system `tesseract` and `poppler` binaries;
    absent from the light runtime).
  - Outlook `.msg` (`extract-msg` / `olefile`) is not in any manifest and is
    deferred.

## Structured loss documentation

Each report records losses with `loss_category`, `severity`, `count`, and
`mitigation`:

- `xlsx`: `merged_cell_span_unpropagated` (`low`),
  `external_formula_cached_value_discarded` (`info`),
  `empty_cell_omitted` (`info`).
- `pptx`: `slide_embedded_image_unparsed` (`medium` — Stage 1f is PDF-only).
- `eml`: `nested_email_attachment_not_recursed` (`medium`),
  `attachment_content_not_ingested` (`low`).
- `image`: `standalone_ocr_not_available` (`high`),
  `image_metadata_exif_unparsed` (`low`).

## CLI usage

```bash
python scripts/qualify_office_formats.py
python scripts/qualify_office_formats.py --format xlsx --seed 678 --json
python scripts/qualify_office_formats.py --json-out /tmp/eval_678.json --markdown-out /tmp/eval_678.md
```

Flags:

- `--format {all,xlsx,pptx,eml,image}`: target format (default `all`).
- `--seed <int>`: non-negative deterministic seed (default `678`).
- `--json`: write JSON instead of Markdown to stdout.
- `--json-out <path>`: write JSON report to disk.
- `--markdown-out <path>`: write Markdown report to disk.

Invalid `--format` or negative `--seed` exits with code `2`.

## Limitations

- Synthetic in-memory fixtures only; real-world vendor decks, workbooks,
  Outlook `.msg` binaries, and scanned images are not tested here.
- Does not invoke `pipeline.stage1_ingestion.ingest()`, Stage 2-5, OCR, or
  any LLM.
- Pure-stdlib OOXML preview extraction uses bounded regex checks rather than
  full XML schema validation; production parsing continues to use `openpyxl`,
  `python-pptx`, and `defusedxml`.
