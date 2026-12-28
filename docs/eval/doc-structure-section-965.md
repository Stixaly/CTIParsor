# Document Structure and Section-Aware Chunking Evaluation (#965)

`evaluation/doc_structure_section_eval.py` and
`scripts/eval_doc_structure_section.py` provide a standalone, pure-stdlib
evaluation harness for measuring heading detection, bilingual (EN/FR) section
classification, section-aware versus continuous fixed-size chunking, downstream
hooks (`#971`, `#958`, `#952`), and an offline layout-reader comparison scaffold
under [ADR-0060](../adr/0060-evaluation-protocol.md) and [README.md](README.md).
See also [chunk-signal-filter-971.md](chunk-signal-filter-971.md),
[ingestion-losses-983.md](ingestion-losses-983.md), and
[ioc-role-2026-12.md](ioc-role-2026-12.md).

> **Important:** No real LLM calls (`real_llm_executed=False`) and no live PDF
> layout readers (`real_pdf_reader_executed=False`) were executed for #965, and
> **no live changes** were made to `pipeline/stage1_ingestion.py`,
> `pipeline/orchestrator.py`, `api/*`, or production defaults. All numbers
> below come from the bundled deterministic synthetic offline fixtures
> (`source="synthetic_offline_fixture"`).

## Heading detection and nested paths

`detect_headings()` detects headings in priority order while ignoring fenced
code blocks, pipe-table rows, raw URLs, and IP addresses:

1. Markdown ATX (`#` through `######`)
2. Markdown setext (`===` level 1, `---` level 2)
3. HTML `<h1>`–`<h6>` single-line headings
4. Simulated PDF font-size metadata (`FontSpanMetadata`: size ratio against body
   font size and bold flag)
5. Numbered plain-text headings (`1.`, `1.2`, `2.3.1`, or Roman numerals)
6. Short uppercase plain-text headings

A heading-level stack turns detected headings into nested `heading_path` tuples
(for example `("Operation Amber Heron", "Technical Analysis", "C2 Protocol")`).

## Section taxonomy (EN/FR)

`classify_section_type()` normalizes headings with Unicode NFKD accent folding
and assigns one short label from eight types:

| Section type | Example EN / FR triggers | Downstream `#958` role prior | Downstream `#952` cited-entity prior | `#971` skip default |
|---|---|---|---|---|
| `summary` | `executive summary`, `overview`, `résumé exécutif`, `synthèse` | `contextual` | `in_body` | no |
| `narrative` | `attack narrative`, `campaign timeline`, `chronologie`, `déroulement` | `contextual` | `in_body` | no |
| `victimology` | `victimology`, `targeted sectors`, `victimologie`, `cibles` | `victim_candidate` | `in_body` | no |
| `technical_analysis` | `technical analysis`, `c2 protocol`, `persistence`, `defense evasion`, `analyse technique` | `contextual` | `in_body` | no |
| `indicators` | `indicators of compromise`, `ioc appendix`, `indicateurs de compromission` | `malicious_candidate` | `in_body` | no |
| `detection_remediation` | `detection`, `mitigations`, `remediation`, `détection`, `remédiation` | `defensive_or_example` | `in_body` | no |
| `references` | `references`, `bibliography`, `références`, `bibliographie` | `reference` | `cited_only_candidate` | **yes** |
| `other` | Unmatched titles, preamble, acknowledgements | `unknown` | `unknown` | no |

The `defense` rule uses a negative lookahead (`defense(?!\s+evasion)`) so the
ATT&CK tactic `Defense Evasion` classifies under `technical_analysis` rather
than `detection_remediation`.

## Chunking strategies compared

- **`continuous_fixed_size`** — pure-stdlib mirror of
  `pipeline/stage1_ingestion.py:chunk_text(text, max_chars=3000, overlap=400)`.
  Splits continuously across paragraph/line boundaries without heading paths,
  section isolation, or reference skipping.
- **`section_aware`** — splits strictly at section boundaries before applying
  size limits, keeps Markdown/pipe table blocks atomic when they fit in the
  section budget (and splits oversized tables strictly on whole row boundaries
  while repeating header rows on each continuation chunk), and prepends:
  `Report: <title> | Section: <path> [<section_type>]`.

## Synthetic baseline results

Output from `python scripts/eval_doc_structure_section.py` (`seed=965`,
`max_chars=3000`, `overlap=400`, `real_llm_executed=False`,
`real_pdf_reader_executed=False`):

- **Heading-path accuracy:** `32/32` (`1.0000`)
- **Section micro P/R/F1:** `1.0000` / `1.0000` / `1.0000` (support=32)
- **Section macro P/R/F1:** `1.0000` / `1.0000` / `1.0000`

| Strategy | Chunks | Emitted LLM | Skipped Refs (#971) | Bleed Chunks | Bleed Rate | Tables | Split Tables | Table Split Rate | Heading Path Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `continuous_fixed_size` | 5 | 5 | 0 | 5 | 1.0000 | 4 | 0 | 0.0000 | 0.0000 |
| `section_aware` | 32 | 28 | 4 | 0 | 0.0000 | 4 | 0 | 0.0000 | 1.0000 |

- **Skipped-reference call savings (#971 hook):** `0.1250` (`4/32`)
- **Section-aware IoC role signals (#958):**
  `{"contextual": 15, "defensive_or_example": 3, "malicious_candidate": 4, "reference": 4, "unknown": 3, "victim_candidate": 3}`
- **Section-aware cited-entity signals (#952):**
  `{"cited_only_candidate": 4, "in_body": 25, "unknown": 3}`

## Layout-reader comparison scaffold

To guide the follow-up decision from [ingestion-losses-983.md](ingestion-losses-983.md),
the harness compares synthetic `pdfplumber_baseline` and optional
`docling_structured` page outputs on reading-order inversions, wrapped-table-cell
reconstruction recall, and heading recall:

| Reader | Pages | Order Inversions | Pairs | Inversion Rate | Wrapped Cell Recall | Heading Recall | Base Runtime | Air-Gap Ready |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `pdfplumber_baseline` | 3 | 4 | 18 | 0.2222 | 0.4286 | 0.5000 | yes | yes |
| `docling_structured` | 3 | 0 | 18 | 0.0000 | 1.0000 | 1.0000 | no | no |

### Dependency and air-gap notes

- **`pdfplumber_baseline`:** Already bundled in CTIParsor's base runtime with
  no ML model weights or GPU requirements (`air_gap_ready=True`). Weakest on
  multi-column reading order and wrapped table cells.
- **`docling_structured`:** Optional structured layout reader requiring
  PyTorch plus pre-staged layout and table-former model weights (roughly
  `1400 MB` extra disk). Air-gapped deployments must mirror weights offline and
  gate it behind an optional dependency extra (`air_gap_ready=False`).

## CLI usage

```bash
python scripts/eval_doc_structure_section.py
python scripts/eval_doc_structure_section.py --json
python scripts/eval_doc_structure_section.py --seed 965 --max-chars 3000 --overlap 400 --json-out /tmp/eval_965.json --markdown-out /tmp/eval_965.md
python scripts/eval_doc_structure_section.py --input path/to/replay.json --json
```

Flags:

- `--input <path>`: optional JSON fixture file (defaults to bundled EN/FR
  synthetic fixtures).
- `--seed <int>`: deterministic seed for synthetic fixtures (default `965`).
- `--max-chars <int>`: maximum characters per chunk (default `3000`).
- `--overlap <int>`: overlap characters between consecutive chunks (default
  `400`).
- `--json`: print JSON instead of Markdown to stdout.
- `--json-out <path>`: write JSON evaluation output to disk.
- `--markdown-out <path>`: write Markdown evaluation output to disk.

Invalid inputs, missing files, malformed JSON, or invalid chunk bounds exit
with status `2`.

## Limitations

- Synthetic offline fixtures only (`real_llm_executed=False`,
  `real_pdf_reader_executed=False`); no live LLM or PDF layout engine ran.
- `docling_structured` scores come from synthetic comparison fixtures, not a
  live Docling benchmark.
- Production ingestion and chunking in `pipeline/stage1_ingestion.py` and
  `pipeline/orchestrator.py` remain unchanged by this harness.
- Replay on AnnoCTR dev and archived multi-column internal PDFs remains pending
  (#983).
