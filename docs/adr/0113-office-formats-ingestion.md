# ADR-0113: Ingesting the office formats — PPTX, XLSX, CSV

**Status:** Accepted (2026-12-06)
**Date:** 2026-12-06
**Deciders:** maintainer
**Relates to:** ADR-0081 (fuzzing the attacker-facing parsers), ADR-0080 (hash-locked
installs), ADR-0060 (evaluation protocol), ADR-0032 (figure triage, PDF-only), issue #1025,
#678 (qualify one new input format at a time), #983 (unread parts of existing formats)

## Context

Issue #1025, from the external audit of 2026-12-05: CTI reports are also published as
slides (PPTX) and IoCs as tables (XLSX/CSV). stixify/file2txt and ThreatConnect CAL cover
them; CTIParsor only read PDF/DOCX/HTML/TXT/MD. The DOCX path already proved the shape of
the problem: an OOXML file is a zip, so the zip-bomb guard of `_check_docx_size` (512 Mo
decompressed) had to come first, and a parser exception on a corrupt file had to become a
`ValueError` (#609), never a crash.

## Decision

1. **Three formats, one pipeline step.** `.pptx`, `.xlsx` and `.csv` join
   `ingest()` (`pipeline/stage1_ingestion.py`), `SUPPORTED_EXTENSIONS` (main.py), the
   upload allowlist and MIME sniffing (`api/routes/upload.py`), and the source-file MIME
   maps (stage4's embedded source, the `/source` route). The produced text goes through
   the existing `chunk_text()`, so every later stage is unchanged.

2. **Parsers.** `python-pptx` for PPTX, `openpyxl` with `data_only=True` for XLSX, the
   stdlib `csv` module for CSV — both new packages in `requirements.txt` (the light
   runtime, so CI's fast tests exercise them), resolved into the hash-locked locks by
   `make lock` (ADR-0080). They are light (lxml/Pillow were already in the image lock), so
   `requirements-full.txt` needs no separate entry.

3. **Text produced.**
   - PPTX: one block per slide — `[Diapositive N : titre]` (or `[Diapositive N]`) as the
     header, the slide's shapes in reading order (text frames, table rows joined by
     ` | ` as Word tables are read, groups recursively), then the speaker notes under
     `[Notes de la diapositive N]`.
   - XLSX: one line per non-empty cell, `Feuille!Cellule = valeur` (sheet name, `!`,
     the cell's coordinate, `= `, the value), so an IoC Stage 2 finds cites the exact
     cell its evidence span lands on. Dates render as ISO, multi-line cells are
     collapsed to one line.
   - CSV: one line per row, `L<n> : cellule | cellule | …`, with the delimiter sniffed;
     the csv module keeps a quoted separator or line break inside one cell.

4. **Garde-fous on every OOXML container** (`_check_ooxml_size`, the old
   `_check_docx_size` generalized to .docx/.pptx/.xlsx):
   - **512 Mo décompressés** — the sum of the members' *declared* uncompressed sizes.
     The declared sizes are what bounds what is RETURNED: `zipfile` never returns more
     than a member's declared size, so the sum bounds everything the parsers can be made
     to decompress.
   - **Inflation transitoire bornée à 1 Mo par lecture** — CPython 3.14's
     `ZipExtFile.MAX_N` is `(1<<31)-1`, and `read()` on a member whose header *lies*
     about its uncompressed size decompresses up to `MAX_N` bytes in one call before
     truncating to the declared size: a ~2 GB transient allocation per member from an
     upload of at most 50 MB. `zipfile.ZipExtFile.MAX_N` is set to `1 << 20` at the
     module's import, which bounds every `_read1` to 1 MB — python-pptx and openpyxl
     read members through `ZipFile.read()`, so the one class attribute covers them too.
     `docProps/core.xml` (the one part read directly) is read through `zf.open()` with a
     1 MB cumulative cap, never whole.
   - **50 000 entrées maximum** — checked on the file size first (`size // 46`, the
     minimum central-directory entry, refuses before `infolist()` materialises every
     `ZipInfo` of a hostile archive), then exactly on the entry count.
   - **Profondeur de zip bornée à 1** — the readers never recurse, and a member that is
     itself an archive (`.zip`, `.jar`, another OOXML…) is refused outright.
   - **Macro VBA refusée** — a member at exactly `word/vbaProject.bin`,
     `xl/vbaProject.bin` or `ppt/vbaProject.bin` refuses the file whole. Nothing is ever
     executed: python-pptx/openpyxl only read XML parts.
   - **Formules jamais évaluées** — a formula cell yields only its cached value
     (`openpyxl`, `data_only=True`); a workbook that was never calculated yields
     nothing for it.
     *Correction (2026-12-25):* this decision said the formula cells were quarantined;
     the code emitted their cached value. Now the `<f>` elements of each sheet's XML are
     also read as text, as a stream (`defusedxml`), and the cached value of a formula
     that reads data from outside the workbook is left out and noted as an incomplete
     read: `WEBSERVICE`, `FILTERXML`, `IMAGE`, `RTD`, `CALL`, `REGISTER.ID`,
     `SQL.REQUEST`, a DDE link, a reference to another workbook (array formulas: their
     whole range). Every other formula keeps its cached value, `HYPERLINK` included: it
     calls nothing and often carries an IoC. A defined name that points outside the
     workbook is not followed.
     `openpyxl` with `data_only=False` is not used for this: it translates a shared
     formula cell by cell (cost unbounded on a hostile file) and fails on one it cannot
     translate. A shared formula is tested once and its cells inherit the result. A
     workbook whose formulas cannot be read this way is read as before, with a note.
   - **defusedxml** on the one XML part this code parses itself (`docProps/core.xml`, for
     the reference date — read straight out of the zip, as for DOCX).
   - Per-format walk caps: 5 000 slides, 500 000 cells, 200 000 CSV rows, 1 Mo per CSV
     field (checked per field — `csv.field_size_limit()` is process-global and would
     race under concurrent reads), group nesting in slides bounded at 10 levels; a cap
     reached is recorded as an incomplete read (ADR-0104's `degraded`) or a clean
     `ValueError`, never a crash.
   - A corrupt or refused file is a `ValueError` from `ingest()` (#609's rule), so the
     CLI batch and the API worker report it cleanly.

5. **Budget de corps réévalué, et conservé à 50 Mo — now enforced on the CLI too.** The
   report's own limit stays at 50 MB: `ingest()` itself refuses a file over
   `_MAX_INPUT_BYTES` (50 MB, the API upload cap of `api/routes/upload.py`), so
   `main.py fichier.csv` refuses what the API refuses. The 50 MB → 512 MB coherence holds
   for the members' DECLARED sizes only; the transient inflation of a lying header is
   bounded separately by the 1 MB read block of decision 4. `body_budget()` is
   unchanged.

6. **Figures de slides: non évaluées, texte seul.** Stage 1f's geometric triage + VLM is
   built around PDF pages (`pdfplumber`); PPTX images are media parts with explicit sizes,
   and wiring them through the same triage and injection is a separate piece of work.
   This ticket reads slide text and notes only. OCR of scanned slides stays out of scope
   (as the issue says).

## Not chosen

- **markitdown for the office formats.** It converts PPTX/XLSX, but its XLSX output loses
  the cell coordinates (no citable `Feuille!Cellule`), and it evaluates neither formulas
  nor macros predictably for our guard story; openpyxl `data_only=True` + python-pptx
  give the exact text shapes decided above.
- **A recursive unzip with a depth counter.** The parsers never recurse, so refusing any
  nested archive member bounds the depth at 1 by construction — simpler and stricter than
  a counter.
- **Raising the 50 Mo upload budget for office files.** See decision 5.

## Consequences / open points

- A PPTX/XLSX whose text yields nothing fails Stage 1 with "no readable text"
  (StageRequired, #982) — the clean error, not a silent empty run.
- Slide figures are not read (decision 6): a diagram-only slide contributes its title and
  text, not its picture. Candidate follow-up: geometric triage over `ppt/media/*` with
  the stage 1f VLM.
- The ADR-0060 evaluation (delta F1 IoC on the in-house set #933 and AnnoCTR, paired
  bootstrap) and the #686 time/memory budget are not run by this change; the issue's
  acceptance criteria that need them stay open until a measurement run.
- `fuzz/fuzz_office_intake.py` fuzzes the three readers (seeds in
  `fuzz/corpus/office_intake/`, including a 513 Mo zip bomb, a nested archive and a VBA
  member); `tests/test_fuzz_targets.py` runs the seeds in the ordinary suite (ADR-0081).
- The accepted extensions and their MIME types are now part of the stable contract:
  `contract/formats.json` (`input extension …`), read from `api/routes/upload.py` by
  `scripts/contract.py`.
