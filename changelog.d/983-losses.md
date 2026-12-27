- **Wide screenshots, stamped scans and pages with only menus are no longer misjudged (#983).** A figure is
  dropped for its shape above a ratio of 12 instead of 6. A scanned page is read by OCR even when the scanner
  stamped a line in its margin. A captured page that rendered only the menus of its site is refused, with a
  message that says so. `docs/eval/ingestion-losses-983.md` counts what Stage 1 leaves out, by cause: the
  largest loss is one evidence sentence in three read with text of another cell or column in it.
