- **Size bounds on a report.** At most `MAX_REPORT_CHARS` characters of a
  report's text are read (default 10,000,000; a longer text is cut and the
  stage report says so), and the offsets kept per character take about a ninth
  of the memory they took. A PDF page is rendered to at most 40 million pixels,
  at a lower resolution or not at all when it is larger. A figure image above
  10 MiB is not sent to the vision model. A YARA rule above 64 KiB is left out,
  also from a baseline bundle, and at most 500 quoted detection rules of a
  report are checked.
- **The source file's name is written as plain text** in the Report's
  `original_document` reference, and the Navigator layer's comments write URLs
  defanged.
- **A missing `google-re2` is logged as a warning, and the drop-folder inbox
  reads regular files only.**
