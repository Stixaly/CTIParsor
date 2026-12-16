# ADR-0123: Ingestion reads the document parts it lost

**Status:** Accepted (2026-12-16)
**Date:** 2026-12-16
**Deciders:** maintainer
**Relates to:** ADR-0032 (figures and PDF text), ADR-0035 and ADR-0086 (stale
bundles), ADR-0074 (report text is untrusted), ADR-0104 (a stage that could not do
its work says so), ADR-0113 (office formats), issue #983 (lot 1).

## Context

Everything the pipeline extracts comes from the text Stage 1 returns, and parts of a
document never reached it, without a word:

- Word: headers, footers, footnotes, endnotes, text boxes, content controls and
  tracked insertions were not read.
- HTML: every page was decoded as UTF-8, so a Windows-1252 or Cyrillic page lost its
  letters; each table cell became a line of its own, which separated a file name from
  its hash.
- PDF: one scanned page was enough to read all the others with the plain reader.

## Decision

1. **Word is read from its XML parts.** The body is walked in order, through content
   controls, insertions, moved-to text, simple fields, smart tags and custom XML.
   Deleted and moved-from text is never read, and neither is a row marked deleted.
   Headers, footers and notes follow the body, each under a marker; a text repeated
   within one kind of part is read once, and the same text under another kind is read
   again. An optional part that cannot be read is noted and the body is kept; a malformed
   optional attribute reads as its default and never refuses the document. A part is
   parsed once per document, and a `.rels` part is read up to 10,000 relationships
   (measured: a larger one costs time and memory in proportion; the bound keeps a
   300,000-entry part at 0.09 s and 5 MB). A part that holds a DOCTYPE is not read: the
   file is refused only when that part is the main document.
   No external relationship is followed.
2. **HTML is decoded as its bytes say.** In order: the byte order mark; valid UTF-8
   with non-ASCII bytes, whatever the page declares; an allow-listed declaration, read
   as the WHATWG standard reads it; damaged UTF-8; Windows-1252. Invalid bytes are
   replaced rather than refusing the page, and each doubtful reading is noted.
3. **A row of a data table is one line**, its cells joined by ` | ` as for Word. A
   cell spanning rows is repeated on each. A span that is not ASCII digits after
   optional white space counts as 1. Empty blocks in a cell do not count. A layout table
   (a nested table, several non-empty blocks in a cell) is left as it was.
4. **A text page of a mixed PDF is read like a page of a text PDF.** Only scanned
   pages go to OCR, and the page order is kept.
5. **A partial read degrades Stage 1**, with its reason in the stage report. Not
   covered: the publication-date metadata read of an HTML page, whose note does not
   reach the stage report yet (#1117).

## Options rejected

- **Refuse an HTML page whose bytes are invalid.** Its ASCII IoCs used to be read; one
  bad byte must not fail the report.
- **Trust the declared encoding first.** Pasted HTML is stored as UTF-8 and often
  still declares another encoding.
- **Detect the encoding statistically.** A wrong guess would be silent.

## Consequences

- Some documents give more text, so more entities. A report already processed needs a
  new run, not a rebuild (`BUNDLE_AFFECTING`, "extraction").
- Measured on the eight in-house reports
  ([ingestion-983.md](../eval/ingestion-983.md)): six texts are byte-identical; the
  two mixed PDFs change, with three more IoCs and one fewer, none of them in the gold.
  The set holds no Word file: that gain is covered by tests, not measured.
- The page-by-page PDF reading uses private functions of MarkItDown. If they change,
  the page falls back to the plain reader and the read is noted.
- A Windows-1252 page that happens to hold a valid UTF-8 pair loses its accents, as
  before this decision. The reading is noted.
- Strict OOXML files are still refused, now with an error that names the format.
- A DOCX whose main document holds a DOCTYPE is refused, even one without entities,
  which was read before: a DTD in a report is not read, however small.
- Notes are counted: one line per distinct message, "(repeated N times)" when raised
  more than once. A report's stage report can name a cause without listing it N times.
- Not covered: menus and footers of HTML pages, consent walls, vector figures, images
  in Word files, and the time `html_to_text` takes on very large pages.
