# ADR-0114: The readable summary export (Markdown + printable HTML)

**Status:** Accepted
**Date:** 2026-12-06
**Deciders:** maintainer
**Relates to:** ADR-0093 (report text inside Markdown is escaped/defanged; the same
`pipeline/markdown_text.py` does it here), ADR-0058 (decision origins and the review
journal), ADR-0082 (held rows), ADR-0061 (bundle ledger), ADR-0084 (a bundle Stage 5
refused is not served), ADR-0097 (roles: the export is a read, `reader`), issue #695

## Context

Issue #695 (P2). An analyst finishes a review and wants one readable document to hand
over or print: what the report is, its TLP/PAP, where it came from, what the review
decided, what is in the exported STIX bundle, the quoted evidence behind it, and the
limits of that coverage. The bundle itself is machine-shaped, and the graph view is a
screen tool; neither prints.

The constraint the issue states first: **a summary must not turn inferences or
unreviewed elements into approved facts.** The store already knows the difference —
`SHIPS`/`WITHHELD` (ADR-0058, ADR-0082) separate the rows that ship in the bundle from
the rejected and held ones, and `decision_origin` says who decided what — but a rendering
that only listed "the entities" would present a pending row as if it were approved.

Out of scope for this increment, by the triage decision of 2026-11-12: server-side PDF
generation and LLM-written summaries. The MVP is a Markdown file and a printable HTML
page, both generated from the stored structured data only.

## Decision

**`GET /api/jobs/{job_id}/summary?format=markdown|html`** (default `markdown`), served by
`api/routes/jobs.py` and rendered by `pipeline/summary.py`:

1. **One collected dict, then two renderers.** `collect_summary()` reads the job row, the
   parsed stored bundle, and the `entities`/`relationships` rows filtered with the same
   `SHIPS`/`WITHHELD` constants every other reader uses, so the summary cannot drift from
   the bundle or the review. `render_markdown()` and `render_html()` are pure functions of
   that dict.
2. **Fidelity rules, stated in the document itself.** Identity/TLP/PAP, provenance (source
   file, SHA-256 from the bundle's Report external reference, author identity, CTIParsor
   version, stage report, an excerpt of the report text), the review state (complete
   counts per state and per decision origin), what ships in the bundle (object-type counts
   read from the bundle itself, then the shipping entity and relationship rows with their
   decision label and quoted evidence), the rows that do not ship (rejected, held with the
   reason), and a coverage-limits section. A pending row **ships** (that is what `SHIPS`
   means) but its Decision column says "pending — not reviewed"; rejected and held rows
   are listed under "Not in the bundle". The bundle's validation verdict
   (`validated`/`unverified`/`unknown`) is shown, with a warning block when it is not
   `validated`, and the header `X-Bundle-Validation` mirrors it. When
   `review_revision > bundle_review_revision`, the summary says how many review decisions
   the stored bundle is behind. An `invalid` bundle gets the same 409 as
   `GET /{job_id}/bundle` (ADR-0084): the summary is a view of the bundle, it is not served
   over a refused one.
3. **Escaping and safe links.** Markdown cells go through
   `pipeline/markdown_text.py` (`escape_inline`, defang of `http://`, `www.`, e-mail), the
   same module Stage 4 uses for STIX descriptions (ADR-0093): no heading, emphasis, table
   column or autolink is created out of report text. HTML escapes every value with
   `html.escape` and never emits an `<a href>` for report content; the page carries a CSP
   (`default-src 'none'; style-src 'unsafe-inline'`) both as a response header and as a
   `<meta>`, so the downloaded file stays inert.
4. **Long text and long tables are bounded and say so.** Each long field (context,
   evidence, held reason) is cut at 2,000 characters with a "[truncated, N chars total]"
   note; the report text is shown as an excerpt of 4,000 characters with the total; detail
   tables list at most 1,000 rows with the total in the heading. Markdown tables longer
   than 200 rows are split into pages of 200 rows, each with its header repeated and a
   "rows X–Y of N" caption. The HTML keeps all rows in one `<table>` and paginates at print
   time (`@page`, `thead { display: table-header-group }`, `tr { page-break-inside:
   avoid }`).
5. **Surfaces.** The route is `reader` (a read of a report, like `GET /{id}/bundle`).
   In the UI, the Review page's top bar gets two ghost buttons, "Summary · MD" (downloads
   `<report>_summary.md`) and "Summary · HTML" (opens the printable page in a new tab);
   readers see them too. `contract/openapi.json` records the route (compatible addition).
   The Markdown download's `Content-Disposition` follows ADR-0103 (#922): `filename=` is an
   ASCII slug (a header is latin-1 — a Unicode report name used to fail the encoding with a
   500) and the report's own name travels percent-encoded in `filename*=UTF-8''...`; the UI's
   `summaryFilename` computes the same ASCII slug.

## Consequences

- The summary is always derivable from the store, so it can be regenerated at any time and
  never goes stale as a file; its "generated at" line and the bundle-freshness note keep
  the two moments apart.
- PDF and LLM-written prose remain out of scope; when wanted, they can be added as another
  `format` behind the same route without touching the collection or the fidelity rules.
- The caps are deliberate limits of the MVP, stated in the document's coverage-limits
  section; a reader who needs every row uses `GET /{id}/entities` / the bundle itself.
