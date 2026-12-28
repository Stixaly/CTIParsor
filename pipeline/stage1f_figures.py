"""Stage 1f: find the figures of a PDF report and read them with a vision model.

find_figures() keeps the image candidates that pass the geometric triage of
ADR-0032.  read_figures() renders each candidate, sends it to a VisionBackend
(optionally through a ReadCache) and returns the readings.  render_block(),
map_verbatim(), inject() and inject_append() put the readings into the report
text, so the later stages see what each figure shows.  The thresholds and the
kinds of figure are the constants at the top of the module.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import io
import logging
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Protocol

import pdfplumber

from pipeline.env_flags import env_bounded_int
from pipeline.partial_reads import PartialRead, partial_read
from pipeline.render_limits import MAX_RENDER_PIXELS, render_dpi
from pipeline.vlm import PROMPT_VERSION, FigureRead, VisionBackend, prompt_with_context

logger = logging.getLogger(__name__)

# Tier 0 geometric triage (ADR-0032).  Measured on this corpus: it discards
# 194 of 341 images — 56.9% — before any model is involved, and it is the only
# tier whose cost does not grow with the corpus.
MIN_SIDE_PT = 48.0
MIN_AREA_RATIO = 0.02
# A banner or a rule is dropped by its shape.  6 also dropped the wide captures that
# reports are full of: 7 images of the in-house reports were over it, from 6.2 to 12.6,
# and the 5 screenshots among them held code or a file list, one of them the address
# that serves the payload (docs/eval/ingestion-losses-983.md).
MAX_ASPECT = 12.0

# An image this large is a figure whatever the page around it is.
#
# The ratio test alone assumes a page the reader takes in at once.  An ADR-0029
# URL capture is not that: it is one tall sheet — measured on the SilkParasite
# capture, 960 x 14400 pt, 17x an A4 — so dividing by its area turns real
# diagrams into rounding errors.  Six figures there occupied 37-51% of an A4 and
# scored 1.3-1.9%, under the 2% bar; the five that survived cleared it by only
# 12-37%, so a slightly longer article would have dropped those too.
#
# Deliberately an OR with MIN_AREA_RATIO and never a replacement for it.  On a
# normal page an image of this area already exceeds 2% (40,000 / (595*842) =
# 8%), so nothing currently kept changes and no icon is admitted — the largest
# icon measured on that capture is 112 x 150 = 16,800 pt².
MIN_FIGURE_AREA_PT2 = 40_000.0   # ~200 x 200 pt, ~2.8 inches square

# An image at the same place and of the same size (its box, not its bytes: the
# bytes are not read before the triage) on this many pages is furniture: a running
# header, a footer logo, a watermark.  Counted per document, not per page.  A
# different figure at the same box is dropped too (#1678).
REPEAT_PAGE_LIMIT = 3

# 150 DPI is what the ADR-0032 probe used.  Crops are a fraction of a page, so
# this is a resolution budget, not a size one.
RENDER_DPI = 150

# Sentinels delimiting an injected figure.  U+27E6 / U+27E7 occur 0 times in the
# 415,981 characters of stored report text, they are in neither _CHAR_MAP nor
# _LIGATURES in evidence_span.py, so _normalise passes them through one-for-one
# and the offset invariant holds.
OPEN = "⟦"
CLOSE = "⟧"

# Kinds that carry no evidence.  They are still recorded — an ordinal must not
# renumber depending on what a model decided — but their block stays empty.
EMPTY_KINDS: frozenset[str] = frozenset({"logo", "none", "unread"})

# The only kinds whose arrows are rendered.  Measured on silkparasite: its
# twelve figures yield 35 edges, every one of them from these two kinds, and
# together they describe seven complete DLL-sideloading chains that appear
# nowhere in the report's text.
EDGE_KINDS: frozenset[str] = frozenset({"attack-chain", "network-diagram"})

# A diagram that draws more connectors than this is a topology map, not a chain;
# rendering all of it would swamp the block it sits in.  The cap is on rendered
# lines, after de-duplication.
MAX_EDGES_PER_FIGURE = 24


@dataclass(frozen=True)
class FigureCandidate:
    page: int
    bbox: tuple[float, float, float, float]
    area_ratio: float


@dataclass(frozen=True)
class FigureSpan:
    ordinal: int
    page: int
    bbox: tuple[float, float, float, float]
    kind: str
    char_start: int
    char_end: int
    model: str
    sha256: str


class ReadCache(Protocol):
    """Persistence for figure reads, keyed on the crop bytes.

    Keyed on (sha256, model, prompt_version, context_sha) rather than on the
    figure's position: re-ingesting the same report, or A/B-ing two models, must
    not pay for the same crop twice, and a stored read must never be served
    against a contract it did not answer. `context_sha` extends that last point
    to the surrounding text now carried in the prompt — the same crop read under
    a different page's context is a different answer.
    """
    def get(self, sha256: str, model: str, prompt_version: int,
            context_sha: str = "") -> FigureRead | None:
        """Return the stored read for this image hash, model, prompt version and context hash, or None."""
    def put(self, sha256: str, model: str, prompt_version: int,
            read: FigureRead, context_sha: str = "") -> None:
        """Store a read under the same key as get()."""


# Why find_figures() found nothing when it failed, "<Type>: <message>"; reset by
# each call (see find_figures_error()).
_find_error: ContextVar[str | None] = ContextVar("stage1f_find_error", default=None)


def find_figures_error() -> str | None:
    """Why the last find_figures() call returned [] on an exception, "<Type>: <message>";
    None when it did not fail."""
    return _find_error.get()


def find_figures(pdf_path: Path | str) -> list[FigureCandidate]:
    """Find figure candidates in a PDF using geometric triage."""
    _find_error.set(None)
    try:
        with pdfplumber.open(pdf_path) as pdf:
            # First pass: count distinct pages for each geometric key
            key_pages: dict[tuple[int, int, int], set[int]] = {}
            for page_idx, page in enumerate(pdf.pages, start=1):
                for im in page.images:
                    try:
                        x0 = float(im.get("x0", 0))
                        x1 = float(im.get("x1", 0))
                        top = float(im.get("top", 0))
                        bottom = float(im.get("bottom", 0))
                        w = abs(x1 - x0)
                        h = abs(bottom - top)
                        key = (round(w), round(h), round(x0))
                        if key not in key_pages:
                            key_pages[key] = set()
                        key_pages[key].add(page_idx)
                    except (TypeError, ValueError, AttributeError):
                        continue

            # Second pass: filter and collect candidates
            candidates: list[FigureCandidate] = []
            for page_idx, page in enumerate(pdf.pages, start=1):
                page_area = page.width * page.height
                if page_area <= 0:
                    continue

                for im in page.images:
                    try:
                        x0 = float(im.get("x0", 0))
                        x1 = float(im.get("x1", 0))
                        top = float(im.get("top", 0))
                        bottom = float(im.get("bottom", 0))
                    except (TypeError, ValueError, AttributeError):
                        continue

                    # Clamp bbox to page before any size test: the tests judge the part of
                    # the image that is on the page, not the part that hangs off it (#913).
                    cx0 = max(0.0, x0)
                    ctop = max(0.0, top)
                    cx1 = min(page.width, x1)
                    cbottom = min(page.height, bottom)

                    # An image wholly off the page clamps to an empty or inverted box.
                    # Tested before the min/max swap below, which would turn it into a
                    # box on the page edge that the crop then rejects.
                    if cx1 <= cx0 or cbottom <= ctop:
                        continue

                    # Ensure min/max order
                    min_x = min(cx0, cx1)
                    max_x = max(cx0, cx1)
                    min_y = min(ctop, cbottom)
                    max_y = max(ctop, cbottom)

                    w = max_x - min_x
                    h = max_y - min_y

                    if w < MIN_SIDE_PT or h < MIN_SIDE_PT:
                        continue
                    if (w * h) / page_area < MIN_AREA_RATIO and (w * h) < MIN_FIGURE_AREA_PT2:
                        continue
                    if h > 0 and w / h > MAX_ASPECT:
                        continue
                    if w > 0 and h / w > MAX_ASPECT:
                        continue

                    # The repeat key is the untrimmed geometry, as in the first pass.
                    key = (round(abs(x1 - x0)), round(abs(bottom - top)), round(x0))
                    page_count = len(key_pages.get(key, set()))
                    if page_count >= REPEAT_PAGE_LIMIT:
                        logger.debug("Skipping repeated figure key %s (count %d)", key, page_count)
                        continue

                    area_ratio = min((w * h) / page_area, 1.0)

                    candidates.append(FigureCandidate(
                        page=page_idx,
                        bbox=(min_x, min_y, max_x, max_y),
                        area_ratio=area_ratio
                    ))

            candidates.sort(key=lambda c: (c.page, c.bbox[1], c.bbox[0]))
            return candidates
    except Exception as e:
        logger.warning("Failed to find figures in %s: %s", pdf_path, e)
        _find_error.set(f"{type(e).__name__}: {e}")
        return []


#: The most bytes of one figure's PNG sent to the vision model.
MAX_FIGURE_PNG_BYTES = 10 * 1024 * 1024


class FigureTooLarge(ValueError):
    """A figure that is not rendered or not sent: it exceeds a size bound."""


def render_crop(pdf_path: Path | str, cand: FigureCandidate,
                dpi: int = RENDER_DPI) -> bytes:
    """Render a crop of a PDF page as PNG bytes.

    The whole page is rendered before the crop, so the pixel bound is the page's.
    Raises FigureTooLarge when the page or the PNG exceeds its bound."""
    with pdfplumber.open(pdf_path) as pdf:
        page = pdf.pages[cand.page - 1]
        fitted = render_dpi(page, dpi)
        if fitted is None:
            raise FigureTooLarge("page too large to render")
        im = page.crop(cand.bbox).to_image(resolution=fitted)
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        png = buf.getvalue()
    if len(png) > MAX_FIGURE_PNG_BYTES:
        raise FigureTooLarge(f"figure image of {len(png)} bytes, above {MAX_FIGURE_PNG_BYTES}")
    return png


#: How far above and below a figure to read for its context, in points.  Roughly
#: a third of an A4 height: enough for a caption and the paragraph that
#: introduces the figure, not so much that a second figure's prose bleeds in.
CONTEXT_MARGIN_PT = 250.0


def _context_bands(pdf_path: Path | str,
                   candidates: list[FigureCandidate]) -> dict[int, str]:
    """Text surrounding each candidate, keyed by its index in `candidates`.

    A band around the figure, NOT the whole page.  Measured on a stored web
    capture: page 1 holds 18 371 characters and 18 figures, so page-level text
    hands every one of them the site's navigation menu instead of the prose that
    introduces it.  Cropping to a band is what makes this Image-Aware-Context
    rather than page-aware noise.

    For prompt construction only.  Never returned to the caller, never injected
    into `report_text` — failing to read it degrades the prompt and must not
    cost the figure.
    """
    out: dict[int, str] = {}
    if not candidates:
        return out
    by_page: dict[int, list[int]] = {}
    for i, cand in enumerate(candidates):
        by_page.setdefault(cand.page, []).append(i)
    try:
        with pdfplumber.open(pdf_path) as pdf:
            for page_idx, page in enumerate(pdf.pages, start=1):
                for i in by_page.get(page_idx, []):
                    _, top, _, bottom = candidates[i].bbox
                    band = (0.0,
                            max(0.0, top - CONTEXT_MARGIN_PT),
                            float(page.width),
                            min(float(page.height), bottom + CONTEXT_MARGIN_PT))
                    try:
                        out[i] = page.crop(band).extract_text() or ""
                    except Exception as exc:
                        logger.warning("Figure %d on page %d read without its context text: %s",
                                       i, page_idx, exc)
                        out[i] = ""
    except Exception as exc:
        logger.warning("Page text unavailable, reading figures without context: %s", exc)
    return out


# At most this many figures read per PDF (#940, ADR-0110): the bound is a cost
# choice, and when it cuts the stage report says how many figures were left
# unread (figures_partial_read()).  Read when a PDF is, not at import, so a
# saved setting applies whatever was imported first; the range is
# ENV_NUMBER_BOUNDS' (#1452).
def _max_figures() -> int:
    return env_bounded_int("FIGURES_MAX_READ", default=40)


# What the last read_figures() call read under that cap: a PartialRead when the
# cap cut, None when every candidate was read.  Per call, like _find_error.
_figures_read: ContextVar[PartialRead | None] = ContextVar("stage1f_figures_read", default=None)


def figures_partial_read() -> PartialRead | None:
    """The figure cap's cut of the last read_figures() call, or None."""
    return _figures_read.get()


# The figures of the last read_figures() call left unread because of their size.
_figures_too_large: ContextVar[PartialRead | None] = ContextVar("stage1f_figures_too_large", default=None)


def figures_too_large_partial_read() -> PartialRead | None:
    """The figures the last read_figures() call left out for their size, or None."""
    return _figures_too_large.get()


def read_figures(pdf_path: Path | str, backend: VisionBackend,
                 max_figures: int | None = None, dpi: int = RENDER_DPI,
                 cache: ReadCache | None = None,
                 global_context: str = "",
                 ) -> list[tuple[FigureCandidate, FigureRead, str]]:
    """Read figures from a PDF using a vision backend."""
    if max_figures is None:
        max_figures = _max_figures()
    # A negative cap would report a negative "read" count (#940 review):
    # clamped at 0, it means "read no figure".
    max_figures = max(0, max_figures)
    candidates = find_figures(pdf_path)
    _figures_read.set(None)
    _figures_too_large.set(None)
    if len(candidates) > max_figures:
        logger.warning("Truncating %d figures to %d", len(candidates), max_figures)
        _figures_read.set(partial_read(
            "figures_max_read", "figure reading", "figures",
            read=max_figures, total=len(candidates), limit=max_figures,
            env="FIGURES_MAX_READ"))
        candidates = candidates[:max_figures]

    # Page text feeds the PROMPT and nothing else.  `inject_append` explains why
    # pdfplumber text is not the ingestion source — it costs 18.2% of the
    # characters on this corpus, hashes first.  Reading it as a context hint
    # trades none of that: `report_text` still comes from markitdown.
    context_band = _context_bands(pdf_path, candidates)

    results: list[tuple[FigureCandidate, FigureRead, str]] = []
    # (idx, candidate, png, crop sha, prompt, context sha)
    pending: list[tuple[int, FigureCandidate, bytes, str, str, str]] = []

    too_large = 0
    for idx, cand in enumerate(candidates):
        try:
            png = render_crop(pdf_path, cand, dpi)
            sha256 = hashlib.sha256(png).hexdigest()
        except Exception as e:
            if isinstance(e, FigureTooLarge):
                too_large += 1
            logger.warning("Render failed for candidate %d: %s", idx, e)
            read = FigureRead(
                kind="unread",
                verbatim_text=[],
                edges=[],
                iocs=[],
                provider=backend.name,
                model=backend.model,
                elapsed_s=0.0,
                error=f"render failed: {type(e).__name__}: {e}"
            )
            results.append((cand, read, ""))
            continue

        prompt = prompt_with_context(context_band.get(idx, ""), global_context)
        # Hashed from the effective prompt, so a read cached under one page's
        # context is never served for another's.  The crop sha stays untouched:
        # it is the figure's identity, not a cache detail.
        context_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

        if cache is not None:
            cached = cache.get(sha256, backend.model, PROMPT_VERSION, context_sha)
            if cached is not None:
                results.append((cand, cached, sha256))
                continue

        pending.append((idx, cand, png, sha256, prompt, context_sha))

    _figures_too_large.set(partial_read(
        "figures_render_size", "figure reading", "figures",
        read=len(candidates) - too_large, total=len(candidates), limit=MAX_RENDER_PIXELS,
        note="pages or images too large to render"))

    if pending:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, backend.max_concurrency)) as executor:
            futures = {
                # `prompt_with_context` always returns a string — PROMPT itself
                # when there is no context.  Never pass None here: a null where
                # the API wants a string made every read come back 400.
                executor.submit(backend.read_figure, png, prompt): (idx, cand, sha256, context_sha)
                for idx, cand, png, sha256, prompt, context_sha in pending
            }
            for future in concurrent.futures.as_completed(futures):
                idx, cand, sha256, context_sha = futures[future]
                try:
                    read = future.result()
                except Exception as e:
                    logger.warning("Read failed for candidate %d: %s", idx, e)
                    read = FigureRead(
                        kind="unread",
                        verbatim_text=[],
                        edges=[],
                        iocs=[],
                        provider=backend.name,
                        model=backend.model,
                        elapsed_s=0.0,
                        error=f"read failed: {type(e).__name__}: {e}"
                    )

                if cache is not None and read.kind != "unread":
                    cache.put(sha256, backend.model, PROMPT_VERSION, read, context_sha)

                results.append((cand, read, sha256))

    # Restore the candidate order that `find_figures` established — the SAME
    # key, (page, top, x0).  Sorting on `page` alone was not enough: `results`
    # holds the cached and render-failed entries in candidate order followed by
    # the concurrently-read ones in COMPLETION order, and a page-only sort is
    # stable, so two figures on one page kept whichever order the threads
    # happened to finish in.  `inject` and `inject_append` number ordinals by
    # enumerating this list, so that made a figure printed lower on the page
    # carry the lower ordinal.
    # Two candidates with the same box on the same page keep the order find_figures gave them, not
    # the order their reads finished in (#1682).
    position = {id(cand): idx for idx, cand in enumerate(candidates)}
    results.sort(key=lambda x: (x[0].page, x[0].bbox[1], x[0].bbox[0], position[id(x[0])]))
    return results


def count_unexpected_kind(reads: list[tuple[FigureCandidate, FigureRead, str]]) -> int:
    """How many reads came back with a figure_kind outside the contract (#982).

    Those figures are unread: never cached, retried on the next run, and not in
    the count of figures read.  The stage report gets this as `unexpected_kind`.
    """
    return sum(1 for _, read, _ in reads if read.unexpected_kind)


def render_edges(read: FigureRead) -> list[str]:
    """Render a diagram's arrows as one `src -> dst` line each.

    Only for `attack-chain` and `network-diagram`.  The prompt already restricts
    edges to those kinds; this is the second half of the belt and braces, because
    the one place a model invented edges was a screenshot montage, where it read
    layout adjacency as flow (ADR-0032).

    The arrow is ASCII on purpose.  `evidence_span._normalise` rewrites a table
    of Unicode punctuation one-for-one and leaves `->` alone, and the spaces keep
    it clear of `_HYPHEN_LINEBREAK`, which rejoins an alphanumeric-hyphen at a
    line break.  A rendered edge therefore survives into `report_text` byte for
    byte, which is what lets Stage 3 quote it and `evidence_span.locate` find it.

    A label is kept only when it says something: diagram numbering ("1", "2")
    is step order, not a relationship, and repeating it would invite the LLM to
    read it as one.
    """
    if read.kind not in EDGE_KINDS:
        return []

    lines: list[str] = []
    seen: set[tuple[str, str]] = set()
    for edge in read.edges:
        # Inner whitespace becomes one space: a name the model wrapped onto two
        # lines would otherwise split its arrow across two lines of the block.
        src = " ".join(edge.src.split())
        dst = " ".join(edge.dst.split())
        if not src or not dst or src == dst:
            continue
        if (src, dst) in seen:
            continue
        seen.add((src, dst))
        label = edge.label.strip()
        suffix = f" ({label})" if label and not label.isdigit() else ""
        lines.append(f"{src} -> {dst}{suffix}")
        if len(lines) >= MAX_EDGES_PER_FIGURE:
            break
    return lines


def render_block(ordinal: int, read: FigureRead) -> str:
    """Render a figure block with sentinels."""
    if read.kind in EMPTY_KINDS:
        return f"{OPEN}figure {ordinal} · {read.kind}{CLOSE}\n{OPEN}/figure {ordinal}{CLOSE}"

    body_lines = [line.strip() for line in read.verbatim_text]
    body_lines = [line for line in body_lines if line]

    # The arrows go in as text, in the same coordinate system as everything
    # else, so Stage 3 extracts them with the evidence contract it already has
    # and Stage 4 maps them like any other relationship.  Emitting typed
    # relationships straight into the bundle would bypass every hallucination
    # gate this pipeline was built around.
    edge_lines = render_edges(read)
    if edge_lines:
        if body_lines:
            body_lines.append("")
        body_lines.extend(edge_lines)

    body = "\n".join(body_lines)

    # Neutralize sentinels in body
    body = body.replace(OPEN, "[").replace(CLOSE, "]")

    return f"{OPEN}figure {ordinal} · {read.kind}{CLOSE}\n{body}\n{OPEN}/figure {ordinal}{CLOSE}"


def map_verbatim(reads: list[tuple[FigureCandidate, FigureRead, str]],
                 fn: Callable[[str], str],
                 ) -> list[tuple[FigureCandidate, FigureRead, str]]:
    """Apply `fn` to every transcribed line and every edge, before the blocks are rendered.

    Exists so the caller can refang figure text on the same terms as the rest of
    the document.  Order matters and is not negotiable: `refang` rewrites `[.]`
    to `.` and so *shortens* the text, which means any span computed before it
    runs points at the wrong characters afterwards.  Refang first, inject second.
    """
    return [
        (cand, replace(read,
                       verbatim_text=[fn(line) for line in read.verbatim_text],
                       edges=[replace(edge, src=fn(edge.src), dst=fn(edge.dst),
                                      label=fn(edge.label) if edge.label else "")
                              for edge in read.edges]), sha)
        for cand, read, sha in reads
    ]


def inject_append(base_text: str,
                  reads: list[tuple[FigureCandidate, FigureRead, str]],
                  ) -> tuple[str, list[FigureSpan]]:
    """Append every figure block after the document text, in reading order.

    This is the default placement, and it is a measured retreat from ADR-0032's
    "at that position in reading order".  Inline placement needs per-page text,
    which only pdfplumber gives; switching ingestion to it costs 18.2% of the
    characters across this corpus — and the observables that go with them are
    **not random**.  On `dac56b35` the five lost values were all SHA-256 hashes,
    broken across lines by a wrapped table column: the exact failure ADR-0029
    characterised, on the one observable class ADR-0030 weights at 1.00.

    So figures are appended to the markitdown text rather than woven into a
    pdfplumber one.  Reading-order *position* is lost; reading-order *sequence*
    is kept, `report_figures` still stores each figure's page and bbox, and not
    one hash is traded for it.

    Use `inject` instead when the caller genuinely has per-page text and has
    accepted that cost.
    """
    parts: list[str] = []
    spans: list[FigureSpan] = []
    pos = 0
    if base_text:
        parts.append(base_text)
        pos = len(base_text)

    # Emitted in `reads` order, which `read_figures` already sorts by
    # (page, top, x0).  Re-grouping by page here would let a later-read figure
    # carry a lower ordinal than one printed before it.
    for ordinal, (cand, read, sha256) in enumerate(reads, start=1):
        if parts:
            # Only the newlines the text does not already end with, so the block
            # sits one blank line below it.  The text itself is never edited.
            trailing = len(parts[-1]) - len(parts[-1].rstrip("\n"))
            sep = "\n" * max(0, 2 - trailing)
            if sep:
                parts.append(sep)
                pos += len(sep)
        char_start = pos
        block = render_block(ordinal, read)
        parts.append(block)
        pos += len(block)
        spans.append(FigureSpan(
            ordinal=ordinal,
            page=cand.page,
            bbox=cand.bbox,
            kind=read.kind,
            char_start=char_start,
            char_end=pos,
            model=read.model,
            sha256=sha256,
        ))

    return "".join(parts), spans


def inject(page_texts: list[str],
           reads: list[tuple[FigureCandidate, FigureRead, str]],
           ) -> tuple[str, list[FigureSpan]]:
    """Inject figure blocks into page texts and return their spans.

    Pages are joined with a single newline — the separator `_read_pdf`'s
    pdfplumber path already uses — so enabling Stage 1f changes where figures
    appear and nothing else about how pages are stitched together.
    """
    # Group the figures by page. The ordinal is the figure's 1-based position in `reads`;
    # it is the number the block is rendered with, and the span keeps it.
    page_reads: dict[int, list[tuple[int, FigureCandidate, FigureRead, str]]] = {}
    for idx, (cand, read, sha256) in enumerate(reads, start=1):
        page_reads.setdefault(cand.page, []).append((idx, cand, read, sha256))

    # The text is built as a list of parts, with `pos` tracking the length so far. Each
    # page's text comes first, then that page's figures. A figure on a page number past
    # the last page of text is appended at the end, with a warning.
    parts: list[str] = []
    spans: list[FigureSpan] = []
    pos = 0

    def _append(chunk: str) -> None:
        """Append a chunk and advance the running offset."""
        nonlocal pos
        parts.append(chunk)
        pos += len(chunk)

    def _separate(sep: str) -> None:
        """Emit a separator — never before anything, never doubling one."""
        if not parts or parts[-1].endswith("\n\n"):
            return
        _append(sep)

    def _emit(entries: list[tuple[int, FigureCandidate, FigureRead, str]]) -> None:
        """Emit one block per entry, recording its span.

        char_start is read BEFORE the block is appended, so it always points at
        the opening sentinel and char_end just past the closing one — the
        invariant every downstream offset lookup depends on.
        """
        for ordinal, cand, read, sha256 in entries:
            _separate("\n\n")
            char_start = pos
            _append(render_block(ordinal, read))
            spans.append(FigureSpan(
                ordinal=ordinal,
                page=cand.page,
                bbox=cand.bbox,
                kind=read.kind,
                char_start=char_start,
                char_end=pos,
                model=read.model,
                sha256=sha256,
            ))

    for page_idx, page_text in enumerate(page_texts, start=1):
        if page_text:
            _separate("\n")
            _append(page_text)
        if page_idx in page_reads:
            _emit(page_reads[page_idx])

    max_page = len(page_texts)
    for page_idx in sorted(k for k in page_reads if k > max_page):
        logger.warning(
            "Figure on page %d exceeds the %d pages of text — appended at the end",
            page_idx, max_page,
        )
        _emit(page_reads[page_idx])

    spans.sort(key=lambda s: s.ordinal)
    return "".join(parts), spans
