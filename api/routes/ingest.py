"""
Alternative ingestion entry points — pasted text and captured web pages.

Both endpoints land in exactly the same place as a file upload: a file under
uploads/{job_id}{suffix} plus a `jobs` row, then run_pipeline_async().  Nothing
downstream of Stage 1 can tell the three apart, which is the point — the review
UI, the source viewer and the STIX mapping all keep working unchanged.
"""
from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from api import capture_process
from api.auth.deps import importing_user_id
from api.body_limit import ENVELOPE_BYTES
from api.disk_space import refuse_if_disk_is_short
from api.logging_config import get_logger
from api.paths import uploads_dir
from api.rate_limit import limiter
from api.response_models.ingest import IngestJob, IngestUrlJob
from api.response_models.upload import OnDuplicate
from api.routes._common import (
    IMPORT_RESPONSES,
    ImportOutcomeUnknown,
    StoredBaseline,
    baseline_markings,
    baseline_text_bytes,
    check_baseline_request,
    enrichment_enabled,
    read_baseline,
    resolve_extraction_scope,
    start_job,
)
from api.routes.upload import clean_pap, clean_tlp
from pipeline import report_source, web_capture
from pipeline.baseline_stix import MAX_BASELINE_BYTES
from pipeline.regex_safety import compile_pattern
from pipeline.stage1_ingestion import capture_meta_path, html_to_text

logger = get_logger(__name__)

router: APIRouter = APIRouter(prefix="/api/ingest", tags=["ingest"])

# A pasted report shorter than this is almost always a mis-paste (a URL, a hash,
# an empty clipboard).  The pipeline would run all five stages on it and produce
# an empty bundle, so reject it at the door instead.
_MIN_TEXT_CHARS = 20

# 2 MB of text.  The file-upload path allows 50 MB, but that budget is mostly
# PDF structure: 2 MB of plain text is roughly 350k words, far past any real
# report, and it all has to survive a JSON round-trip.
_MAX_TEXT_CHARS = 2_000_000

# Markdown signals.  A pasted report is stored as .md rather than .txt when at
# least _MARKDOWN_MIN_SIGNALS of these match, because the chunker splits on
# blank lines and headings, and a Markdown report that lands in a .txt file
# keeps its structure either way — but the source viewer renders it.
_MARKDOWN_PATTERNS = (
    r"^\#{1,6}\s+\S",                   # ATX heading
    r"^\s{0,3}([-*+]|[0-9]+\.)\s+\S",  # bullet or ordered list item
    r"^\s*```",                          # fenced code block
    r"^\s*\|.+\|\s*$",                   # table row
    r"\[[^\]]+\]\([^)]+\)",              # inline link
    r"\*\*[^*\n]+\*\*",                  # bold
)
_MARKDOWN_MIN_SIGNALS = 2

# Wall-clock ceiling for a capture, in seconds.  Playwright has its own
# per-navigation timeout; this one bounds the whole call so a page that keeps
# the renderer busy cannot hold an API worker thread indefinitely.
_CAPTURE_DEADLINE_S = 45.0
_CAPTURE_TIMEOUT_MS = 30_000

_MARKDOWN_RE = tuple(compile_pattern(p, re.MULTILINE) for p in _MARKDOWN_PATTERNS)


class TextIngestRequest(BaseModel):
    text: str
    title: str | None = None
    tlp_level: str | None = None
    pap_level: str | None = None
    # ADR-0090: the STIX 2.1 bundle to enrich, as the TEXT of the file (its
    # sha256 is of the bytes received), and which of its Reports.
    baseline_bundle: str | None = None
    baseline_report_id: str | None = None
    # ADR-0117: the STIX types to extract: a preset, or the types themselves (custom).
    extraction_preset: str | None = None
    extraction_types: list[str] | None = None
    on_duplicate: OnDuplicate = "create"


class UrlIngestRequest(BaseModel):
    url: str
    enable_js: bool = False
    tlp_level: str | None = None
    pap_level: str | None = None
    baseline_bundle: str | None = None
    baseline_report_id: str | None = None
    extraction_preset: str | None = None
    extraction_types: list[str] | None = None
    on_duplicate: OnDuplicate = "create"


# What the two bodies may weigh on the wire (api/body_limit.py), read before
# pydantic sees them.  As JSON.stringify writes them (the UI), a character of the
# text takes at most six bytes (`\u0001`), and a bundle at most doubles (every
# character a quote or a backslash).  A client that also escapes non-ASCII
# (Python's `json.dumps`) can pass that with text mostly outside the BMP or a
# bundle mostly in a non-Latin script: a 413, rather than a budget past nginx's.
# The bundle's room counts only while the enrichment mode is on.
def _baseline_json_bytes() -> int:
    return 2 * MAX_BASELINE_BYTES if enrichment_enabled() else 0


def text_body_budget() -> int:
    """The most a POST /api/ingest/text body may weigh."""
    return 6 * _MAX_TEXT_CHARS + _baseline_json_bytes() + ENVELOPE_BYTES


def url_body_budget() -> int:
    """The most a POST /api/ingest/url body may weigh: a URL is small."""
    return _baseline_json_bytes() + ENVELOPE_BYTES


def _clean_marking(value: str | None, field: str) -> str | None:
    """A TLP / PAP marking as stored, or 400 — the rules live in
    api/routes/upload.py so the three entry points agree (ADR-0073)."""
    return clean_tlp(value) if field == "tlp_level" else clean_pap(value)


def _check_baseline_request(body: TextIngestRequest | UrlIngestRequest) -> None:
    """The refusals that cost nothing (the mode is off, a report id without a bundle),
    before the request is looked at any further.  An empty or blank bundle is none."""
    check_baseline_request(bool(body.baseline_bundle and body.baseline_bundle.strip()), body.baseline_report_id)


# Reading a baseline takes seconds, and may wait up to 30 s for one of the two intake
# slots (api/routes/_common.py).  It has its own threads: in asyncio's default
# executor, which also runs `start_job` for every ingest, a few waiting reads would
# hold up the jobs being created.
_BASELINE_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="baseline")


async def _read_baseline(body: TextIngestRequest | UrlIngestRequest) -> StoredBaseline | None:
    """The request's baseline, checked before anything is stored or captured.  Off the
    event loop: reading a large bundle takes seconds."""
    raw = baseline_text_bytes(body.baseline_bundle) if body.baseline_bundle is not None else None
    return await asyncio.get_running_loop().run_in_executor(
        _BASELINE_POOL, read_baseline, raw, body.baseline_report_id)


def _looks_like_markdown(text: str) -> bool:
    """True when enough Markdown signals appear to store the paste as .md."""
    count = sum(1 for rx in _MARKDOWN_RE if rx.search(text))
    return count >= _MARKDOWN_MIN_SIGNALS


# Pasted HTML.  An analyst who hits a page the URL capture cannot reach — one
# behind bot protection, say — falls back to "view source" and pastes the markup.
# Stored as .txt it reaches the extractor with its tags intact, and `<div
# class="post">` becomes content.  Detected here so it lands as .html, where
# Stage 1 already knows to strip it.
#
# A document declaring itself is decisive on its own; anything else needs two
# distinct tags, so prose that merely mentions "<script>" is not misfiled.
_HTML_STRONG_RE = compile_pattern(r"<!DOCTYPE\s+html|<html[\s>]", re.IGNORECASE)

_HTML_TAG_PATTERNS = (
    r"<body[\s>]",
    r"<div[\s>]",
    r"<p[\s>]",
    r"<span[\s>]",
    r"<table[\s>]",
    r"<t[rdh][\s>]",
    r"<h[1-6][\s>]",
    r"<[uo]l[\s>]",
    r"<li[\s>]",
    r"<a\s[^>]*href",
    r"<br\s*/?>",
    r"<img\s[^>]*src",
)
_HTML_MIN_SIGNALS = 2
_HTML_TAG_RE = tuple(compile_pattern(p, re.IGNORECASE) for p in _HTML_TAG_PATTERNS)


def _looks_like_html(text: str) -> bool:
    """True when the paste is an HTML document or fragment, not prose."""
    if _HTML_STRONG_RE.search(text):
        return True
    count = sum(1 for rx in _HTML_TAG_RE if rx.search(text))
    return count >= _HTML_MIN_SIGNALS



def _timestamp_slug() -> str:
    """UTC stamp used to name an untitled paste."""
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


@router.post("/text", response_model=IngestJob, response_model_exclude_unset=True, responses=IMPORT_RESPONSES)
@limiter.limit("20/minute")
async def ingest_text(request: Request, body: TextIngestRequest):
    """Start a job from pasted text. Answer 400 when the text is too short, holds a NUL character or is not UTF-8, or
    the extraction scope is refused (ADR-0117), and 413 when it is too large."""
    imported_by = importing_user_id(request)
    tlp = _clean_marking(body.tlp_level, "tlp_level")
    pap = _clean_marking(body.pap_level, "pap_level")
    extraction_scope = await asyncio.to_thread(resolve_extraction_scope, body.extraction_preset,
                                               body.extraction_types)
    _check_baseline_request(body)

    text = body.text
    if not isinstance(text, str):
        raise HTTPException(400, "text must be a string")
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    stripped_len = len(text.strip())
    if stripped_len < _MIN_TEXT_CHARS:
        raise HTTPException(400, f"Pasted text is too short ({stripped_len} chars, minimum {_MIN_TEXT_CHARS})")

    if len(text) > _MAX_TEXT_CHARS:
        raise HTTPException(413, f"Pasted text is too large ({len(text)} chars, maximum {_MAX_TEXT_CHARS})")

    # Before anything is written: PostgreSQL refuses a NUL in a text field, and a lone surrogate has no UTF-8 form.
    if "\x00" in text:
        raise HTTPException(400, "Pasted text contains a NUL character")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPException(400, "Pasted text is not valid UTF-8") from exc

    # HTML first: a <li> or a <table> would also trip the Markdown list and
    # table patterns, and misfiling markup as Markdown keeps the tags.
    if _looks_like_html(text):
        suffix = ".html"
    elif _looks_like_markdown(text):
        suffix = ".md"
    else:
        suffix = ".txt"

    if suffix == ".html":
        extracted = html_to_text(text).strip()
        if len(extracted) < _MIN_TEXT_CHARS:
            raise HTTPException(
                400,
                f"That looks like HTML, but only {len(extracted)} characters of "
                f"text survive once the markup is stripped (minimum "
                f"{_MIN_TEXT_CHARS}). Paste the article text instead.",
            )

    # After the checks on the text, which are cheap; before anything is written.
    baseline = await _read_baseline(body)
    tlp, pap = baseline_markings(baseline, tlp, pap)

    slug = web_capture._slugify(body.title or "")
    if not slug:
        slug = f"pasted-{_timestamp_slug()}"
    filename = slug + suffix

    refuse_if_disk_is_short()
    job_id = str(uuid4())
    uploads = uploads_dir()
    dest = uploads / f"{job_id}{suffix}"

    def store_and_start() -> dict[str, object]:
        """Store the pasted text and start its job; on any failure remove the file."""
        try:
            uploads.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        except OSError as exc:
            dest.unlink(missing_ok=True)
            raise HTTPException(500, "Could not store pasted text") from exc
        try:
            logger.info("Ingested pasted text job_id=%s suffix=%s chars=%d", job_id, suffix, len(text))
            return start_job(job_id, dest, filename, tlp, pap, baseline=baseline, imported_by=imported_by,
                             extraction_scope=extraction_scope, source_sha256=sha256(raw).hexdigest(),
                             check_duplicate=body.on_duplicate == "ask")
        except BaseException as exc:
            if not isinstance(exc, ImportOutcomeUnknown):  # its job may exist: the text stays with it
                dest.unlink(missing_ok=True)
            raise

    return await asyncio.to_thread(store_and_start)


@router.post("/url", response_model=IngestUrlJob, response_model_exclude_unset=True, responses=IMPORT_RESPONSES)
@limiter.limit("5/minute")
async def ingest_url(request: Request, body: UrlIngestRequest):
    """Start a job from a web page: render the URL, keep its visible text, and start a job on it. Answer 400 for a URL
    that is refused or an extraction scope that is refused (ADR-0117), and 503 when web capture is not installed or has
    no egress proxy configured."""
    imported_by = importing_user_id(request)
    tlp = _clean_marking(body.tlp_level, "tlp_level")
    pap = _clean_marking(body.pap_level, "pap_level")
    extraction_scope = await asyncio.to_thread(resolve_extraction_scope, body.extraction_preset,
                                               body.extraction_types)
    _check_baseline_request(body)

    if not web_capture._PLAYWRIGHT_AVAILABLE:
        raise HTTPException(
            503,
            "Web capture is unavailable on this server — Playwright is not "
            "installed. Paste the report text instead.",
        )

    # Before validate_url: it resolves the host, and a server without the egress
    # proxy must not make that lookup either (web_capture.require_capture_egress).
    try:
        web_capture.require_capture_egress()
    except web_capture.CaptureUnavailable as exc:
        raise HTTPException(503, str(exc)) from exc

    try:
        safe_url = web_capture.validate_url(body.url)
    except web_capture.CaptureError as exc:
        raise HTTPException(400, str(exc)) from exc

    # Before the capture, which takes up to _CAPTURE_DEADLINE_S.
    baseline = await _read_baseline(body)
    tlp, pap = baseline_markings(baseline, tlp, pap)

    refuse_if_disk_is_short()
    job_id = str(uuid4())
    uploads = uploads_dir()
    try:
        uploads.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HTTPException(500, "Could not store the captured page") from exc
    dest = uploads / f"{job_id}.pdf"
    # Render to a staging name and promote it only on success.  asyncio cannot
    # cancel a thread: when the deadline below fires, the capture may still be
    # running and finish writing whatever it was given.  Pointing it at
    # `.part` means that straggler cannot land on the name the job will use, so
    # a timed-out capture never leaves a half-rendered PDF where the pipeline
    # would read it.
    staging = dest.with_name(f"{job_id}.pdf.part")
    # Set by the deadline below, before it unlinks `staging`.  The capture's own
    # thread reads it once the render returns: a render that finishes after the
    # 504 removes the file it wrote, because nothing else will (#480).  The
    # deadline sets the flag and then unlinks; the thread writes and then reads
    # the flag.  Whichever comes last sees the other's effect.
    abandoned = threading.Event()
    # Counted from here: the thread may first wait for its turn.
    deadline = time.monotonic() + _CAPTURE_DEADLINE_S

    def _capture_then_discard_if_abandoned():
        try:
            # In a process of its own, killed at the deadline: this thread cannot be (#1700).
            return capture_process.run(
                web_capture.capture_url_to_pdf,
                safe_url,
                staging,
                deadline_s=max(0.0, deadline - time.monotonic()),
                enable_js=body.enable_js,
                timeout_ms=_CAPTURE_TIMEOUT_MS,
            )
        finally:
            if abandoned.is_set():
                staging.unlink(missing_ok=True)

    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(_capture_then_discard_if_abandoned),
            timeout=_CAPTURE_DEADLINE_S,
        )
    except asyncio.TimeoutError as exc:
        abandoned.set()
        staging.unlink(missing_ok=True)
        raise HTTPException(
            504, f"Capturing {safe_url} timed out after {_CAPTURE_DEADLINE_S:.0f}s"
        ) from exc
    # Ordered subclass-first: CaptureUnavailable means the server cannot capture
    # at all (503), CaptureError means this page could not be captured (502).
    # `_PLAYWRIGHT_AVAILABLE` above only proves the Python package imports — the
    # browser binary is a separate install and fails here, not there.
    except web_capture.CaptureUnavailable as exc:
        staging.unlink(missing_ok=True)
        raise HTTPException(503, str(exc)) from exc
    except web_capture.CaptureError as exc:
        staging.unlink(missing_ok=True)
        raise HTTPException(502, str(exc)) from exc
    except BaseException:
        abandoned.set()
        staging.unlink(missing_ok=True)
        raise

    # A capture produces TWO artefacts, and they have different jobs.
    #
    #   {job_id}.pdf  the archive.  Immutable, laid out as published, and what
    #                 `/jobs/{id}/source` streams into the review viewer.
    #   {job_id}.txt  the rendered DOM text, and what the pipeline reads.
    #
    # They are not interchangeable.  Measured over 6 CTI pages, ingesting the
    # PDF keeps 99.6% of the characters but only 72.2% of the observables: a
    # 64-character hash inside a narrow table column wraps into 24-character
    # fragments, which the PDF text layer then interleaves with the cells beside
    # it.  On the COLDRIVER report that is 9 of 12 SHA-256 hashes gone.  The DOM
    # has no columns to wrap in, so it keeps all 12 (ADR-0029).
    text_dest = dest.with_suffix(".txt")
    meta_dest = capture_meta_path(text_dest)

    def store_and_start() -> dict[str, object]:
        """Store the page, its text and its metadata, then start the job; on any failure remove them all."""
        try:
            try:
                staging.replace(dest)
            except OSError as exc:
                raise HTTPException(500, "Could not store the captured page") from exc
            try:
                raw = result.dom_text.encode("utf-8")
                text_dest.write_bytes(raw)
            except (OSError, UnicodeError) as exc:
                raise HTTPException(500, "Could not store the captured text") from exc

            # Publication metadata helps Stage 1 choose an anchor (ADR-0063 §4).
            if result.publication:
                try:
                    meta_dest.parent.mkdir(parents=True, exist_ok=True)
                    meta_dest.write_text(json.dumps({"url": result.final_url, "candidates": result.publication}),
                                         encoding="utf-8")
                except OSError as exc:
                    meta_dest.unlink(missing_ok=True)
                    logger.warning("Could not store the captured page's publication metadata: %s", exc)

            # Keep .pdf in the original filename for the source viewer.
            filename = web_capture.suggest_filename(result)
            logger.info(
                "Captured URL job_id=%s final_url=%s pdf=%dB text=%d chars blocked=%d js=%s",
                job_id, result.final_url, result.bytes_written, result.rendered_chars,
                result.blocked_requests, result.js_enabled,
            )
            # What the page states about its source (#978): its address, and its publisher when it declares one.
            return start_job(job_id, text_dest, filename, tlp, pap, baseline=baseline, imported_by=imported_by,
                             extraction_scope=extraction_scope, source_sha256=sha256(raw).hexdigest(),
                             check_duplicate=body.on_duplicate == "ask",
                             report_source=report_source.from_capture(result.final_url, result.site_name))
        except BaseException as exc:
            if not isinstance(exc, ImportOutcomeUnknown):  # its job may exist: the capture's files stay with it
                for path in (staging, dest, text_dest, meta_dest):
                    path.unlink(missing_ok=True)
            raise

    # Once staged, the thread owns the files through admission, even if the request is cancelled.
    response = await asyncio.shield(asyncio.to_thread(store_and_start))
    response["source_url"] = result.final_url
    response["blocked_requests"] = result.blocked_requests
    response["rendered_chars"] = result.rendered_chars
    return response

