"""What Stage 3 did with each passage of a report, and where the passage is in it (#1381).

The record goes into the stage report entry of Stage 3, under `passages`.  It holds
positions, hashes and fixed words only, never text of the report.  Positions are
code points of the report text (`RunResult.text`), overlap included."""
from __future__ import annotations

import hashlib

from api.logging_config import get_logger
from pipeline.stage1_ingestion import chunk_offsets, chunk_text

logger = get_logger(__name__)

READ = "read"                        # the answer was read and something was extracted
READ_EMPTY = "read_empty"            # the answer was read, nothing kept from it
NOT_SENT = "not_sent"
TECHNIQUES_ONLY = "techniques_only"  # not sent to extraction, but the technique selection ran (ADR-0072)
FAILED = "failed"

Span = tuple[int | None, int | None]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def passage_spans(text: str, chunks: list[str], max_chars: int, overlap: int = 400) -> list[Span]:
    """The [start, end) of each chunk of `chunk_text(text, max_chars, overlap)` in `text`.

    A chunk is not searched: its units are stripped and joined again, and a report
    repeats itself.  `chunk_offsets` counts the non-blank characters instead.  When
    `chunks` is not what these settings cut, or a character differs, every position
    is None: never a guessed one."""
    unknown: list[Span] = [(None, None)] * len(chunks)
    try:
        if chunk_text(text, max_chars=max_chars, overlap=overlap) != chunks:
            return unknown
        spans: list[Span] = []
        for chunk, offsets in zip(chunks, chunk_offsets(text, max_chars, overlap), strict=True):
            solid = [(ch, at) for ch, at in zip(chunk, offsets, strict=True) if not ch.isspace()]
            if any(text[at] != ch for ch, at in solid):
                return unknown
            spans.append((solid[0][1], solid[-1][1] + 1) if solid else (None, None))
        return spans
    except Exception as e:      # a record of the run must never stop it
        # The type only: a message could quote the report.
        logger.warning("[Stage 3] positions of the passages not recorded: %s", type(e).__name__)
        return unknown


def _found_something(result) -> bool:
    """An entity, a technique or a relationship, the ones held for review included."""
    return any((result.threat_actors, result.malware_families, result.tools, result.ttps,
                result.relationships, result.ioc_associations, result.targeted_sectors,
                result.targeted_countries, result.campaigns, result.campaign_name,
                result.course_of_action, result.ttp_review, result.rel_review, result.entity_review))


def _failure(reason: str) -> str:
    """The fixed word for a `failed_chunks` reason: an exception's name or message is not copied."""
    if reason.startswith("provider request failed"):
        return "provider_failed"
    return "exception" if reason.startswith("exception") else "no_usable_answer"


def passage_record(text: str, chunks: list[str], spans: list[Span], results: dict,
                   failed_chunks: list[dict], skip_reasons: list[str | None]) -> dict:
    """The record of one run.  Derived from what Stage 3 holds at its end, not
    gathered on the way, so a run resumed from a checkpoint writes the same one.

    `results` maps a chunk number (from 1) to its read answer; `skip_reasons` says
    per chunk why it was not sent to extraction, None when it was."""
    failures = {f["chunk"]: f["reason"] for f in failed_chunks}
    items = []
    for n, (chunk, (start, end), skip) in enumerate(zip(chunks, spans, skip_reasons, strict=True), 1):
        if n in results:
            if skip:
                state, reason = TECHNIQUES_ONLY, skip
            else:
                state, reason = (READ if _found_something(results[n]) else READ_EMPTY), None
        elif n in failures:
            state, reason = FAILED, _failure(failures[n])
        else:
            state, reason = NOT_SENT, skip
        item = {"chunk": n, "id": _sha256(chunk)[:16], "start": start, "end": end, "state": state}
        if reason:
            item["reason"] = reason
        items.append(item)
    return {"version": 1, "text_sha256": _sha256(text), "items": items}
