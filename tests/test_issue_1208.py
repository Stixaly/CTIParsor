"""Issue #1208 — docs/support-policy.md lists every job status and every SSE event.

The HTTP API section of the support policy promises clients the job statuses
and the progress event names they can rely on.  Both lists live in the
contract: the statuses as the enum of the job `status` fields of
contract/openapi.json (`cancelled` was added there additively, #1150/#1203),
the event names as the `sse event *` entries of contract/formats.json
(`bundle_building` and `bundle_ready` since the async bundle rebuild, #1063).
These tests pin the two lists of the doc against those files, so the doc
cannot silently drop one again.
"""
from __future__ import annotations

import re
from pathlib import Path

from scripts import contract as c

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "docs" / "support-policy.md"

#: Every openapi entry whose enum is the job status — not the stage, export or
#: enrichment statuses the other job routes carry.
JOB_STATUS_KEYS = [
    "GET /api/jobs response:200[].status",
    "GET /api/jobs/{} response:200.status",
    "GET /api/jobs/{}/compare/{} response:200.job_a.status",
    "GET /api/jobs/{}/compare/{} response:200.job_b.status",
]

_BACKTICK = re.compile(r"`([a-z_]+)`")
_EVENT_NAMES = re.compile(r"the event names\s+(.+?)\.", re.DOTALL)


def _bullet(text: str, start: str) -> str:
    """The bullet whose first line starts with `start`, up to the next bullet."""
    lines = text.splitlines()
    begin = next(i for i, line in enumerate(lines) if line.startswith(start))
    out = [lines[begin]]
    for line in lines[begin + 1:]:
        if not line.strip() or line.lstrip().startswith("- ") or line.startswith("#"):
            break
        out.append(line)
    return "\n".join(out)


def _documented_job_statuses() -> list[str]:
    bullet = _bullet(POLICY.read_text(encoding="utf-8"), "  - The job statuses")
    statuses = _BACKTICK.findall(bullet)
    assert statuses, "no backticked status in the job statuses bullet: the pattern no longer reads it"
    return statuses


def _documented_sse_events() -> list[str]:
    bullet = _bullet(POLICY.read_text(encoding="utf-8"), "- **Progress (SSE),**")
    span = _EVENT_NAMES.search(bullet)
    assert span, "no 'the event names' sentence in the Progress (SSE) bullet: the pattern no longer reads it"
    events = _BACKTICK.findall(span.group(1))
    assert events, "no backticked event name after 'the event names'"
    return events


def test_the_doc_lists_every_job_status_of_the_contract():
    openapi = c.load_reference("openapi")
    assert openapi is not None, "contract/openapi.json is missing"
    enums = []
    for key in JOB_STATUS_KEYS:
        assert key in openapi, f"{key} is no longer recorded in contract/openapi.json"
        assert "enum" in openapi[key], f"{key} no longer has an enum"
        enums.append(openapi[key]["enum"])
    assert all(enum == enums[0] for enum in enums), f"the job status enums disagree: {enums}"
    assert set(_documented_job_statuses()) == set(enums[0]), (
        f"docs/support-policy.md lists {_documented_job_statuses()}, contract/openapi.json records {enums[0]}")


def test_the_doc_lists_the_additive_cancelled_status():
    """The regression of #1208: `cancelled` is a job status since #1150/#1203."""
    openapi = c.load_reference("openapi")
    enum = openapi["GET /api/jobs/{} response:200.status"]["enum"]
    assert "cancelled" in enum
    assert "cancelled" in _documented_job_statuses()


def test_the_doc_lists_every_sse_event_of_the_contract():
    formats = c.load_reference("formats")
    assert formats is not None, "contract/formats.json is missing"
    recorded = {key.removeprefix("sse event ") for key in formats if key.startswith("sse event ")}
    assert recorded, "no 'sse event *' entry in contract/formats.json"
    assert set(_documented_sse_events()) == recorded, (
        f"docs/support-policy.md lists {_documented_sse_events()}, contract/formats.json records {sorted(recorded)}")


def test_the_doc_lists_the_bundle_rebuild_events():
    """The second regression of #1208: bundle_building / bundle_ready (#1063)."""
    formats = c.load_reference("formats")
    for name in ("bundle_building", "bundle_ready"):
        assert formats[f"sse event {name}"] == {"stored": True}
        assert name in _documented_sse_events()
