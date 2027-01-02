"""The malware rows that no relationship of the stored bundle cites (#1394).

The review's filter reads this answer.  A malware the bundle relates to nothing is either a real
finding or a gap the pipeline left, so the answer says when it cannot tell, with a stable reason.
Nothing here writes, decides, or exports; the route passes the stored values in and reads none itself.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from pipeline.bundle_ledger import LEDGER_VERSION
from pipeline.bundle_lint import linked_ids


def _relations_reason(stages: object) -> str | None:
    """None when Stage 1 kept the whole report, Stage 3 read all of it and the document pass (3doc) was
    not cut; else why not.

    The stage report is the run's `stage_report` (orchestrator `StageOutcome.as_dict`): one dict per stage id,
    with `status` in ran, skipped, failed or degraded.  A stage with no entry is unknown.  `failed_chunks` is
    the list of the passages still unread after the retries; the counters under `counts` also hold the
    requests that failed and were then retried with success, so they are not read.
    """
    if not isinstance(stages, list):
        return "relations_unknown"
    by_stage = {s.get("stage"): s for s in stages if isinstance(s, dict)}
    stage3 = by_stage.get("3")
    if stage3 is None:
        return "relations_unknown"
    status = stage3.get("status")
    if status == "skipped":
        return "relations_disabled"
    if status in ("failed", "degraded"):
        return "relations_degraded"
    if status != "ran":
        return "relations_unknown"
    if "failed_chunks" not in stage3:       # a report from before #969 does not say what was left unread
        return "relations_unknown"
    if stage3["failed_chunks"] or stage3.get("partial_reads"):
        return "relations_degraded"
    # Stage 1 is degraded when its text is incomplete (pages OCR could not read, a cut source).
    read = by_stage.get("1")
    if read is not None and (read.get("status") in ("failed", "degraded") or read.get("partial_reads")):
        return "relations_degraded"
    doc = by_stage.get("3doc")
    # Skipped because it is off is a choice; skipped with an outcome, the provider was not ready.
    if doc is not None and (doc.get("status") in ("failed", "degraded") or doc.get("answer_cut")
                            or doc.get("partial_reads")
                            or (doc.get("status") == "skipped" and doc.get("outcome"))):
        return "relations_degraded"
    return None


def _usable_ledger(ledger: object) -> bool:
    return (isinstance(ledger, dict) and type(ledger.get("version")) is int
            and ledger["version"] == LEDGER_VERSION and isinstance(ledger.get("entities"), list))


def unlinked_malware(*, bundle_json: str | None, ledger_json: str | None, validation: str | None,
                     stale: bool, stages: object, rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """`{status, reason, entity_ids}`: the ids of the malware rows not rejected whose STIX object the bundle
    does not relate (L06's sense of related), or `suspended` with the reason.

    `rows` are the job's entity rows (`id`, `value`, `entity_type`, `accepted`); `stages` is the stage report.
    A row maps to its object through the ledger, by value and type, as the page's focused entity does; an
    object that is not a malware (a tool with the same name, say) is not listed.
    """
    def suspended(reason: str) -> dict[str, Any]:
        return {"status": "suspended", "reason": reason, "entity_ids": []}

    if not bundle_json:
        return suspended("bundle_missing")
    if validation == "invalid":
        return suspended("bundle_invalid")
    if stale:
        return suspended("bundle_stale")
    try:
        bundle = json.loads(bundle_json)
    except (ValueError, RecursionError):
        return suspended("bundle_invalid")
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        return suspended("bundle_invalid")
    try:
        ledger = json.loads(ledger_json) if ledger_json else None
    except (ValueError, RecursionError):
        ledger = None
    if ledger is None or not _usable_ledger(ledger):
        return suspended("ledger_unavailable")
    reason = _relations_reason(stages)
    if reason is not None:
        return suspended(reason)

    # The bundle index as lint_bundle builds it: the last usable object of an id wins.
    objects_by_id: dict[str, tuple[str, dict]] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        oid, kind = obj.get("id"), obj.get("type")
        if isinstance(oid, str) and oid and isinstance(kind, str) and kind:
            objects_by_id[oid] = (kind, obj)

    stix_of: dict[tuple[str, str], str] = {}
    known: set[tuple[str, str]] = set()
    for entry in ledger["entities"]:
        if not (isinstance(entry, dict) and isinstance(entry.get("value"), str)
                and isinstance(entry.get("entity_type"), str)):
            continue
        key = (entry["value"].lower(), entry["entity_type"])
        known.add(key)
        if entry.get("outcome") != "dropped" and isinstance(entry.get("stix_id"), str):
            stix_of.setdefault(key, entry["stix_id"])

    linked = linked_ids(objects_by_id)
    entity_ids: list[str] = []
    for row in rows:
        if row["entity_type"] != "malware" or (row["accepted"] is not None and not row["accepted"]):
            continue
        key = (row["value"].lower(), "malware")
        if key not in known:        # Stage 4 writes an entry per row: this ledger is not the rows' own
            return suspended("ledger_unavailable")
        stix_id = stix_of.get(key)
        if stix_id is None or stix_id in linked:
            continue
        target = objects_by_id.get(stix_id)
        if target is None or target[0] != "malware":
            continue
        entity_ids.append(row["id"])
    return {"status": "ok", "reason": None, "entity_ids": entity_ids}
