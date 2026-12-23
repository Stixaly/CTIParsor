"""Volumes par étape et audit des retraits, sans gold (issue #967, ADR-0109).

The funnel's no-gold half: for one report, what each stage took in, put out and
removed, every removal with its reason.  It reads the two journals the pipeline
already writes — the stage report (`RunResult.stage_report()`, ADR-0059, stored
in `jobs.run_config_json` and in every evaluation run record) and the mapping
ledger (ADR-0061, stored in `jobs.bundle_ledger_json` and, since #967, in every
evaluation run record) — and adds no journal of its own.  `evaluation.funnel`
builds the with-gold half (pertes / bruit per layer) on the same two journals;
the API serves this half at `GET /api/jobs/{id}/funnel` and the report page
shows it.

`audit_removals` is the invariant the issue asks for: no stage removes an
element without a recorded reason.  It scans the ledger and the stage report of
one report and names every removal that carries none, so a test — and the
`funnel` command, which prints them — can fail on it.
"""
from __future__ import annotations

from typing import Any

# The stage an entity's `source` says it was proposed by (RawEntity.source,
# models/schemas.py): the funnel attributes an element to the stage that first
# proposed it.
STAGE_OF_SOURCE: dict[str, str] = {
    "ioc": "2", "spacy": "2", "file_metadata": "2",
    "gazetteer": "2b", "semantic": "2c", "cyner": "2d",
    "gliner": "2e", "alias_list": "2g", "llm": "3",
}

# The count key that is a stage's output, when the stage records one.
_OUTPUT_KEY: dict[str, tuple[str, ...]] = {
    "2": ("entities",), "2b": ("entities",), "2c": ("candidates", "entities"),
    "2d": ("entities",), "2e": ("entities",), "2g": ("entities",),
    "3doc": ("relationships",), "4": ("objects",),
}

# Ledger removal reasons that belong to Stage 4b's alias merge, not Stage 4.
_ALIAS_MERGE_REASONS = frozenset({"alias_merge"})


def stage_of_source(source: str | None) -> str:
    """The stage that proposed an entity with this `source` ("2" when unknown:
    the regex pass is the default source)."""
    return STAGE_OF_SOURCE.get((source or "").lower(), "2")


def _bump(counts: dict[str, int], reason: str, n: int = 1) -> None:
    counts[reason] = counts.get(reason, 0) + n


def _ledger_removals(ledger: dict | None) -> dict[str, dict[str, int]]:
    """The ledger's removals by reason, attributed to their stage: Stage 4b for
    the alias merge, Stage 4 for everything else (dropped rows, refused edges)."""
    out: dict[str, dict[str, int]] = {"4": {}, "4b": {}}
    if not ledger or not isinstance(ledger, dict):
        return out
    for e in ledger.get("entities") or []:
        if isinstance(e, dict) and e.get("outcome") == "dropped":
            _bump(out["4"], str(e.get("reason") or "sans_raison"))
    for r in ledger.get("relationships") or []:
        if isinstance(r, dict) and r.get("outcome") == "dropped":
            reason = str(r.get("reason") or "sans_raison")
            _bump(out["4b" if reason in _ALIAS_MERGE_REASONS else "4"], reason)
    for r in ledger.get("removed") or []:
        if isinstance(r, dict):
            reason = str(r.get("reason") or "sans_raison")
            _bump(out["4b" if reason in _ALIAS_MERGE_REASONS else "4"], reason)
    for f in ledger.get("refused") or []:
        if isinstance(f, dict):
            _bump(out["4"], "refused:" + str(f.get("reason") or "sans_raison"))
    return out


def stage_volumes(stages: list[dict] | None, ledger: dict | None = None) -> list[dict]:
    """One row per stage of a stage report, in pipeline order.

    Each row: `stage`, `label`, `status`, `reason`, `seconds`, the stage's own
    `counts`, `out` (its output count when the stage records one) and `removed`
    (what the stage removed, by reason — Stage 2's regex refusals, the gazetteer's
    ordinary-word policy, Stage 3b's hallucination filter, 3d/3f's holds and
    refusals, and the ledger's Stage 4 / 4b removals).  A stage that did not run
    keeps its row with its status and reason, so a skipped stage is visible too.
    """
    from pipeline.orchestrator import STAGE_LABELS, STAGES

    by_stage = {str(s.get("stage")): s for s in stages or [] if isinstance(s, dict)}
    ledger_removed = _ledger_removals(ledger)
    rows = []
    for sid in STAGES:
        s = by_stage.get(sid)
        if s is None:
            continue
        # The stored stage report nests the counts under "counts" (StageOutcome.as_dict
        # merges only the details flat); merge them with any int left at the root.
        counts = {k: v for k, v in s.items() if isinstance(v, int) and not isinstance(v, bool)}
        nested = s.get("counts")
        if isinstance(nested, dict):
            counts.update({k: v for k, v in nested.items()
                           if isinstance(v, int) and not isinstance(v, bool)})
        removed: dict[str, int] = {}
        if sid == "2":
            for reason, n in (s.get("discarded_iocs") or {}).items():
                removed[str(reason)] = int(n)
        elif sid == "2b":
            for k, v in counts.items():
                if k.startswith("policy_"):
                    removed[k] = v
        elif sid in ("3", "3doc"):
            # #967: the hallucination filter's removals, under the stage that ran them.
            for d in s.get("dropped_by_3b") or []:
                if isinstance(d, dict):
                    # the synthetic trace_truncated entry stands for `count` removals
                    n = d.get("count")
                    _bump(removed, str(d.get("reason") or "sans_raison"),
                          n if isinstance(n, int) and not isinstance(n, bool) else 1)
            if sid == "3" and counts.get("ioc_omitted"):
                _bump(removed, "ioc_omitted", counts["ioc_omitted"])
        elif sid in ("3d", "3i") and counts.get("held"):
            removed["held_for_review"] = counts["held"]
        elif sid == "3f" and counts.get("rejected"):
            removed["rejected_by_selection"] = counts["rejected"]
        elif sid == "4":
            # ADR-0117: what the report's extraction scope took out before Stage 4,
            # by STIX type (counts only, no values).
            scope = s.get("extraction_scope")
            if isinstance(scope, dict):
                for stix_type, n in (scope.get("removed") or {}).items():
                    removed[f"out_of_scope:{stix_type}"] = int(n)
                if scope.get("relationships_removed"):
                    removed["out_of_scope:relationship"] = int(scope["relationships_removed"])
        for reason, n in ledger_removed.get(sid, {}).items():
            removed[reason] = removed.get(reason, 0) + n
        out = None
        for key in _OUTPUT_KEY.get(sid, ()):
            if key in counts:
                out = counts[key]
                break
        rows.append({
            "stage": sid,
            "label": STAGE_LABELS.get(sid, sid),
            "status": s.get("status"),
            "reason": s.get("reason") or "",
            "seconds": s.get("seconds"),
            "out": out,
            "removed": dict(sorted(removed.items())),
            "counts": counts,
        })
    return rows


def audit_removals(stages: list[dict] | None, ledger: dict | None = None) -> list[str]:
    """Every removal in the two journals that carries no reason, as a message.

    Empty when nothing was removed without a reason (the issue's invariant: no
    stage removes an element silently).  Checks the ledger's dropped entities and
    relationships, its `removed` and `refused` lists, and the Stage 3b trace in
    the stage report.
    """
    problems: list[str] = []
    if not isinstance(ledger, dict):
        ledger = None
    for e in (ledger or {}).get("entities") or []:
        if isinstance(e, dict) and e.get("outcome") == "dropped" and not e.get("reason"):
            problems.append(f"ledger: entity {e.get('value')!r} ({e.get('entity_type')}) dropped without a reason")
    for r in (ledger or {}).get("relationships") or []:
        if isinstance(r, dict) and r.get("outcome") == "dropped" and not r.get("reason"):
            problems.append(f"ledger: relationship {r.get('source_value')!r} {r.get('relationship_type')} "
                            f"{r.get('target_value')!r} dropped without a reason")
    for r in (ledger or {}).get("removed") or []:
        if isinstance(r, dict) and not r.get("reason"):
            problems.append(f"ledger: {r.get('kind')} {r.get('stix_id') or r.get('name')!r} removed without a reason")
    for f in (ledger or {}).get("refused") or []:
        if isinstance(f, dict) and not f.get("reason"):
            problems.append(f"ledger: refused edge {f.get('source_ref')} {f.get('relationship_type')} "
                            f"{f.get('target_ref')} without a reason")
    for s in stages or []:
        if not isinstance(s, dict):
            continue
        for d in s.get("dropped_by_3b") or []:
            if isinstance(d, dict) and not d.get("reason"):
                problems.append(f"stage 3b: {d.get('kind')} {d.get('value') or d.get('triple')!r} "
                                "dropped without a reason")
    return problems


def aggregate_volumes(rows_per_doc: list[list[dict]]) -> list[dict]:
    """Sum per-stage rows over documents: `documents`, `out` and `removed` totals."""
    acc: dict[str, dict[str, Any]] = {}
    for rows in rows_per_doc:
        for r in rows:
            a = acc.setdefault(r["stage"], {"stage": r["stage"], "label": r.get("label", r["stage"]),
                                             "status": {}, "out": 0, "removed": {}, "documents": 0})
            a["documents"] += 1
            status = str(r.get("status"))
            a["status"][status] = a["status"].get(status, 0) + 1
            if isinstance(r.get("out"), int):
                a["out"] += r["out"]
            for reason, n in (r.get("removed") or {}).items():
                a["removed"][reason] = a["removed"].get(reason, 0) + n
    return [{"stage": s, "label": v["label"], "status": dict(sorted(v["status"].items())),
             "documents": v["documents"], "out": v["out"],
             "removed": dict(sorted(v["removed"].items()))} for s, v in acc.items()]
