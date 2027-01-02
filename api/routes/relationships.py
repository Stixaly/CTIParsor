"""Relationship routes of a job (/api/jobs/{job_id}/relationships): list, create, edit and delete, with the
valid relationship types."""
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Response
from psycopg.errors import ForeignKeyViolation
from pydantic import BaseModel, Field, field_validator

from api.db import _lock, get_conn, now_iso, transaction
from api.logging_config import get_logger, one_line
from api.response_models.relationships import (
    RelationshipBulkResult,
    RelationshipDeleted,
    RelationshipOut,
)
from api.routes._common import renew_retention, require_job, retry_on_deadlock, storable_text
from models.schemas import STIX_RELATIONSHIP_TYPES, EntityType, assertion_from_json, assertion_to_json, coerce_assertion
from pipeline import baseline_stix, decisions
from pipeline.generic_relations import GENERIC_VERB, is_generic_hold
from pipeline.temporal import (
    TemporalAssertion,
    analyst_assertion,
    display_bounds,
    legacy_assertions,
    mark_conflicts,
    times_from_json,
    times_to_json,
    window,
)

router = APIRouter(prefix="/api/jobs/{job_id}/relationships", tags=["relationships"])

logger = get_logger(__name__)

_IMPORTED_ROW: dict[int | str, dict[str, Any]] = {409: {
    "description": "A row imported from the analyst's STIX bundle (ADR-0090) cannot be edited or deleted: accept "
                   "or reject it. Also: a held claim cannot be accepted in a bulk (ADR-0082)."}}

# Sorted list of every STIX 2.1 relationship type the pipeline can emit, so the
# manual add/edit API accepts the same verbs the builder produces (previously a
# hardcoded 11-type subset rejected valid edges like "communicates-with").
VALID_REL_TYPES = sorted(STIX_RELATIONSHIP_TYPES)


_VALID_LABELS = {"observed", "reported", "assessed", "inferred", "gap"}


class RelPatch(BaseModel):
    accepted: bool | None = None
    source_value: str | None = None
    relationship_type: str | None = None
    target_value: str | None = None
    evidence_text: str | None = None
    evidence_label: str | None = None
    # The analyst's start / end of the relationship (ADR-0063 §9), at the
    # precision they typed: "2023", "2023-03", "2023-03-12", "March 2023", a
    # timestamp with its offset — or '' / null to clear that bound.
    start_time: str | None = None
    stop_time: str | None = None
    # ADR-0058 — see EntityPatch.decision_origin.
    decision_origin: str = decisions.HUMAN
    # ADR-0119 (#954): the assertion status to store; values whitelisted and
    # text capped by coerce_assertion.  Sent explicitly as null clears it.
    assertion: dict | None = None

    @field_validator("source_value", "relationship_type", "target_value", "evidence_text",
                     "evidence_label", "start_time", "stop_time")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: str | None) -> str | None:
        # PostgreSQL refuses these: a 422 here, a 500 at the write otherwise (#494, #525).
        return storable_text(v)

    @field_validator("assertion")
    @classmethod
    def _assertion_storable(cls, v: dict | None) -> dict | None:
        if v is None:
            return None
        return {k: storable_text(x) if isinstance(x, str) else x for k, x in v.items()}


class RelBulk(BaseModel):
    ids: list[str]
    action: str                    # "accept" | "reject" | "reset"

    @field_validator("ids")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: list[str]) -> list[str]:
        # PostgreSQL refuses these in an id too: a 422 here, a 500 at the UPDATE otherwise (#758).
        for rel_id in v:
            storable_text(rel_id)
        return v


# A review group is every row that shares a target; the largest measured on
# the 7 real reports was 6.  The cap keeps one call to one bounded statement.
_BULK_MAX = 500


class RelCreate(BaseModel):
    source_value: str
    relationship_type: str
    target_value: str
    # The scale the store and the STIX export use (0 to 1; the export multiplies by 100).
    confidence: float = Field(0.8, ge=0, le=1, allow_inf_nan=False)
    evidence_text: str | None = None
    evidence_label: str = "reported"
    start_time: str | None = None
    stop_time: str | None = None
    # ADR-0119 (#954): the assertion status of the new row; whitelisted and
    # capped by coerce_assertion, NULL when absent (the explicit default).
    assertion: dict | None = None

    @field_validator("source_value", "relationship_type", "target_value", "evidence_text",
                     "evidence_label", "start_time", "stop_time")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: str | None) -> str | None:
        # PostgreSQL refuses these: a 422 here, a 500 at the write otherwise (#494, #525).
        return storable_text(v)

    @field_validator("assertion")
    @classmethod
    def _assertion_storable(cls, v: dict | None) -> dict | None:
        if v is None:
            return None
        return {k: storable_text(x) if isinstance(x, str) else x for k, x in v.items()}


def _parse_date_field(raw: str | None, field: str) -> TemporalAssertion | None:
    """One analyst bound, at the precision typed (ADR-0063 §9).

    None or an empty string clears the bound. Raises HTTPException(400) on an
    entry that is not a date, or is ambiguous ("03/04/2023") -- this is a
    direct analyst edit, so it gets an immediate, actionable error instead of
    a date nobody can export.
    """
    if raw is None or raw.strip() == "":
        return None
    role = "start" if field == "start_time" else "end"
    try:
        return analyst_assertion(role, raw)
    except ValueError as exc:
        raise HTTPException(400, f"Invalid {field}: {exc}") from exc


def _out_of_order(start: TemporalAssertion | None, stop: TemporalAssertion | None) -> bool:
    """True when the end cannot come after the start.

    Compared as windows, not strings: a start in June 2023 and an end in March
    2023 contradict each other; a start and an end both in 2023 do not.  Two
    equal instants do (STIX requires stop_time > start_time).  Offsets are
    honoured -- 2023-06-02T20:00:00+00:00 is after 2023-06-02T23:00:00+05:00.
    """
    if start is None or stop is None:
        return False
    ws, we = window(start.value), window(stop.value)
    if ws is None or we is None:
        return False
    if start.precision == "instant" and stop.precision == "instant":
        return we[0] <= ws[0]
    return ws[0] >= we[1]


def _stored_times(row) -> list[TemporalAssertion]:
    """The row's dates: its assertions, or -- for a row written before
    ADR-0063 -- its start/stop timestamps as legacy dates."""
    keys = row.keys()
    times = times_from_json(row["times_json"] if "times_json" in keys else None)
    if times:
        return times
    return legacy_assertions(row["start_time"] if "start_time" in keys else None,
                             row["stop_time"] if "stop_time" in keys else None)


def _with_bound(times: list[TemporalAssertion], role: str,
                new: TemporalAssertion | None) -> list[TemporalAssertion]:
    """An analyst setting a bound replaces every assertion of that role; an
    analyst clearing it removes them (the old columns' semantics).  Dates of
    other roles are kept."""
    kept = [a for a in times if a.role != role]
    return mark_conflicts(kept + ([new] if new is not None else []))


def _row_to_dict(row) -> dict:
    times = _stored_times(row)
    start, stop = display_bounds(times)
    return {
        "id": row["id"],
        "job_id": row["job_id"],
        "source_value": row["source_value"],
        "relationship_type": row["relationship_type"],
        "target_value": row["target_value"],
        "confidence": row["confidence"],
        "accepted": None if row["accepted"] is None else bool(row["accepted"]),
        # evidence_text / evidence_label were added via migration; guard old rows
        "evidence_text": row["evidence_text"] if "evidence_text" in row.keys() else None,
        "evidence_label": (
            row["evidence_label"]
            if "evidence_label" in row.keys() and row["evidence_label"]
            else "reported"
        ),
        # ADR-0063: the value an analyst view shows for each bound (the
        # analyst's own first, then a verified one), and every date as stored.
        "start_time": start,
        "stop_time": stop,
        "times": [a.model_dump(mode="json", exclude_none=True) for a in times],
        # ADR-0119 (#954): the assertion status; a row stored without one (NULL,
        # or a schema from before v0028) reads as the explicit default.
        "assertion": assertion_from_json(
            row["assertion_json"] if "assertion_json" in row.keys() else None
        ).model_dump(mode="json"),
        "decision_origin": row["decision_origin"],
        # ADR-0082: why the pipeline held this claim back; it ships once accepted.
        "held_reason": row["held_reason"],
        # ADR-0090: how the row relates to the analyst's STIX bundle; NULL without one.
        "enrichment_status": row["enrichment_status"],
        "baseline_stix_id": row["baseline_stix_id"],
    }


#: Ceiling of the relationships list (#1233): the route never loads more rows than this; the
#: response header X-Truncated is "true" when rows were left out.
LIST_CAP = 5000


@router.get("", response_model=list[RelationshipOut], response_model_exclude_unset=True)
def list_relationships(job_id: str, response: Response):
    """List the relationships of a job, ordered by type, at most LIST_CAP of them (#1233); the
    header X-Truncated is "true" when more rows exist. Answer 404 when the job does not exist."""
    with get_conn() as conn:
        require_job(conn, job_id)
        rows = conn.execute(
            "SELECT * FROM relationships WHERE job_id=? ORDER BY relationship_type, id LIMIT ?",
            (job_id, LIST_CAP + 1),     # one row more: its presence says the list was cut
        ).fetchall()
    if len(rows) > LIST_CAP:
        response.headers["X-Truncated"] = "true"
        rows = rows[:LIST_CAP]
    return [_row_to_dict(r) for r in rows]


@router.get("/valid-types", response_model=list[str], response_model_exclude_unset=True)
def get_valid_types(job_id: str):
    # The types are the same for every job. `job_id` comes from the router's
    # prefix: declared here, it is in the OpenAPI schema, which was otherwise
    # invalid for this path (found by tests/test_api_schema.py).
    """The relationship types that a relationship can have. The list is the same for every job."""
    return VALID_REL_TYPES


@router.post("", response_model=RelationshipOut, response_model_exclude_unset=True)
@retry_on_deadlock
def create_relationship(job_id: str, body: RelCreate):
    """Add a relationship to a job. Answer 400 for an unknown type, a blank end, or a stop_time that is not later than
    start_time."""
    if body.relationship_type not in VALID_REL_TYPES:
        raise HTTPException(400, f"Unknown relationship_type '{body.relationship_type}'. "
                                 f"Valid types: {', '.join(VALID_REL_TYPES)}")
    # A blank end names no object: the claim would be accepted with nothing to export (issue #494).
    source_value = body.source_value.strip()
    target_value = body.target_value.strip()
    if not source_value:
        raise HTTPException(400, "source_value must not be empty")
    if not target_value:
        raise HTTPException(400, "target_value must not be empty")
    with get_conn() as conn:
        require_job(conn, job_id)
    _label = body.evidence_label if body.evidence_label in _VALID_LABELS else "reported"
    _start = _parse_date_field(body.start_time, "start_time")
    _stop = _parse_date_field(body.stop_time, "stop_time")
    if _out_of_order(_start, _stop):
        raise HTTPException(400, "stop_time must be later than start_time")
    _times = [a for a in (_start, _stop) if a is not None]
    # ADR-0119 (#954): the status the analyst gave; the explicit default when absent.
    _assertion = coerce_assertion(body.assertion)
    rid = str(uuid4())
    now = now_iso()
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # An analyst drew this edge: accepted, and their decision.
                try:
                    conn.execute(
                        "INSERT INTO relationships "
                        "(id,job_id,source_value,relationship_type,target_value,"
                        "confidence,accepted,evidence_text,evidence_label,times_json,assertion_json,"
                        "decision_origin,decided_at) "
                        "VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?)",
                        (rid, job_id, source_value, body.relationship_type,
                         target_value, body.confidence, body.evidence_text, _label,
                         times_to_json(_times), assertion_to_json(_assertion), decisions.HUMAN, now),
                    )
                except ForeignKeyViolation as exc:
                    # The job was deleted after the check above: the same answer as an unknown job (#1040).
                    raise HTTPException(404, "Job not found") from exc
                conn.execute(
                    "INSERT INTO review_decisions "
                    "(job_id, target_kind, target_id, previous, accepted, origin, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (job_id, "relationship", rid, None, 1, decisions.HUMAN, now),
                )
                renew_retention(conn, job_id)
    _shown_start, _shown_stop = display_bounds(_times)
    return {
        "id": rid, "job_id": job_id, **body.model_dump(),
        "source_value": source_value, "target_value": target_value,
        "evidence_label": _label,
        "assertion": _assertion.model_dump(mode="json"),
        "start_time": _shown_start, "stop_time": _shown_stop,
        "times": [a.model_dump(mode="json", exclude_none=True) for a in _times],
        "accepted": True, "decision_origin": decisions.HUMAN, "held_reason": None,
        "enrichment_status": None, "baseline_stix_id": None,
    }


@router.post("/bulk", response_model=RelationshipBulkResult, response_model_exclude_unset=True)
@retry_on_deadlock
def bulk_update_relationships(job_id: str, body: RelBulk):
    """Accept, reject or reset the given relationships in one statement.

    The review page groups the relationships that share a target and decides a
    group in one click.  Every row is journaled as `human_bulk` (ADR-0058),
    which calibration does not read.  Ids that belong to another job are not
    touched.  Returns { updated: N, action }.
    """
    if body.action not in ("accept", "reject", "reset"):
        raise HTTPException(400, "action must be one of: accept | reject | reset")
    ids = list(dict.fromkeys(i for i in body.ids if i))
    if not ids:
        raise HTTPException(400, "ids must not be empty")
    if len(ids) > _BULK_MAX:
        raise HTTPException(400, f"at most {_BULK_MAX} ids per call")

    with get_conn() as conn:
        require_job(conn, job_id)

    accepted = {"accept": True, "reject": False, "reset": None}[body.action]
    accepted_db_val = None if accepted is None else (1 if accepted else 0)
    placeholders = ",".join("?" * len(ids))
    # A claim the pipeline held back (ADR-0082) is accepted one at a time, by
    # someone who read why: a group accept leaves it pending.
    held = " AND (held_reason IS NULL OR accepted IS NOT NULL)" if body.action == "accept" else ""
    # Keep human / human_bulk rows untouched when accepted is unchanged (#1875),
    # while still converting default / auto_policy / legacy rows to human_bulk.
    changed = (
        " AND (accepted IS DISTINCT FROM ? "
        "OR decision_origin IS NULL "
        "OR decision_origin NOT IN ('human', 'human_bulk'))"
    )
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # In the order a rebuild takes them (api/worker.py, _lock_undecided_relationships).
                conn.execute(f"SELECT id FROM relationships WHERE job_id=? AND id IN ({placeholders}) "
                             "ORDER BY id FOR UPDATE", (job_id, *ids)).fetchall()
                updated = decisions.record(
                    conn, "relationship", f"job_id=? AND id IN ({placeholders}){held}{changed}",
                    (job_id, *ids, accepted_db_val),
                    accepted=accepted, origin=decisions.HUMAN_BULK, decided_at=now_iso(),
                )
                if updated:
                    renew_retention(conn, job_id)
                else:
                    require_job(conn, job_id)   # deleted after the check above: 404, not "0 updated" (#1040)
    return {"updated": updated, "action": body.action}


@router.patch("/{rel_id}", response_model=RelationshipOut, response_model_exclude_unset=True, responses=_IMPORTED_ROW)
@retry_on_deadlock
def update_relationship(job_id: str, rel_id: str, patch: RelPatch):
    # `is not None`, not truthiness: '' used to skip this check and was stored as the verb (issue #438).
    """Change a relationship: its type, its ends, its dates or its decision. A correction (type,
    ends or dates) of a row accepted automatically makes the acceptance the analyst's. Answer 400 for an invalid
    value."""
    if patch.relationship_type is not None and patch.relationship_type not in VALID_REL_TYPES:
        raise HTTPException(400, f"Unknown relationship_type '{patch.relationship_type}'")
    if patch.decision_origin not in decisions.CLIENT_ORIGINS:
        raise HTTPException(
            400, f"decision_origin must be one of: {', '.join(sorted(decisions.CLIENT_ORIGINS))}",
        )
    # A blank end, sent as a value, is refused as on create (issue #494); an absent one is a partial patch.
    if patch.source_value is not None and not patch.source_value.strip():
        raise HTTPException(400, "source_value must not be empty")
    if patch.target_value is not None and not patch.target_value.strip():
        raise HTTPException(400, "target_value must not be empty")

    if patch.accepted is True and patch.decision_origin == decisions.HUMAN_BULK:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT accepted, held_reason FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
            ).fetchone()
        if row and decisions.held_from_bulk_accept(row, patch.accepted, patch.decision_origin):
            raise HTTPException(409, f"held for review ({row['held_reason']}): accept it on its own card")

    # A row imported from the analyst's STIX bundle is accepted or rejected, never
    # edited: its endpoints, verb and dates are the baseline object's (ADR-0090).
    # A date counts as an edit whenever it is sent.
    edited = {"source_value", "relationship_type", "target_value", "start_time", "stop_time"}
    corrected = names_the_link = False
    if edited & patch.model_fields_set:
        with get_conn() as conn:
            current = conn.execute(
                "SELECT enrichment_status, source_value, relationship_type, target_value, accepted, decision_origin, "
                "held_reason FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
            ).fetchone()
        if current and current["enrichment_status"] in baseline_stix.IMPORTED and (
                {"start_time", "stop_time"} & patch.model_fields_set
                or (patch.source_value is not None and patch.source_value.strip() != current["source_value"])
                or (patch.relationship_type is not None and patch.relationship_type != current["relationship_type"])
                or (patch.target_value is not None and patch.target_value.strip() != current["target_value"])):
            raise HTTPException(409, "row from the analyst's STIX bundle: accept or reject it")
        # Correcting a row accepted automatically is reading it: a real change that states no
        # decision makes the acceptance the analyst's, in the same write (decisions.edit_confirms).
        # Naming the relationship of a row held as a generic link answers the question it was
        # held for (ADR-0146): one gesture, on its own card.
        names_the_link = (bool(current) and current["accepted"] is None and is_generic_hold(current["held_reason"])
                          and patch.relationship_type not in (None, GENERIC_VERB, current["relationship_type"]))
        corrected = bool(current) and decisions.edit_confirms(current) and (
            bool({"start_time", "stop_time"} & patch.model_fields_set)
            or any(sent is not None and sent.strip() != current[field] for field, sent in (
                ("source_value", patch.source_value), ("relationship_type", patch.relationship_type),
                ("target_value", patch.target_value))))

    # Build dynamic SET clause from whichever fields were sent
    updates: list[str] = []
    values: list = []

    if "source_value" in patch.model_fields_set and patch.source_value is not None:
        updates.append("source_value=?")
        values.append(patch.source_value.strip())
    if "relationship_type" in patch.model_fields_set and patch.relationship_type is not None:
        updates.append("relationship_type=?")
        values.append(patch.relationship_type)
    if "target_value" in patch.model_fields_set and patch.target_value is not None:
        updates.append("target_value=?")
        values.append(patch.target_value.strip())
    # `accepted` is a decision (ADR-0058), written through decisions.record below.
    decide = "accepted" in patch.model_fields_set
    accepted, origin = patch.accepted, patch.decision_origin
    confirms = corrected and not decide
    if confirms:
        decide, accepted, origin = True, True, decisions.HUMAN_BULK
    names_the_link = names_the_link and not decide
    if names_the_link:
        decide, accepted, origin = True, True, decisions.HUMAN_BULK
    if "evidence_text" in patch.model_fields_set:
        updates.append("evidence_text=?")
        values.append(patch.evidence_text)
    if "evidence_label" in patch.model_fields_set and patch.evidence_label is not None:
        if patch.evidence_label not in _VALID_LABELS:
            raise HTTPException(400, f"Unknown evidence_label '{patch.evidence_label}'. "
                                     f"Valid: {', '.join(sorted(_VALID_LABELS))}")
        updates.append("evidence_label=?")
        values.append(patch.evidence_label)
    # ADR-0119 (#954): the assertion status — whitelisted and capped by
    # coerce_assertion; sent as null clears the stored one.
    if "assertion" in patch.model_fields_set:
        _assertion = coerce_assertion(patch.assertion) if patch.assertion is not None else None
        updates.append("assertion_json=?")
        values.append(assertion_to_json(_assertion))
    _wants_date_update = (
        "start_time" in patch.model_fields_set or "stop_time" in patch.model_fields_set
    )

    if not updates and not _wants_date_update and not decide:
        with get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
            ).fetchone()
            if not row:
                raise HTTPException(404, "Relationship not found")
        return _row_to_dict(row)

    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                if _wants_date_update:
                    # Only one bound may be patched at a time -- fetch the other so
                    # the STIX 2.1 stop_time > start_time constraint is checked
                    # against the value that will actually be stored, not just
                    # the one in this PATCH. Read and validated inside the
                    # transaction, under the row lock (FOR UPDATE), not before it:
                    # `_lock` is per process, and two PATCHes on the two bounds of
                    # one relationship from two API processes could otherwise each
                    # read the same pre-write row, each validate cleanly against
                    # now-stale data, and the second UPDATE of times_json would drop
                    # the first bound. The second PATCH waits here for the first to
                    # commit, then reads what it stored. An HTTPException raised
                    # below rolls the transaction back and releases the row.
                    existing = conn.execute(
                        "SELECT * FROM relationships WHERE id=? AND job_id=? FOR UPDATE",
                        (rel_id, job_id),
                    ).fetchone()
                    if not existing:
                        raise HTTPException(404, "Relationship not found")
                    times = _stored_times(existing)
                    if "start_time" in patch.model_fields_set:
                        times = _with_bound(times, "start",
                                            _parse_date_field(patch.start_time, "start_time"))
                    if "stop_time" in patch.model_fields_set:
                        times = _with_bound(times, "end",
                                            _parse_date_field(patch.stop_time, "stop_time"))
                    # The pair the export would see: the analyst's own bound when
                    # there is one, else a verified one.
                    def _effective(role: str) -> TemporalAssertion | None:
                        mine = [a for a in times if a.role == role and a.origin == "analyst"]
                        ok = [a for a in times if a.role == role and a.status == "verified"]
                        pool = mine or ok
                        return pool[0] if pool else None
                    if _out_of_order(_effective("start"), _effective("end")):
                        raise HTTPException(400, "stop_time must be later than start_time")
                    # The legacy columns are folded into the assertions above and
                    # cleared, so a row has one source of dates.
                    updates += ["times_json=?", "start_time=?", "stop_time=?"]
                    values += [times_to_json(times), None, None]

                values.extend([rel_id, job_id])
                if updates:
                    result = conn.execute(
                        f"UPDATE relationships SET {', '.join(updates)} WHERE id=? AND job_id=?",
                        values,
                    )
                    if result.rowcount == 0:
                        raise HTTPException(404, "Relationship not found")
                decided = 0
                if decide:
                    # What was read above, repeated in the write: a decision landed in between stands.
                    unread = decisions.STILL_UNREAD if confirms else "accepted IS NULL" if names_the_link else ""
                    # A grouped accept never takes a held row, also one the worker held since the check above (#1572).
                    grouped = patch.accepted is True and patch.decision_origin == decisions.HUMAN_BULK
                    if grouped:
                        unread = "(held_reason IS NULL OR accepted IS NOT NULL)"
                    where = "id=? AND job_id=?" + (f" AND {unread}" if unread else "")
                    rec_params: tuple[Any, ...] = (rel_id, job_id)
                    if not confirms and not names_the_link and origin == decisions.HUMAN_BULK:
                        accepted_db_val = None if accepted is None else (1 if accepted else 0)
                        where += " AND accepted IS DISTINCT FROM ?"
                        rec_params = (rel_id, job_id, accepted_db_val)
                    decided = decisions.record(
                        conn, "relationship", where, rec_params,
                        accepted=accepted, origin=origin,
                        decided_at=now_iso(),
                    )
                    if decided == 0:
                        existing_row = conn.execute(
                            "SELECT accepted, held_reason FROM relationships WHERE id=? AND job_id=?",
                            (rel_id, job_id),
                        ).fetchone()
                        if existing_row is None:
                            raise HTTPException(404, "Relationship not found")
                        if grouped and existing_row["held_reason"] is not None and existing_row["accepted"] is None:
                            raise HTTPException(
                                409,
                                f"held for review ({existing_row['held_reason'] or 'until now'}): "
                                "accept it on its own card",
                            )
                if updates or decided:
                    renew_retention(conn, job_id)
            updated = conn.execute(
                "SELECT * FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
            ).fetchone()
    return _row_to_dict(updated)


@router.delete("/{rel_id}", response_model=RelationshipDeleted, response_model_exclude_unset=True,
               responses=_IMPORTED_ROW)
def delete_relationship(job_id: str, rel_id: str):
    """Delete a relationship. Answer 409 for a row of the analyst's STIX bundle, which can only be rejected, and 404
    when it does not exist."""
    with _lock:
        with get_conn() as conn:
            # A deleted row could no longer say whether the baseline object leaves the bundle.
            row = conn.execute(
                "SELECT enrichment_status FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
            ).fetchone()
            if row and row["enrichment_status"] in baseline_stix.IMPORTED:
                raise HTTPException(409, "row from the analyst's STIX bundle: reject it instead")
            with transaction(conn):
                result = conn.execute(
                    "DELETE FROM relationships WHERE id=? AND job_id=?", (rel_id, job_id)
                )
                if result.rowcount == 0:
                    raise HTTPException(404, "Relationship not found")
                renew_retention(conn, job_id)
    return {"deleted": rel_id}


# ── Graph edition: merge and split of entities (#704, ADR-0126) ────────────
#
# Relationships reference entities by VALUE, so a merge rewires every edge
# whose source_value / target_value is the absorbed entity's value, and a split
# re-points the chosen edges at a new (or existing) entity.  Both run in one
# transaction under `_lock`, and both take `expected_revision`: the job's
# `review_revision` as the caller saw it.  The revision is read FOR UPDATE, so
# a second session whose write landed in between gets a 409 naming the
# conflict, never a silent overwrite.

_VALID_ENTITY_TYPES = {e.value for e in EntityType}

# Same bound as the bulk decide: one call rewires a bounded set of rows.
_GRAPH_OP_MAX = 500

_CONFLICT_ROW: dict[int | str, dict[str, Any]] = {409: {
    "description": "Conflict: the review rows changed since the caller loaded them (expected_revision), the two "
                   "entities' types differ (alias collision), or a row of the analyst's STIX bundle (ADR-0090) "
                   "would be modified or orphaned. Nothing was changed."}}


class GraphMergeIn(BaseModel):
    keep_id: str
    absorb_id: str
    # CAS token: jobs.review_revision as the analyst's view was loaded.  Omit to
    # skip the check (the lock still serializes the write itself).
    expected_revision: int | None = None

    @field_validator("keep_id", "absorb_id")
    @classmethod
    def _storable(cls, v: str | None) -> str | None:
        return storable_text(v)


class GraphMergeOut(BaseModel):
    keep_id: str
    absorb_id: str
    absorbed_value: str
    # Relationship ids whose source_value or target_value was rewired to the kept value.
    rewired: list[str]
    # Rewired rows that became self-loops (kept value on both ends) and were deleted.
    dropped_self_loops: list[str]
    # Groups of rows that now share (source, type, target): left in place, reported.
    duplicates: list[list[str]]
    # Baseline rows referencing the absorbed value that were already rejected: left untouched.
    skipped_imported: list[str]
    # The job's review_revision after the merge.
    revision: int


class GraphSplitIn(BaseModel):
    entity_id: str
    new_value: str
    new_entity_type: str
    # Relationship ids to re-point at the new entity; each must touch the split entity.
    move_relationship_ids: list[str] = Field(default_factory=list)
    expected_revision: int | None = None

    @field_validator("entity_id", "new_value", "new_entity_type")
    @classmethod
    def _storable(cls, v: str | None) -> str | None:
        return storable_text(v)

    @field_validator("move_relationship_ids")
    @classmethod
    def _storable_ids(cls, v: list[str]) -> list[str]:
        for rid in v:
            storable_text(rid)
        return v


class GraphSplitOut(BaseModel):
    entity_id: str
    # The entity the moved edges now point at: a new row, or an existing one with the same value and type.
    target_id: str
    created: bool
    moved: list[str]
    duplicates: list[list[str]]
    revision: int


def _revision_for_update(conn, job_id: str) -> int:
    """The job's review_revision, read under a row lock so a concurrent writer's
    trigger bump cannot land between this read and our writes: any committed
    change to the job's entities or relationships is either already visible here
    (and fails the caller's expected_revision) or blocks on this lock until we
    commit.  HTTPException(404, "Job not found") when the job no longer exists —
    deleted between the route's plain read and this lock (#1138): the same answer
    require_job gives, never a revision of 0 behind a misleading 409 or a 500."""
    row = conn.execute(
        "SELECT review_revision FROM jobs WHERE id=? FOR UPDATE", (job_id,)
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Job not found")
    return int(row["review_revision"])


def _require_revision(conn, job_id: str, expected: int | None) -> None:
    # The signature is historic: tests wrap this helper and call it with exactly
    # (conn, job_id, expected) (tests/test_graph_op_deleted_report_issue_1138.py).
    current = _revision_for_update(conn, job_id)
    if expected is None:
        # #1239: the client sent no CAS token (its bundle-status request failed), so this
        # merge/split runs without a conflict check and could overwrite another analyst's
        # changes silently.  The contract keeps expected_revision optional — other API
        # clients rely on it — so the write is still allowed, but it must not pass
        # silently: it is logged.  The graph UI refuses to send a tokenless merge/split.
        logger.warning(
            "merge/split on job %s without expected_revision (current revision %s): applied "
            "without a conflict check (#1239)",
            one_line(job_id), current,
        )
    elif expected != current:
        raise HTTPException(
            409,
            f"conflict: another session changed this report's review rows since you loaded them "
            f"(expected revision {expected}, current {current}); reload and retry",
        )


def _imported_placeholders() -> str:
    return ",".join("?" * len(baseline_stix.IMPORTED))


def _not_imported_sql() -> str:
    return f"(enrichment_status IS NULL OR enrichment_status NOT IN ({_imported_placeholders()}))"


def _imported_touching(conn, job_id: str, value: str) -> tuple[list[str], list[str]]:
    """Baseline relationship rows referencing `value`, split into the ones that
    would still ship (accepted is not 0) and the already-rejected ones."""
    rows = conn.execute(
        f"SELECT id, COALESCE(accepted, 1) AS acc FROM relationships "
        f"WHERE job_id=? AND (lower(btrim(source_value))=lower(btrim(?)) "
        f"OR lower(btrim(target_value))=lower(btrim(?))) "
        f"AND enrichment_status IN ({_imported_placeholders()})",
        (job_id, value, value, *baseline_stix.IMPORTED),
    ).fetchall()
    shipping = sorted(r["id"] for r in rows if r["acc"] != 0)
    rejected = sorted(r["id"] for r in rows if r["acc"] == 0)
    return shipping, rejected


def _duplicate_groups(conn, job_id: str) -> list[list[str]]:
    """Groups of shippable rows (accepted is not 0) sharing source, verb and
    target — compared lowercased, as Stage 4 resolves them."""
    rows = conn.execute(
        "SELECT array_agg(id ORDER BY id) AS ids FROM relationships "
        "WHERE job_id=? AND COALESCE(accepted, 1)<>0 "
        "GROUP BY lower(btrim(source_value)), lower(relationship_type), lower(btrim(target_value)) "
        "HAVING count(*)>1",
        (job_id,),
    ).fetchall()
    return [sorted(r["ids"]) for r in rows]


def _journal_graph_op(conn, job_id: str, kind: str, target_id: str) -> None:
    conn.execute(
        "INSERT INTO review_decisions "
        "(job_id, target_kind, target_id, previous, accepted, origin, created_at) "
        "VALUES (?,?,?,NULL,NULL,?,?)",
        (job_id, kind, target_id, decisions.HUMAN, now_iso()),
    )


@router.post("/merge", response_model=GraphMergeOut, response_model_exclude_unset=True,
             responses=_CONFLICT_ROW)
def merge_entities(job_id: str, body: GraphMergeIn):
    """Merge the entity `absorb_id` into `keep_id` (ADR-0126): every relationship
    referencing the absorbed value is rewired to the kept value — in and out —
    rows that would become self-loops are deleted and reported, the absorbed
    row is deleted, and the operation is journaled.  Answer 400 for a self-merge,
    404 for an unknown entity, and 409 for a type mismatch, a baseline row, a
    shipping baseline edge, or a stale expected_revision; in every refusal
    nothing is changed."""
    if body.keep_id == body.absorb_id:
        raise HTTPException(400, "keep_id and absorb_id must differ")
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                require_job(conn, job_id)
                # (#1271) Take the job's row lock BEFORE reading the entities: with
                # expected_revision omitted (None), a concurrent edit must not slip
                # between the read and the lock.
                _require_revision(conn, job_id, body.expected_revision)
                keep = conn.execute(
                    "SELECT * FROM entities WHERE id=? AND job_id=?", (body.keep_id, job_id)
                ).fetchone()
                absorb = conn.execute(
                    "SELECT * FROM entities WHERE id=? AND job_id=?", (body.absorb_id, job_id)
                ).fetchone()
                if not keep:
                    raise HTTPException(404, "Keep entity not found")
                if not absorb:
                    raise HTTPException(404, "Entity to absorb not found")
                # ADR-0090: a row of the analyst's STIX bundle is accepted or rejected, never deleted.
                if absorb["enrichment_status"] in baseline_stix.IMPORTED:
                    raise HTTPException(
                        409,
                        f"'{absorb['value']}' is a row of your STIX bundle (ADR-0090): "
                        f"accept or reject it, do not merge it",
                    )
                if keep["entity_type"] != absorb["entity_type"]:
                    raise HTTPException(
                        409,
                        f"alias collision: '{keep['value']}' is {keep['entity_type']} but "
                        f"'{absorb['value']}' is {absorb['entity_type']}; edit one of them first",
                    )
                shipping, rejected = _imported_touching(conn, job_id, absorb["value"])
                if shipping:
                    shown = ", ".join(shipping[:10]) + ("…" if len(shipping) > 10 else "")
                    raise HTTPException(
                        409,
                        f"{len(shipping)} relationship(s) of your STIX bundle reference "
                        f"'{absorb['value']}' and cannot be rewired ({shown}); reject them first",
                    )
                # Edges that the merge would turn into self-loops (absorb→absorb,
                # absorb→keep, keep→absorb, compared trimmed+lower-cased) say nothing —
                # Stage 4 drops self-loops at export — so they are deleted first and
                # reported.  Set-based, no id list: one statement whatever the count.
                av, kv = str(absorb["value"]), str(keep["value"])
                cur = conn.execute(
                    f"DELETE FROM relationships WHERE job_id=? AND {_not_imported_sql()} AND ("
                    "(lower(btrim(source_value))=lower(btrim(?)) AND lower(btrim(target_value))=lower(btrim(?)))"
                    " OR (lower(btrim(source_value))=lower(btrim(?)) AND lower(btrim(target_value))=lower(btrim(?)))"
                    " OR (lower(btrim(source_value))=lower(btrim(?)) AND lower(btrim(target_value))=lower(btrim(?)))"
                    ") RETURNING id",
                    (job_id, *baseline_stix.IMPORTED, av, av, av, kv, kv, av),
                )
                dropped = sorted(r["id"] for r in cur.fetchall())
                # Rewire in and out, by value (trimmed+lower-cased, as Stage 4 resolves
                # values); baseline rows are never touched — the shipping ones 409'd
                # above, the rejected ones stay as they are and are reported.
                rewired: set[str] = set()
                for col in ("source_value", "target_value"):
                    cur = conn.execute(
                        f"UPDATE relationships SET {col}=? WHERE job_id=? AND lower(btrim({col}))=lower(btrim(?)) "
                        f"AND {_not_imported_sql()} RETURNING id",
                        (keep["value"], job_id, absorb["value"], *baseline_stix.IMPORTED),
                    )
                    rewired.update(r["id"] for r in cur.fetchall())
                gone = conn.execute(
                    "DELETE FROM entities WHERE id=? AND job_id=?", (body.absorb_id, job_id)
                )
                if gone.rowcount == 0:
                    raise HTTPException(404, "Entity to absorb not found")
                _journal_graph_op(conn, job_id, "entity_merge", body.absorb_id)
                renew_retention(conn, job_id)
                revision = _revision_for_update(conn, job_id)
                duplicates = _duplicate_groups(conn, job_id)
    return {
        "keep_id": body.keep_id,
        "absorb_id": body.absorb_id,
        "absorbed_value": absorb["value"],
        "rewired": sorted(rewired),
        "dropped_self_loops": dropped,
        "duplicates": duplicates,
        "skipped_imported": rejected,
        "revision": revision,
    }


@router.post("/split", response_model=GraphSplitOut, response_model_exclude_unset=True,
             responses=_CONFLICT_ROW)
def split_entity(job_id: str, body: GraphSplitIn):
    """Split `entity_id` (ADR-0126): the listed relationships are re-pointed at
    `new_value` / `new_entity_type` — a new manual entity, or an existing one with
    the same value and type.  Answer 400 for a bad value, type, or a relationship
    id that does not touch the entity, and 409 for a baseline row, a shipping
    baseline edge among the moved ones, a value owned by another type, or a stale
    expected_revision; in every refusal nothing is changed."""
    new_value = body.new_value.strip()
    if not new_value:
        raise HTTPException(400, "new_value must not be empty")
    if body.new_entity_type not in _VALID_ENTITY_TYPES:
        raise HTTPException(400, f"Unknown entity_type '{body.new_entity_type}'")
    ids = list(dict.fromkeys(i for i in body.move_relationship_ids if i))
    if len(ids) > _GRAPH_OP_MAX:
        raise HTTPException(400, f"at most {_GRAPH_OP_MAX} relationship ids per call")
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                require_job(conn, job_id)
                # (#1271) Take the job's row lock BEFORE reading the entity: with
                # expected_revision omitted (None), a concurrent edit must not slip
                # between the read and the lock.
                _require_revision(conn, job_id, body.expected_revision)
                row = conn.execute(
                    "SELECT * FROM entities WHERE id=? AND job_id=?", (body.entity_id, job_id)
                ).fetchone()
                if not row:
                    raise HTTPException(404, "Entity not found")
                if new_value.lower() == str(row["value"]).strip().lower():
                    raise HTTPException(400, "new_value must differ from the entity's own value")
                if row["enrichment_status"] in baseline_stix.IMPORTED:
                    raise HTTPException(
                        409,
                        f"'{row['value']}' is a row of your STIX bundle (ADR-0090): "
                        f"accept or reject it, do not split it",
                    )
                if ids:
                    found = conn.execute(
                        "SELECT id, source_value, target_value, enrichment_status, accepted FROM relationships "
                        f"WHERE job_id=? AND id IN ({','.join('?' * len(ids))})",
                        (job_id, *ids),
                    ).fetchall()
                    found_ids = {r["id"] for r in found}
                    missing = [i for i in ids if i not in found_ids]
                    if missing:
                        raise HTTPException(400, f"unknown relationship ids: {', '.join(missing[:10])}")
                    v = str(row["value"]).strip().lower()
                    not_touching = [
                        r["id"] for r in found
                        if str(r["source_value"]).strip().lower() != v
                        and str(r["target_value"]).strip().lower() != v
                    ]
                    if not_touching:
                        raise HTTPException(
                            400,
                            f"relationships do not touch '{v}': {', '.join(not_touching[:10])}",
                        )
                    shipping = sorted(
                        r["id"] for r in found
                        if r["enrichment_status"] in baseline_stix.IMPORTED
                        and (r["accepted"] is None or r["accepted"] != 0)
                    )
                    if shipping:
                        raise HTTPException(
                            409,
                            f"relationships of your STIX bundle cannot be re-pointed: {', '.join(shipping[:10])}",
                        )
                    # `found` is validated above: every id exists in this job and touches the entity.
                # The target of the moved edges: an existing entity with the same
                # value and type, else a new manual row.  A value owned by another
                # type is an alias collision and is refused, not silently resolved.
                existing = conn.execute(
                    "SELECT * FROM entities WHERE job_id=? AND lower(btrim(value))=lower(btrim(?)) AND id<>?",
                    (job_id, new_value, body.entity_id),
                ).fetchall()
                same_type = [e for e in existing if e["entity_type"] == body.new_entity_type]
                if existing and not same_type:
                    other = existing[0]
                    raise HTTPException(
                        409,
                        f"alias collision: '{new_value}' already exists as {other['entity_type']}, "
                        f"not {body.new_entity_type}",
                    )
                if same_type:
                    target = same_type[0]
                    created = False
                else:
                    target_id = str(uuid4())
                    conn.execute(
                        "INSERT INTO entities (id,job_id,value,entity_type,context,confidence,mitre_id,source) "
                        "VALUES (?,?,?,?,?,1.0,NULL,'manual')",
                        (target_id, job_id, new_value, body.new_entity_type, ""),
                    )
                    target = {"id": target_id}
                    created = True
                moved: set[str] = set()
                if ids:
                    for col in ("source_value", "target_value"):
                        cur = conn.execute(
                            f"UPDATE relationships SET {col}=? WHERE job_id=? AND id IN "
                            f"({','.join('?' * len(ids))}) AND lower(btrim({col}))=lower(btrim(?)) "
                            f"AND {_not_imported_sql()} RETURNING id",
                            (new_value, job_id, *ids, row["value"], *baseline_stix.IMPORTED),
                        )
                        moved.update(r["id"] for r in cur.fetchall())
                _journal_graph_op(conn, job_id, "entity_split", body.entity_id)
                renew_retention(conn, job_id)
                revision = _revision_for_update(conn, job_id)
                duplicates = _duplicate_groups(conn, job_id)
    return {
        "entity_id": body.entity_id,
        "target_id": target["id"],
        "created": created,
        "moved": sorted(moved),
        "duplicates": duplicates,
        "revision": revision,
    }
