"""Entity routes of a job (/api/jobs/{job_id}/entities): list, create, edit, delete, and the bulk and accept-pending
actions on its entities."""
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Response
from psycopg.errors import ForeignKeyViolation
from pydantic import BaseModel, Field, field_validator, model_validator

from api.db import _lock, get_conn, now_iso, transaction
from api.logging_config import get_logger, one_line
from api.response_models.entities import (
    EntityAcceptPending,
    EntityBulkResult,
    EntityDeleted,
    EntityOut,
    MentionOut,
)
from api.routes._common import renew_retention, require_job, retry_on_deadlock, storable_text
from models.schemas import EntityType, Mention
from pipeline import baseline_stix, decisions
from pipeline.host_artifacts import unsafe_value
from pipeline.markdown_text import collapse_whitespace
from pipeline.object_mentions import _MENTION_SENTENCE_MAX, MENTION_CAP, MentionIndex, _clip, mentions_to_json

router = APIRouter(prefix="/api/jobs/{job_id}/entities", tags=["entities"])

logger = get_logger(__name__)

_IMPORTED_ROW: dict[int | str, dict[str, Any]] = {409: {
    "description": "A row imported from the analyst's STIX bundle (ADR-0090) cannot be edited or deleted: accept "
                   "or reject it. Also: a held row cannot be accepted in a bulk (ADR-0082)."}}

# Derived from the EntityType enum so it's always in sync — no need to
# maintain this list manually as new types are added to the pipeline.
VALID_TYPES = {e.value for e in EntityType}


class EntityPatch(BaseModel):
    accepted: bool | None = None
    entity_type: str | None = None
    value: str | None = None
    mitre_id: str | None = None
    # ADR-0058 — 'human' (one card) or 'human_bulk' (a group or selection
    # decided in one click).  Automatic origins are the server's to write.
    decision_origin: str = decisions.HUMAN

    @field_validator("value", "entity_type", "mitre_id")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: str | None) -> str | None:
        # PostgreSQL refuses these: a 422 here, a 500 at the UPDATE otherwise (#525).
        return storable_text(v)


class Selection(BaseModel):
    """The passage of the report an entity is created from (#1396).

    `start`/`end` are offsets into the job's `report_text`, in characters (Unicode code points,
    as in `mentions`), end excluded; `text` is what they hold, exactly as the report writes it."""

    start: int = Field(ge=0)
    end: int = Field(ge=1)
    text: str = Field(min_length=1, max_length=10_000)

    @field_validator("text")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: str) -> str | None:
        return storable_text(v)

    @model_validator(mode="after")
    def _bounds_fit_the_text(self) -> "Selection":
        if self.end - self.start != len(self.text):
            raise ValueError("end - start must be the length of text, in characters")
        if not self.text.strip():
            raise ValueError("the selection must not be blank")
        return self


class EntityCreate(BaseModel):
    value: str
    entity_type: str
    context: str = ""
    # The scale the store and the STIX export use (0 to 1; the export multiplies by 100).
    confidence: float = Field(1.0, ge=0, le=1, allow_inf_nan=False)
    mitre_id: str | None = None
    # Where the analyst read it.  Without it the entity has no citation: none is made up.
    selection: Selection | None = None

    @field_validator("value", "entity_type", "context", "mitre_id")
    @classmethod
    def _no_nul_or_lone_surrogate(cls, v: str | None) -> str | None:
        # PostgreSQL refuses these: a 422 here, a 500 at the INSERT otherwise (#495, #525).
        return storable_text(v)


class BulkPatch(BaseModel):
    entity_type: str               # e.g. "malware"
    action: str                    # "accept" | "reject" | "reset"
    scope: str = "pending"         # "pending" → only NULL rows | "all" → every row of that type


def _row_to_dict(row) -> dict:
    from pipeline.object_mentions import mentions_from_json
    return {
        "id": row["id"],
        "job_id": row["job_id"],
        "value": row["value"],
        "entity_type": row["entity_type"],
        "context": row["context"],
        "confidence": row["confidence"],
        "mitre_id": row["mitre_id"],
        "accepted": None if row["accepted"] is None else bool(row["accepted"]),
        "source": row["source"],
        "decision_origin": row["decision_origin"],
        "control_sample": bool(row["control_sample"]),
        # ADR-0082: why the pipeline held this row back; it ships once accepted.
        "held_reason": row["held_reason"],
        "type_quote": row["evidence_text"] if row["entity_type"] in decisions.TYPE_CHECKED else None,
        # ADR-0090: how the row relates to the analyst's STIX bundle; NULL without one.
        "enrichment_status": row["enrichment_status"],
        "baseline_stix_id": row["baseline_stix_id"],
        # #966: every mention of the entity as spans of the report's original
        # text (column added by migration 25; guard a row from an older store).
        "mentions": [MentionOut.model_validate(m.model_dump()) for m in
                     mentions_from_json(row["mentions_json"] if "mentions_json" in row.keys() else None)],
    }


def _refuse_unsafe_command_line(entity_type: str | None, value: str | None) -> None:
    """A command line holds what extraction can hold (ADR-0124, #974 round 2): a control, format,
    surrogate or other blank character is a 400, before anything is written. Other types are unchanged."""
    if entity_type == "command_line" and value is not None and unsafe_value(value):
        raise HTTPException(
            400, "a command_line must not hold a control, bidi, zero-width or surrogate character (tab is allowed)",
        )


def _check_origin(origin: str) -> None:
    if origin not in decisions.CLIENT_ORIGINS:
        raise HTTPException(
            400, f"decision_origin must be one of: {', '.join(sorted(decisions.CLIENT_ORIGINS))}",
        )


def _not_imported_sql() -> str:
    """Same guard as api.routes.relationships: rows of the analyst's STIX bundle
    (ADR-0090) are never rewired."""
    return f"(enrichment_status IS NULL OR enrichment_status NOT IN ({', '.join('?' * len(baseline_stix.IMPORTED))}))"


#: Ceiling of the entities list (#1233): the route never loads more rows than this; the response
#: header X-Truncated is "true" when rows were left out.
LIST_CAP = 5000


def _refuse_truncated_list(conn, job_id: str, what: str, eligible: int | None = None) -> None:
    """#1402: the list route never sends more than LIST_CAP rows, and X-Truncated says when it cut.
    A bulk action whose perimeter the analyst could not see in full would silently cover rows that
    were never announced (the button said 5 000, the UPDATE touched 5 001), so it is refused: a 409
    carrying the server-side total, and not one row written. The audit middleware records the
    refused POST (audit_events + the ctiparsor.audit log); the refusal is logged here as well."""
    row = conn.execute("SELECT count(*) AS n FROM entities WHERE job_id=?", (job_id,)).fetchone()
    total = int(row["n"])
    if total <= LIST_CAP:
        return
    detail: dict[str, Any] = {
        "error": "entity_list_truncated",
        "message": (
            f"the entity list is capped at {LIST_CAP} rows and this report holds {total}; "
            f"{what} is refused while the list is incomplete — nothing was written"
        ),
        "total": total,
        "cap": LIST_CAP,
    }
    if eligible is not None:
        detail["eligible"] = eligible
    logger.warning(
        "[1402] refused %s on job %s: the entity list is truncated (%s rows > LIST_CAP=%s); nothing written",
        one_line(what), one_line(job_id), total, LIST_CAP,
    )
    raise HTTPException(409, detail=detail)


@router.get("", response_model=list[EntityOut], response_model_exclude_unset=True)
def list_entities(job_id: str, response: Response):
    """List the entities of a job, ordered by type and value, at most LIST_CAP of them (#1233); the
    header X-Truncated is "true" when more rows exist. Answer 404 when the job does not exist."""
    with get_conn() as conn:
        require_job(conn, job_id)
        rows = conn.execute(
            "SELECT * FROM entities WHERE job_id=? ORDER BY entity_type, value, id LIMIT ?",
            (job_id, LIST_CAP + 1),     # one row more: its presence says the list was cut
        ).fetchall()
    if len(rows) > LIST_CAP:
        response.headers["X-Truncated"] = "true"
        rows = rows[:LIST_CAP]
    return [_row_to_dict(r) for r in rows]


def _selected_mentions(report_text: str | None, body: EntityCreate) -> list[Mention]:
    """The mentions of an entity created from a selection: the selected passage first, which is its
    proof whatever name it is given, then the other occurrences of its value. A selection the
    report does not hold at that place is a 409: no other occurrence is taken instead."""
    chosen = body.selection
    if chosen is None:
        return []
    if report_text is None or report_text[chosen.start:chosen.end] != chosen.text:
        raise HTTPException(
            409, "the selection is not what the report holds at this place: reload the report and select it again",
        )
    index = MentionIndex(report_text)
    passage = collapse_whitespace(chosen.text)
    sentence = index.sentence_of(chosen.start, chosen.end)
    if passage not in sentence:         # it runs over several sentences, or far into a long one
        sentence = _clip(passage, _MENTION_SENTENCE_MAX)
    others = [Mention(start=start, end=end, sentence=index.sentence_of(start, end))
              for start, end in index.spans(body.value, entity_type=body.entity_type)[:MENTION_CAP]
              if end <= chosen.start or start >= chosen.end]
    return [Mention(start=chosen.start, end=chosen.end, sentence=sentence), *others][:MENTION_CAP]


@router.post("", response_model=EntityOut, response_model_exclude_unset=True, responses={409: {
    "description": "The selection is not what the report holds at this place: nothing was written."}})
def create_entity(job_id: str, body: EntityCreate):
    """Add an entity to a job; its source is manual. With `selection`, the passage it was read in becomes
    its first mention. Answer 400 for an unknown type or an empty value, and 409 when the report does
    not hold the selected text at that place."""
    if body.entity_type not in VALID_TYPES:
        raise HTTPException(400, f"Unknown entity_type '{body.entity_type}'")
    # Same refusal as the PATCH below: a blank name is not an entity (issue #438, #525).
    if not body.value.strip():
        raise HTTPException(400, "value must not be empty")
    _refuse_unsafe_command_line(body.entity_type, body.value)

    mentions: list[Mention] = []
    if body.selection is not None:      # searched before the write lock is taken
        with get_conn() as conn:
            row = conn.execute("SELECT report_text FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Job not found")
        mentions = _selected_mentions(row["report_text"], body)

    eid = str(uuid4())
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # The job is checked in the transaction of the INSERT, not before it: a job deleted in between
                # is a 404, not a foreign-key violation (#764).
                require_job(conn, job_id)
                try:
                    conn.execute(
                        "INSERT INTO entities (id,job_id,value,entity_type,context,confidence,mitre_id,source,"
                        "mentions_json) VALUES (?,?,?,?,?,?,?,?,?)",
                        (eid, job_id, body.value, body.entity_type, body.context, body.confidence, body.mitre_id,
                         "manual", mentions_to_json(mentions)),
                    )
                except ForeignKeyViolation as exc:
                    # Another process deleted the job after the check: the same answer as an unknown job.
                    raise HTTPException(404, "Job not found") from exc
                renew_retention(conn, job_id)
    return {"id": eid, "job_id": job_id, "value": body.value, "entity_type": body.entity_type,
            "context": body.context, "confidence": body.confidence, "mitre_id": body.mitre_id,
            "accepted": None, "source": "manual", "decision_origin": None, "control_sample": False,
            "held_reason": None, "type_quote": None, "enrichment_status": None, "baseline_stix_id": None,
            "mentions": [MentionOut.model_validate(m.model_dump()) for m in mentions]}


@router.patch("/{entity_id}", response_model=EntityOut, response_model_exclude_unset=True, responses=_IMPORTED_ROW)
@retry_on_deadlock
def update_entity(job_id: str, entity_id: str, patch: EntityPatch):
    """Accept, reject or edit an entity. A rename (value) re-points the relationships referencing the old value in
    the same transaction, like /merge (#1254); it is refused with 409 when another entity of the report already
    owns the new value. Correcting a row (type, value or
    mitre_id) accepted automatically makes the acceptance the analyst's.
    Answer 404 when it does not exist, and 409 when it is held for review or is a row of the
    analyst's STIX bundle, which can only be accepted or rejected."""
    _check_origin(patch.decision_origin)
    # The row is read and written under one lock: what is checked, and the old name the relationships are
    # looked up by, are those of the row that is changed (#1568).  FOR UPDATE keeps the worker, another
    # process, from holding the row in between (#1572).
    with _lock, get_conn() as conn, transaction(conn):
        return _update_locked(conn, job_id, entity_id, patch)


def _update_locked(conn, job_id: str, entity_id: str, patch: EntityPatch) -> dict:
    """update_entity's checks and writes, inside its transaction."""
    row = conn.execute(
        "SELECT * FROM entities WHERE id=? AND job_id=? FOR UPDATE", (entity_id, job_id)
    ).fetchone()
    if not row:
        raise HTTPException(404, "Entity not found")
    if decisions.held_from_bulk_accept(row, patch.accepted, patch.decision_origin):
        raise HTTPException(409, f"held for review ({row['held_reason']}): accept it on its own card")
    # A row imported from the analyst's STIX bundle is accepted or rejected, never
    # edited: its value is the baseline object's (ADR-0090).
    if row["enrichment_status"] in baseline_stix.IMPORTED and (
            (patch.entity_type is not None and patch.entity_type != row["entity_type"])
            or (patch.value is not None and patch.value != row["value"])
            or ("mitre_id" in patch.model_fields_set and patch.mitre_id != row["mitre_id"])):
        raise HTTPException(409, "row from the analyst's STIX bundle: accept or reject it")
    if patch.entity_type is not None or patch.value is not None:
        _refuse_unsafe_command_line(patch.entity_type or row["entity_type"],
                                    patch.value if patch.value is not None else row["value"])
    # A real rename (the new value differs from the stored one), as opposed to a
    # patch that merely repeats the current value.
    renaming = patch.value is not None and patch.value != row["value"]

    updates: list[str] = []
    # SQL parameter values are heterogeneous (strings, None for NULL-clearing).
    values: list[Any] = []

    # `accepted` is a decision (ADR-0058): written through decisions.record so
    # the row carries its origin and the journal gets a line.  An explicit
    # null resets to pending, and still counts as the analyst's decision —
    # which is what keeps auto-accept from re-accepting it.
    decide = "accepted" in patch.model_fields_set
    accepted, origin = patch.accepted, patch.decision_origin
    corrected = (renaming
                 or (patch.entity_type is not None and patch.entity_type != row["entity_type"])
                 or ("mitre_id" in patch.model_fields_set and patch.mitre_id != row["mitre_id"]))
    # Correcting a row accepted automatically is reading it: a real change that states no
    # decision makes the acceptance the analyst's, in the same write (decisions.edit_confirms).
    confirms = corrected and not decide and decisions.edit_confirms(row)
    if confirms:
        decide, accepted, origin = True, True, decisions.HUMAN_BULK

    if patch.entity_type is not None:
        if patch.entity_type not in VALID_TYPES:
            raise HTTPException(400, f"Unknown entity_type '{patch.entity_type}'")
        updates.append("entity_type=?")
        values.append(patch.entity_type)
    retyped = patch.entity_type not in (None, row["entity_type"])
    if (renaming and row["entity_type"] in decisions.TYPE_CHECKED) or (
            retyped and {patch.entity_type, row["entity_type"]} & {*decisions.TYPE_CHECKED}):
        # The quote established the former name and type (#949): it proves nothing about the new ones.
        updates.append("evidence_text=NULL, evidence_label=NULL, evidence_start=NULL, evidence_end=NULL")

    if patch.value is not None:
        # An empty or blank value would be stored as the entity's name (issue #438).
        if not patch.value.strip():
            raise HTTPException(400, "value must not be empty")
        updates.append("value=?")
        values.append(patch.value)

    if "mitre_id" in patch.model_fields_set:
        updates.append("mitre_id=?")
        values.append(patch.mitre_id)  # can be None to clear it

    if not updates and not decide:
        return _row_to_dict(row)

    values.extend([entity_id, job_id])
    if renaming:
        # Relationships name their ends by VALUE (source_value/target_value):
        # a rename re-points them in this same transaction, the way /merge
        # and /split rewire edges — otherwise every relation of the old
        # value would dangle (#1254).
        clash = conn.execute(
            "SELECT value, entity_type FROM entities WHERE job_id=? AND id<>? "
            "AND lower(btrim(value))=lower(btrim(?))",
            (job_id, entity_id, patch.value),
        ).fetchone()
        if clash:
            raise HTTPException(
                409,
                f"alias collision: '{clash['value']}' already exists as {clash['entity_type']} "
                f"in this report",
            )
        shipping = conn.execute(
            f"SELECT id FROM relationships WHERE job_id=? "
            f"AND enrichment_status IN ({', '.join('?' * len(baseline_stix.IMPORTED))}) "
            "AND COALESCE(accepted, 1)<>0 AND ("
            "lower(btrim(source_value))=lower(btrim(?)) "
            "OR lower(btrim(target_value))=lower(btrim(?)))",
            (job_id, *baseline_stix.IMPORTED, row["value"], row["value"]),
        ).fetchall()
        if shipping:
            shown = ", ".join(r["id"] for r in shipping[:10]) + ("…" if len(shipping) > 10 else "")
            raise HTTPException(
                409,
                f"{len(shipping)} relationship(s) of your STIX bundle reference "
                f"'{row['value']}' and cannot be rewired ({shown}); reject them first",
            )
    if updates:
        result = conn.execute(
            f"UPDATE entities SET {', '.join(updates)} WHERE id=? AND job_id=?",
            values,
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Entity not found or was deleted")
    if renaming:
        for col in ("source_value", "target_value"):
            conn.execute(
                f"UPDATE relationships SET {col}=? WHERE job_id=? "
                f"AND lower(btrim({col}))=lower(btrim(?)) AND {_not_imported_sql()}",
                (patch.value, job_id, row["value"], *baseline_stix.IMPORTED),
            )
    decided = 0
    if decide:
        where = f"id=? AND job_id=? AND {decisions.STILL_UNREAD}" if confirms else "id=? AND job_id=?"
        rec_params: tuple[Any, ...] = (entity_id, job_id)
        if not confirms and origin == decisions.HUMAN_BULK:
            accepted_db_val = None if accepted is None else (1 if accepted else 0)
            where += " AND accepted IS DISTINCT FROM ?"
            rec_params = (entity_id, job_id, accepted_db_val)
        decided = decisions.record(
            conn, "entity", where, rec_params,
            accepted=accepted, origin=origin, decided_at=now_iso(),
        )
        if decided == 0 and not confirms:
            exists = conn.execute(
                "SELECT 1 FROM entities WHERE id=? AND job_id=?", (entity_id, job_id)
            ).fetchone()
            if exists is None:
                raise HTTPException(404, "Entity not found or was deleted")
    if updates or decided:
        renew_retention(conn, job_id)
    updated = conn.execute(
        "SELECT * FROM entities WHERE id=? AND job_id=?", (entity_id, job_id)
    ).fetchone()
    if updated is None:
        raise HTTPException(404, "Entity not found")
    return _row_to_dict(updated)


@router.post("/accept-pending", response_model=EntityAcceptPending, response_model_exclude_unset=True)
def accept_all_pending(job_id: str):
    """Accept all entities whose accepted field is NULL (unreviewed) in one query."""
    with get_conn() as conn:
        require_job(conn, job_id)
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # #1402: an accept-pending over a report whose list was cut (X-Truncated) would
                # decide rows the analyst never saw — refuse it, write nothing.
                _refuse_truncated_list(conn, job_id, "accept-pending (every pending entity)")
                accepted = decisions.record(
                    conn, "entity", "job_id=? AND accepted IS NULL AND held_reason IS NULL", (job_id,),
                    accepted=True, origin=decisions.HUMAN_BULK, decided_at=now_iso(),
                )
                if accepted:
                    renew_retention(conn, job_id)
                else:
                    # No row: none was pending, or the job was deleted after the check above (#1040).
                    require_job(conn, job_id)
    return {"accepted": accepted}


@router.post("/bulk", response_model=EntityBulkResult, response_model_exclude_unset=True)
def bulk_update_entities(job_id: str, body: BulkPatch):
    """
    Bulk accept / reject / reset all entities of a given type in one SQL query.

    action:
      "accept" → set accepted=1
      "reject" → set accepted=0
      "reset"  → set accepted=NULL  (back to pending)

    scope:
      "pending" (default) → only rows where accepted IS NULL
      "all"               → every row of that entity_type regardless of current state

    Returns { updated: N, entity_type, action } where N is the row count changed.
    """
    if body.action not in ("accept", "reject", "reset"):
        raise HTTPException(400, "action must be one of: accept | reject | reset")
    if body.scope not in ("pending", "all"):
        raise HTTPException(400, "scope must be one of: pending | all")
    if body.action == "reset" and body.scope == "pending":
        raise HTTPException(
            400,
            "action 'reset' with scope 'pending' is a no-op: "
            "pending entities are already in the reset state",
        )
    if body.entity_type not in VALID_TYPES:
        raise HTTPException(400, f"Unknown entity_type '{body.entity_type}'")

    # Verify the job exists
    with get_conn() as conn:
        require_job(conn, job_id)

    accepted_val = (
        True  if body.action == "accept" else
        False if body.action == "reject" else
        None      # reset
    )
    accepted_db_val = None if accepted_val is None else (1 if accepted_val else 0)

    # Only touch pending rows unless the caller explicitly asked for "all".
    # For scope="all", skip rows whose accepted value already matches so a bulk
    # action never rewrites decision_origin on already-decided rows (#1875).
    if body.scope == "pending":
        scope_clause = "AND accepted IS NULL"
        scope_params: tuple[Any, ...] = ()
    else:
        scope_clause = "AND accepted IS DISTINCT FROM ?"
        scope_params = (accepted_db_val,)
    # A row the pipeline held back (ADR-0082) is accepted one card at a time,
    # by someone who read why: never by a click over a whole type.
    if body.action == "accept":
        scope_clause += " AND (held_reason IS NULL OR accepted IS NOT NULL)"

    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                # #1402: the rows this action would touch, counted with the same clause as the
                # UPDATE below — if the job's list was cut (total > LIST_CAP), the perimeter the
                # analyst saw is incomplete and the action is refused, writing nothing.
                eligible = int(conn.execute(
                    f"SELECT count(*) AS n FROM entities WHERE job_id=? AND entity_type=? {scope_clause}",
                    (job_id, body.entity_type, *scope_params),
                ).fetchone()["n"])
                _refuse_truncated_list(
                    conn, job_id,
                    f"bulk {body.action} of type '{body.entity_type}' (scope '{body.scope}')",
                    eligible,
                )
                updated = decisions.record(
                    conn, "entity", f"job_id=? AND entity_type=? {scope_clause}",
                    (job_id, body.entity_type, *scope_params),
                    accepted=accepted_val, origin=decisions.HUMAN_BULK, decided_at=now_iso(),
                )
                if updated:
                    renew_retention(conn, job_id)
                else:
                    require_job(conn, job_id)   # deleted after the check above: 404, not "0 updated" (#1040)

    return {
        "updated":     updated,
        "entity_type": body.entity_type,
        "action":      body.action,
        "scope":       body.scope,
    }


@router.delete("/{entity_id}", response_model=EntityDeleted, response_model_exclude_unset=True, responses=_IMPORTED_ROW)
def delete_entity(job_id: str, entity_id: str):
    """Delete an entity. Answer 409 for a row of the analyst's STIX bundle, which can only be rejected, and 404 when
    the entity does not exist."""
    with _lock:
        with get_conn() as conn:
            # A deleted row could no longer say whether the baseline object leaves the bundle.
            row = conn.execute(
                "SELECT enrichment_status FROM entities WHERE id=? AND job_id=?", (entity_id, job_id)
            ).fetchone()
            if row and row["enrichment_status"] in baseline_stix.IMPORTED:
                raise HTTPException(409, "row from the analyst's STIX bundle: reject it instead")
            with transaction(conn):
                result = conn.execute(
                    "DELETE FROM entities WHERE id=? AND job_id=?", (entity_id, job_id)
                )
                if result.rowcount == 0:
                    raise HTTPException(404, "Entity not found")
                renew_retention(conn, job_id)
    return {"deleted": entity_id}
