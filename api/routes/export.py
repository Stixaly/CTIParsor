"""Export of a validated STIX bundle to an administered OpenCTI destination (#677, ADR-0118).

An `admin` first registers the destination (POST /api/export/destinations): a name,
a base URL (https, re-checked against the SSRF rules of api/opencti_client.py at
creation and again at each export and redirect) and the most restrictive TLP and PAP the
destination accepts.  The OpenCTI API token is never stored nor configured in an
env var: it is read from OPENCTI_TOKEN_FILE (a chmod 600 file) at each export.

An `analyst` then pushes the job's VALIDATED bundle (POST
/api/jobs/{job_id}/export/opencti): 409 when the job has no bundle or Stage 5's
verdict is not `validated` (ADR-0084 refused `invalid`; #1187 extends the refusal
to `unverified`/`unknown`, aligned with the preview #1142), and fail-closed 409
when the job's TLP or PAP is above the destination's max.  The push itself is bounded
(OPENCTI_MAX_ATTEMPTS, 3, with backoff) and every attempt is written to
`export_jobs` with the idempotency key
(sha256 of the exact bundle bytes): a second export of the same bundle to the same
destination answers the first one's record instead of pushing again, a row a dead
process left mid-push is marked `failed` ("interrupted") by the next call, and a
final failure is a 502 whose body is the ledger row — never a silent failure.
GET /api/jobs/{job_id}/export reads the ledger of a job.

The bundle is sent as it stands, hostile-report content included: OpenCTI is the
one that must escape what it renders (ADR-0118).  The answer of OpenCTI is
untrusted: read under a byte cap, parsed with a depth bound, never executed
(api/opencti_client.py).

The push can target the destination's knowledge base directly (`mode: "direct"`,
the default) or one of its draft workspaces (`mode: "draft"`, #1146, ADR-0143):
CTIParsor then creates (or reuses) a draft named `ctiparsor-export-<sha256 of
the bundle bytes, first 16 hex chars>` and sends every mutation with the
`opencti-draft-id` header, so nothing enters the base until the draft is
validated in OpenCTI.  A destination older than OpenCTI 6.6.0 (no draft
workspaces) gets an explicit 409 refusal — never a silent push to the base.  A
destination that cannot be reached while the draft is resolved is a 502 with no
ledger row, so the export can be asked again (#1550).  The
ledger row keeps the draft id, name and UI link in its `result.draft`.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Literal

import httpx
import psycopg.errors
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from api.db import _lock, get_conn, now_iso, transaction
from api.logging_config import get_logger, one_line
from api.opencti_client import (
    DRAFT_NAME_PREFIX,
    MAX_BUNDLE_OBJECTS,
    DestinationError,
    DraftUnsupportedError,
    OpenCTIClient,
    PreviewMatch,
    ResponseError,
    TokenError,
    check_url,
    parse_json_bounded,
    preview_entity_type,
    preview_names,
    read_token,
    same_name,
)
from api.rate_limit import limiter
from api.response_models.export import (
    DestinationChoice,
    DestinationRecord,
    ExportPreview,
    ExportPreviewCounts,
    ExportPreviewObject,
    ExportRecord,
    ExportResult,
    TaxiiPushResponse,
)
from api.routes._common import pap_at_least, require_job, storable_text, tlp_at_least
from api.routes.jobs import bundle_is_stale
from api.taxii_client import (
    TaxiiAuthError,
    TaxiiBundleError,
    TaxiiClient,
    TaxiiCollectionError,
    TaxiiConfig,
    TaxiiConfigError,
    TaxiiResponseError,
    TaxiiTlpError,
    TaxiiUpstreamError,
    enforce_tlp,
    extract_bundle_tlp,
)
from pipeline.baseline_stix import (
    _KNOWN_MARKINGS,
    _PAP_ORDER,
    _marking_refs,
    _marking_states,
)
from pipeline.env_flags import env_float, env_int
from pipeline.regex_safety import PY_WHITESPACE, compile_pattern
from pipeline.stage4_stix_mapping import TLP_LEVELS, normalise_tlp, tlp_default

logger = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["export"])

# A destination name is a path segment of the routes below: no separator, no dot-only name.
_NAME_RE = compile_pattern(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_MAX_BUNDLE_BYTES = 32 * 1024 * 1024      # 32 MiB, sent as one multipart body

# The 404 detail when the report was deleted during the export (#1139): the push may
# already have reached the destination, so the answer says so.
_DELETED_DURING_EXPORT = ("The report was deleted during the export. "
                          "Some or all of its objects may already be in the destination.")


class DestinationIn(BaseModel):
    """Body of POST /api/export/destinations."""

    name: str = Field(min_length=1, max_length=64)
    url: str = Field(min_length=1, max_length=2048)
    max_tlp: str
    max_pap: str = Field("AMBER", description="WHITE (or CLEAR), GREEN, AMBER or RED: a report with a more "
                                              "restrictive PAP is refused.")

    @field_validator("name")
    @classmethod
    def _valid_name(cls, v: str) -> str:
        # PostgreSQL refuses these in a text parameter: a 422 here, a 500 at the INSERT otherwise.
        storable_text(v)
        if not _NAME_RE.fullmatch(v):
            raise ValueError("name must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
        return v

    @field_validator("url")
    @classmethod
    def _valid_url(cls, v: str) -> str:
        storable_text(v)
        return v

    @field_validator("max_tlp")
    @classmethod
    def _valid_tlp(cls, v: str) -> str:
        v = v.strip().upper()
        if v not in TLP_LEVELS:
            raise ValueError(f"max_tlp must be one of {', '.join(TLP_LEVELS)}")
        return v

    @field_validator("max_pap")
    @classmethod
    def _valid_pap(cls, v: str) -> str:
        v = v.strip().upper()
        v = "WHITE" if v == "CLEAR" else v
        if v not in _PAP_ORDER:
            raise ValueError(f"max_pap must be one of {', '.join(_PAP_ORDER)}")
        return v


class ExportRequest(BaseModel):
    """Body of the OpenCTI export and preview: the NAME of an administered
    destination.  A URL is refused with 400 in the handler: destinations are
    administered by an admin, not typed per request (that is the SSRF boundary).

    `bundle_sha256` is the SHA-256 of the exact stored bundle bytes as previewed.
    When provided and it differs from the stored bundle's SHA-256, the push is
    refused with 409 before any network call and without writing an export_jobs
    row.  Absent: no check, backwards compatible.

    `mode` is where the bundle goes: `"direct"` (the default, backwards
    compatible) writes into the destination's knowledge base; `"draft"` (#1146,
    ADR-0143) sends every mutation with the `opencti-draft-id` header, into a
    draft workspace CTIParsor creates or reuses on the destination — nothing
    reaches the base until the draft is validated in OpenCTI.  A destination
    without draft workspaces (OpenCTI < 6.6.0) is refused with an explicit 409
    (`detail.error == "draft_not_supported"`), never silently pushed to the base.
    """

    destination: str = Field(min_length=1, max_length=255)
    bundle_sha256: str | None = Field(
        None,
        description="SHA-256 of the exact stored bundle bytes as previewed; refused "
        "with 409 when it differs from the stored bundle's SHA-256.  Absent: no "
        "check (backwards compatible).",
    )
    mode: Literal["direct", "draft"] = Field(
        "direct",
        description='"direct" writes into the destination\'s knowledge base; "draft" '
        "sends the bundle to a draft workspace of the destination (OpenCTI >= 6.6.0), "
        "refused with 409 when the destination has no draft workspaces.",
    )

    @field_validator("bundle_sha256")
    @classmethod
    def _valid_sha256(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if len(v) != 64 or not all(c in "0123456789abcdef" for c in v):
            raise ValueError("bundle_sha256 must be 64 lowercase hexadecimal characters")
        return v

    @field_validator("destination")
    @classmethod
    def _storable(cls, v: str) -> str:
        # PostgreSQL refuses these in a text parameter: a 422 here, a 500 at the query otherwise.
        storable_text(v)
        return v


def _destination_row(conn, name: str):
    return conn.execute(
        "SELECT id, name, url, max_tlp, max_pap, created_at, updated_at FROM export_destinations WHERE name=?",
        (name,),
    ).fetchone()


def _record_dict(row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "job_id": row["job_id"],
        "destination": row["destination"],
        "status": row["status"],
        "attempts": row["attempts"],
        "idempotency_key": row["idempotency_key"],
        "result": json.loads(row["result_json"]) if row["result_json"] else None,
        "error": row["error"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


# ── Destinations (admin) ─────────────────────────────────────────────────────

@router.get("/export/destinations", response_model=list[DestinationRecord], response_model_exclude_unset=True)
def list_destinations():
    """The administered OpenCTI destinations.  Admin only; the API token is never part of the answer."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, url, max_tlp, max_pap, created_at, updated_at FROM export_destinations ORDER BY name"
        ).fetchall()
    return [dict(r) for r in rows]


@router.post("/export/destinations", response_model=DestinationRecord, response_model_exclude_unset=True,
             responses={400: {"description": "The URL is refused by the SSRF rules (not https, or a host that "
                                        "resolves to a loopback/private/link-local address, ...): `detail` says why."},
                        409: {"description": "A destination with this name already exists."}})
def create_destination(body: DestinationIn):
    """Register an OpenCTI destination: name, base URL, and the most restrictive TLP and PAP it
    accepts (`max_pap`: AMBER when absent).  The URL is validated NOW (scheme, and every address the host resolves
    to, per api/opencti_client.py) so a bad one never reaches the ledger; it is
    re-validated at each export."""
    try:
        check_url(body.url)
    except DestinationError as exc:
        raise HTTPException(400, str(exc)) from None
    ts = now_iso()
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                try:
                    row = conn.execute(
                        "INSERT INTO export_destinations (name, url, max_tlp, max_pap, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?) RETURNING id, name, url, max_tlp, max_pap, created_at, updated_at",
                        (body.name, body.url.strip(), body.max_tlp, body.max_pap, ts, ts),
                    ).fetchone()
                except psycopg.errors.UniqueViolation:
                    raise HTTPException(409, f"a destination named {body.name!r} already exists") from None
    return dict(row)


@router.delete("/export/destinations/{name}", responses={404: {"description": "No destination with this name."}})
def delete_destination(name: str):
    """Remove an administered destination.  Its export ledger rows stay (they name it in `destination`)."""
    storable_text(name)
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                cur = conn.execute("DELETE FROM export_destinations WHERE name=?", (name,))
                if cur.rowcount == 0:
                    raise HTTPException(404, "No destination with this name")
    return {"deleted": name}


# ── The short destination list an analyst may choose from ─────────────────────

@router.get("/export/opencti-destinations", response_model=list[DestinationChoice], response_model_exclude_unset=True)
def list_opencti_destinations():
    """The administered OpenCTI destinations an analyst may export to: name, max_tlp
    and max_pap only, sorted by name.  The API token is never part of it."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT name, max_tlp, max_pap FROM export_destinations ORDER BY name"
        ).fetchall()
    return [{"name": r["name"], "max_tlp": r["max_tlp"], "max_pap": r["max_pap"]} for r in rows]


# ── The export itself (analyst) ──────────────────────────────────────────────

def _sweep_interrupted() -> None:
    """Rows a dead process left `pending`/`sending`: mark them `failed` ("interrupted"),
    so a lost attempt is signalled, never silent.  Runs on each export call."""
    stale_s = env_int("OPENCTI_STALE_EXPORT_S", default=300)
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                conn.execute(
                    "UPDATE export_jobs SET status='failed', updated_at=?, "
                    "error='interrupted: the process died mid-export' "
                    "WHERE status IN ('pending','sending') "
                    "AND updated_at::timestamptz < now() - make_interval(secs => ?)",
                    (now_iso(), stale_s),
                )


def _update_record(conn, record_id: int, **fields) -> bool:
    """Update the ledger row; False means the report, and its row with it, were deleted."""
    fields["updated_at"] = now_iso()
    cols = ", ".join(f"{k}=?" for k in fields)
    cur = conn.execute(f"UPDATE export_jobs SET {cols} WHERE id=?", (*fields.values(), record_id))
    return cur.rowcount == 1


def _bounded_result_json(payload: dict, cap: int) -> str:
    """The push result as JSON that always parses, at most `cap` chars.

    `json.dumps(payload)[:cap]` cut mid-string: the stored `result_json` then did
    not parse, and every read of the ledger row — the export answer itself, even
    for a `delivered` row on the next call, and the listing — raised and answered
    500.  Over the cap, the per-object lists are dropped from the end (each drop
    counted in a `<key>_omitted` field), so the counts survive and the text stays
    valid JSON."""
    text = json.dumps(payload, default=str)
    if len(text) <= cap:
        return text
    keys = ("imported", "skipped", "refused")
    out: dict[str, Any] = {k: v for k, v in payload.items() if k not in keys}
    base_len = len(json.dumps(out, default=str))
    share = max(1, cap - base_len) // len(keys)      # each list gets a third of what remains
    for key in keys:
        entries = list(payload.get(key) or [])
        lo, hi = 0, len(entries)
        while lo < hi:                       # binary search: how many entries fit in `share`
            mid = (lo + hi + 1) // 2
            if len(json.dumps(entries[:mid], default=str)) <= share:
                lo = mid
            else:
                hi = mid - 1
        out[key] = entries[:lo]
        if lo < len(entries):
            out[f"{key}_omitted"] = len(entries) - lo
    text = json.dumps(out, default=str)
    if len(text) > cap:                      # key names and counts alone: empty the lists, keep them
        counts = {k: v for k, v in out.items() if not isinstance(v, list)}
        for key in keys:
            counts[key] = []
            counts[f"{key}_omitted"] = counts.get(f"{key}_omitted", 0) + len(out.get(key) or [])
        text = json.dumps(counts, default=str)
    return text


def _result_response(row) -> ExportResult:
    d = _record_dict(row)
    return ExportResult(job_id=d["job_id"], destination=d["destination"], status=d["status"],
                        idempotency_key=d["idempotency_key"], attempts=d["attempts"],
                        result=d["result"], error=d["error"])


@router.get("/jobs/{job_id}/export", response_model=list[ExportRecord], response_model_exclude_unset=True,
            responses={404: {"description": "Job not found."}})
def list_exports(job_id: str):
    """The export ledger of a job, oldest first: every push attempt, its status, the
    idempotency key, the bounded answer and the error — including the `failed` rows,
    so a lost or refused export is always visible here."""
    with get_conn() as conn:
        require_job(conn, job_id)
        rows = conn.execute(
            "SELECT id, job_id, destination, status, attempts, idempotency_key, result_json, error, "
            "created_at, updated_at FROM export_jobs WHERE job_id=? ORDER BY created_at, id",
            (job_id,),
        ).fetchall()
    return [_record_dict(r) for r in rows]


def _refuse_stale(stale: bool) -> None:
    """A bundle the current rows no longer build never leaves: it can still hold an
    element the analyst rejected since (#1360)."""
    if stale:
        raise HTTPException(409, "the stored bundle is older than the review: an element rejected or corrected "
                                 "since may still be in it. Finalize the job again, then retry")


_PAP_CLAIM = re.compile(rf"\bPAP[{PY_WHITESPACE}]*:", re.IGNORECASE)


def _claims_pap(marking: dict) -> bool:
    """Does a marking-definition present itself as a PAP?  A statement that only mentions the word,
    or a name that starts with the same letters, does not."""
    definition = marking.get("definition")
    definition = definition if isinstance(definition, dict) else {}
    kind = marking.get("definition_type")
    return ((isinstance(kind, str) and kind.strip().casefold() == "pap") or "pap" in definition
            or any(isinstance(text, str) and _PAP_CLAIM.search(text) is not None
                   for text in (marking.get("name"), definition.get("statement"))))


def _refuse_pap_above(job_pap: str | None, bundle: object, max_pap: str) -> None:
    """409 when the more restrictive of the report's PAP and the one written in its bundle is above
    what the destination accepts.  Without a PAP in either there is nothing to exceed.

    Called once `extract_bundle_tlp` has refused a reference to a marking the bundle does not
    hold, and one whose definition contradicts its well-known id."""
    levels = [job_pap] if job_pap else []
    objects = bundle.get("objects") if isinstance(bundle, dict) else None
    objects = [o for o in objects if isinstance(o, dict)] if isinstance(objects, list) else []
    refs = {ref for obj in objects for ref in _marking_refs(obj)}
    levels += [level for kind, level in (_KNOWN_MARKINGS[ref] for ref in refs if ref in _KNOWN_MARKINGS)
               if kind == "pap"]
    for marking in objects:                  # every definition of an id: two may state different levels
        if marking.get("type") != "marking-definition" or str(marking.get("id")) not in refs:
            continue
        stated = [level for kind, level in _marking_states(marking) if kind == "pap"]
        if not stated and _claims_pap(marking):
            raise HTTPException(409, "the bundle carries a PAP marking that states no known level")
        levels += stated
    if any(level not in _PAP_ORDER for level in (*levels, max_pap)):
        raise HTTPException(409, "the job or destination PAP is unrecognized")
    pap = max(levels, key=_PAP_ORDER.index, default=None)
    if pap is not None and not pap_at_least(max_pap, pap):
        raise HTTPException(409, detail={
            "error": "pap_too_high",
            "job_pap_level": pap,
            "destination_max_pap": max_pap,
            "detail": f"job PAP:{pap} is above the PAP:{max_pap} this destination accepts",
        })


def _export_input(job_id: str, destination: str) -> tuple[dict, bytes]:
    if "://" in destination:
        raise HTTPException(400, "destination is the name of an administered destination, not a URL — "
                                "administer it first (POST /api/export/destinations)")
    with get_conn() as conn:
        require_job(conn, job_id)
        job = conn.execute(
            "SELECT bundle_json, bundle_validation, bundle_validation_errors, tlp_level, pap_level "
            "FROM jobs WHERE id=?",
            (job_id,),
        ).fetchone()
        if job is None:
            # The report was deleted between require_job and this read: the same answer as an unknown job (#1139).
            raise HTTPException(404, "Job not found")
        stale = bundle_is_stale(conn, job_id)
        dest = _destination_row(conn, destination)
    if dest is None:
        raise HTTPException(400, f"unknown destination {destination!r}: administer it first "
                                 "(POST /api/export/destinations)")
    if not job["bundle_json"]:
        raise HTTPException(409, "no STIX bundle yet — finalize the job first")
    if job["bundle_validation"] == "invalid":
        try:
            errors = json.loads(job["bundle_validation_errors"] or "[]")
        except ValueError:
            errors = []
        raise HTTPException(409, detail={"validation": "invalid", "errors": errors})
    if job["bundle_validation"] != "validated":
        # #1187: the push requires `validated` exactly like the preview (#1142,
        # ADR-0136) — an `unverified`/`unknown` bundle never leaves either.  The
        # 409 carries the verdict, and fires before any network call and before
        # any export_jobs row is written.
        raise HTTPException(409, detail={
            "validation": job["bundle_validation"] or "unknown",
            "detail": "a validated STIX bundle is required",
        })
    _refuse_stale(stale)
    bundle = job["bundle_json"].encode("utf-8")
    max_bundle = env_int("OPENCTI_MAX_BUNDLE_BYTES", default=DEFAULT_MAX_BUNDLE_BYTES)
    if len(bundle) > max_bundle:
        raise HTTPException(409, f"the bundle is {len(bundle)} bytes, above the export cap of {max_bundle}")
    job_tlp = job["tlp_level"] or tlp_default()
    # the push too: a stored TLP outside the vocabulary is a 409, not a ValueError in tlp_at_least (#1570)
    if job_tlp not in TLP_LEVELS or dest["max_tlp"] not in TLP_LEVELS:
        raise HTTPException(409, "the job or destination TLP is unrecognized")
    # The marking written in the bundle counts too, as in the TAXII push: STIX_TLP may have
    # changed since a report without its own marking was finalized (#713).
    try:
        parsed = parse_json_bounded(bundle)
        bundle_tlp = extract_bundle_tlp(parsed) if isinstance(parsed, dict) else None
    except ResponseError:
        raise HTTPException(409, "the stored bundle is not usable") from None
    except TaxiiTlpError as exc:
        raise HTTPException(409, f"the TLP of the bundle is unrecognized: {one_line(str(exc), limit=200)}") from None
    if bundle_tlp is not None and TLP_LEVELS.index(bundle_tlp) > TLP_LEVELS.index(job_tlp):
        job_tlp = bundle_tlp
    # fail-closed: the more restrictive of the two must be within the destination's max
    if not tlp_at_least(dest["max_tlp"], job_tlp):
        raise HTTPException(409, detail={
            "error": "tlp_too_high",
            "job_tlp_level": job_tlp,
            "destination_max_tlp": dest["max_tlp"],
            "detail": f"job TLP:{job_tlp} is above the TLP:{dest['max_tlp']} this destination accepts",
        })
    _refuse_pap_above(job["pap_level"], parsed, dest["max_pap"])
    return dict(dest), bundle


def _read_export_token() -> str:
    try:
        return read_token()
    except TokenError as exc:
        # Static client-facing message: the exception may cite the secret file's
        # path or permissions. The detail stays in the server log only.
        logger.warning("OpenCTI token not usable: %s", one_line(str(exc)))
        raise HTTPException(503, "the OpenCTI token is not usable "
                                  "(OPENCTI_TOKEN_FILE missing, unreadable, or too permissive)") from None


_OTHER_ACCENTS = "OpenCTI holds this name with other accents or letter forms; the import does not join it"


def _preview_outcome(
    item: ExportPreviewObject, entity_type: str, names: list[str], lookups: dict[str, list[PreviewMatch] | str],
) -> None:
    matches: dict[str, PreviewMatch] = {}
    for name in names:
        result = lookups[name]
        if isinstance(result, str):
            item.reason = result
            return
        for match in result:
            if match.id in matches and matches[match.id] != match:
                item.reason = "the OpenCTI lookup returned inconsistent objects"
                return
            matches[match.id] = match
    # OpenCTI finds "Café" when asked for "Cafe", but its import does not join them (#1142).
    ours = {same_name(name) for name in names}
    joinable = [match for match in matches.values() if match.spellings & ours]
    if not joinable:
        item.state = "new"
        if matches:
            item.reason = _OTHER_ACCENTS
    else:
        first = joinable[0]
        if len(joinable) > 1 or first.entity_type != entity_type:
            item.state = "ambiguous"
        else:
            item.state = "joins"
            item.opencti_id = first.id
            item.opencti_name = first.name


@router.post("/jobs/{job_id}/export/opencti/preview", response_model=ExportPreview,
             response_model_exclude_none=True, responses={
                 400: {"description": "The destination is not an administered name, or does not exist."},
                 403: {"description": "The request requires analyst access."},
                 404: {"description": "Job not found."},
                 409: {"description": "No validated bundle, an invalid or too high TLP or PAP, or a "
                                       "bundle over the cap."},
                 429: {"description": "Preview rate limit exceeded (10 per minute)."},
                 503: {"description": "OPENCTI_TOKEN_FILE is not set, unreadable, too open (chmod 600), or empty."},
             })
@limiter.limit("10/minute")
def preview_opencti(request: Request, job_id: str, body: ExportRequest) -> ExportPreview:
    """Read candidate OpenCTI matches for the named objects of a validated bundle."""
    dest, bundle = _export_input(job_id, body.destination)
    try:
        parsed = parse_json_bounded(bundle)
    except ResponseError:
        raise HTTPException(409, "the stored bundle is not usable") from None
    if (not isinstance(parsed, dict) or parsed.get("type") != "bundle"
            or not isinstance(parsed.get("objects"), list)):
        raise HTTPException(409, "the stored bundle is not usable")
    objects = parsed["objects"]
    if len(objects) > MAX_BUNDLE_OBJECTS:
        raise HTTPException(409, f"the bundle exceeds the export cap of {MAX_BUNDLE_OBJECTS} objects")
    token = _read_export_token()
    checked_at = now_iso()

    pending = []
    all_names: dict[str, None] = {}
    for obj in objects:
        if not isinstance(obj, dict) or not isinstance(obj.get("name"), str) or not obj["name"]:
            continue
        if not isinstance(obj.get("id"), str) or not isinstance(obj.get("type"), str):
            raise HTTPException(409, "the stored bundle is not usable")
        kind = preview_entity_type(obj)
        names = [obj["name"]]
        reason = None
        is_sector = obj["type"] == "identity" and obj.get("identity_class") in ("class", "sector")
        if obj["type"] == "location" or is_sector:
            reason = "the export does not yet send this type as OpenCTI stores it"
        elif kind is None:
            reason = "this object type or subtype is not covered by the preview"
        else:
            aliases = obj.get("aliases", [])
            if isinstance(aliases, list) and all(isinstance(alias, str) for alias in aliases):
                names.extend(aliases)
                all_names.update(dict.fromkeys(names))
            else:
                reason = "the bundle aliases are not usable"
        item = ExportPreviewObject(stix_id=obj["id"], type=obj["type"], name=obj["name"],
                                   state="unverified", reason=reason)
        pending.append((item, kind, names))

    lookups = preview_names(dest["url"], token, list(all_names))
    entries = []
    for item, kind, names in pending:
        if kind is not None and item.reason is None:
            _preview_outcome(item, kind, names, lookups)
        entries.append(item)
    counts = ExportPreviewCounts(**{
        state: sum(item.state == state for item in entries)
        for state in ("new", "joins", "ambiguous", "unverified")
    })
    return ExportPreview(destination=dest["name"], bundle_sha256=hashlib.sha256(bundle).hexdigest(),
                         checked_at=checked_at, objects=entries, counts=counts)


@router.post("/jobs/{job_id}/export/opencti", response_model=ExportResult, response_model_exclude_unset=True,
             responses={
                 400: {"description": "The destination is not an administered name, or does not exist."},
                 404: {"description": "Job not found, or deleted during the export (`detail` then says that "
                                       "objects may already have been sent)."},
                 409: {"description": "No STIX bundle yet, the bundle's Stage 5 verdict is not `validated` "
                                       "(ADR-0084 refused `invalid`; #1187 also refuses `unverified`/`unknown`, "
                                       "like the preview #1142 — `detail` carries the verdict), the job's TLP or "
                                       "PAP is above the destination's max (fail-closed), the bundle is too large, "
                                       "an export of this bundle is already in progress / already failed after "
                                       "its attempts, the bundle was already delivered in the other mode "
                                       "(#1146), or `mode: \"draft\"` on a destination without draft "
                                       "workspaces (OpenCTI < 6.6.0 — `detail.error == \"draft_not_supported\"`; "
                                       "never a silent push to the base)."},
                 502: {"description": "The destination could not be reached or refused the push after "
                                       "OPENCTI_MAX_ATTEMPTS attempts: `detail` is the ledger row, status `failed`."},
                 503: {"description": "OPENCTI_TOKEN_FILE is not set, unreadable, too open (chmod 600), or empty."},
             })
@limiter.limit("10/minute")
def export_opencti(request: Request, job_id: str, body: ExportRequest):
    """Push the job's validated STIX bundle to an administered OpenCTI destination.

    The bundle is the stored one, sent as it stands (409 when absent or not
    `validated`: ADR-0084 refused `invalid`, #1187 refuses `unverified`/`unknown`
    too, like the preview #1142 — before any network call and any export_jobs
    row).  Fail-closed on TLP and PAP: a job more restrictive than
    the destination's max_tlp or max_pap is refused with 409.  The answer carries the ledger
    row: status, the idempotency key (sha256 of the bundle bytes), the attempts and
    the bounded result.  A second call with the same bundle and destination answers
    the delivered record without pushing again.

    `mode: "draft"` (#1146, ADR-0143) sends the bundle to a draft workspace of the
    destination instead of its knowledge base: the draft is resolved BEFORE any
    ledger row and any object mutation (a destination without draft workspaces,
    OpenCTI < 6.6.0, is an explicit 409 — never a silent push to the base), every
    mutation carries the `opencti-draft-id` header, and the delivered row's
    `result.draft` keeps the draft id, name and UI link."""
    dest, bundle = _export_input(job_id, body.destination)

    # Refuse a push whose bundle changed since the preview: 409 before any
    # network call and without writing an export_jobs row.  Absent: no check,
    # backwards compatible.
    if body.bundle_sha256 is not None:
        actual = hashlib.sha256(bundle).hexdigest()
        if body.bundle_sha256 != actual:
            raise HTTPException(409, "the bundle changed since the preview; preview again")

    idempotency_key = hashlib.sha256(bundle).hexdigest()

    # The ledger answers per (job, destination, bundle): a second export of an
    # already delivered bundle returns its row here, BEFORE any network call — so a
    # repeat never even resolves the draft.  A row delivered in the OTHER mode is
    # an explicit 409 refusal (#1146): the ledger never silently answers one mode's
    # record to the other mode's request.
    with get_conn() as conn:
        done = conn.execute(
            "SELECT id, job_id, destination, status, attempts, idempotency_key, result_json, error, "
            "created_at, updated_at FROM export_jobs WHERE job_id=? AND destination=? AND idempotency_key=?",
            (job_id, dest["name"], idempotency_key),
        ).fetchone()

    # The client (and its destination DNS re-check) is built only after the ledger
    # answered: a duplicate push must never pay a network resolution (#1271).  In
    # draft mode it is needed earlier than in direct mode, to resolve the draft
    # workspace.
    token = _read_export_token()
    client: OpenCTIClient | None = None
    if done is not None and done["status"] == "delivered":
        try:
            prev = json.loads(done["result_json"] or "{}")
        except ValueError:
            prev = {}
        prev_draft = isinstance(prev, dict) and isinstance(prev.get("draft"), dict)
        if prev_draft != (body.mode == "draft"):
            raise HTTPException(409, f"this bundle was already exported to {dest['name']!r} "
                                     f"in {'draft' if prev_draft else 'direct'} mode")
        return _result_response(done)

    draft: dict | None = None
    if body.mode == "draft":
        # ADR-0143: the draft is resolved BEFORE any ledger row and any object
        # mutation.  A destination without draft workspaces (OpenCTI < 6.6.0) is an
        # explicit 409 refusal here — never a silent push to the base.
        draft_name = f"{DRAFT_NAME_PREFIX}{idempotency_key[:16]}"
        try:
            client = OpenCTIClient(dest["url"], token=token)
            draft = client.ensure_draft(draft_name)
        except DraftUnsupportedError as exc:
            logger.warning("[export] job %s -> %s: draft export refused: %s",
                           one_line(job_id), dest["name"], one_line(str(exc), limit=200))
            raise HTTPException(409, detail={
                "error": "draft_not_supported",
                "destination": dest["name"],
                "detail": one_line(str(exc), limit=300),
            }) from None
        except (DestinationError, TokenError, ResponseError, OSError, httpx.HTTPError) as exc:
            # #1550: no ledger row exists yet, so none is written and the export can
            # be asked again.  The message may quote the destination's answer: the
            # token is masked in case that answer echoes it.
            reason = one_line(f"{type(exc).__name__}: {exc}".replace(token, "[token]"), limit=300)
            logger.warning("[export] job %s -> %s: the draft workspace could not be resolved: %s",
                           one_line(job_id), dest["name"], reason)
            raise HTTPException(502, detail={
                "error": "draft_unavailable",
                "destination": dest["name"],
                "detail": reason,
            }) from None
        logger.info("[export] job %s -> %s: draft workspace %s (%s, id %s)",
                    one_line(job_id), dest["name"], draft["name"],
                    "created" if draft["created"] else "reused", draft["id"][:12])

    max_attempts = env_int("OPENCTI_MAX_ATTEMPTS", default=DEFAULT_MAX_ATTEMPTS)
    backoff = env_float("OPENCTI_RETRY_BACKOFF_S", default=2.0)
    _sweep_interrupted()

    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                row = conn.execute(
                    "SELECT id, job_id, destination, status, attempts, idempotency_key, result_json, error, "
                    "created_at, updated_at FROM export_jobs WHERE job_id=? AND destination=? AND idempotency_key=?",
                    (job_id, dest["name"], idempotency_key),
                ).fetchone()
                if row is not None:
                    if row["status"] == "delivered":
                        # the other mode was already refused above (#1146)
                        return _result_response(row)
                    if row["status"] in ("pending", "sending"):
                        raise HTTPException(409, "an export of this bundle to this destination is already in progress")
                    if row["attempts"] >= max_attempts:
                        raise HTTPException(409, "this export already failed after "
                                                 f"{row['attempts']} attempts — see GET /api/jobs/{job_id}/export")
                    record_id, attempts = row["id"], row["attempts"]
                else:
                    try:
                        record_id = conn.execute(
                            "INSERT INTO export_jobs (job_id, destination, status, attempts, idempotency_key, "
                            "created_at, updated_at) VALUES (?,?, 'pending', 0, ?,?,?) RETURNING id",
                            (job_id, dest["name"], idempotency_key, now_iso(), now_iso()),
                        ).fetchone()["id"]
                    except psycopg.errors.ForeignKeyViolation as exc:
                        # The report was deleted after the read: the same answer as an unknown job (#1139).
                        raise HTTPException(404, "Job not found") from exc
                    except psycopg.errors.UniqueViolation as exc:
                        # Another process (API_WORKERS > 1, another replica — `_lock` is
                        # in-process only) committed the same (job_id, destination,
                        # idempotency_key) between our SELECT and this INSERT
                        # (uq_export_jobs_job_dest_key, v0026): the same 409 the dedup
                        # read above answers (#1271).
                        raise HTTPException(
                            409, "an export of this bundle to this destination is already in progress"
                        ) from exc
                    attempts = 0

    error: str | None = None
    pushed = False
    client_error: Exception = DestinationError("the client was not built")
    while attempts < max_attempts:
        attempts += 1
        if client is None:
            # direct mode: the client is built only now, after the ledger row exists —
            # a racing duplicate answers 409 without paying a DNS resolution (#1271) —
            # and before the row is read again, so a report deleted meanwhile is never
            # pushed (#1139).  Its failure is this attempt's failure, not a 500 that
            # leaves the row "in progress" (#1550).
            try:
                client = OpenCTIClient(dest["url"], token=token)
            except (DestinationError, TokenError, ResponseError, OSError, httpx.HTTPError) as exc:
                client_error = exc
        with _lock:
            with get_conn() as conn:
                with transaction(conn):
                    if not _update_record(conn, record_id, status="sending", attempts=attempts, error=None):
                        # The report was deleted before this attempt: the ledger row is gone.
                        if not pushed:
                            raise HTTPException(404, "Job not found")
                        logger.warning("[export] job %s -> %s: the report was deleted during the export; "
                                       "attempt %d failed, no other attempt is made",
                                       one_line(job_id), dest["name"], attempts - 1)
                        raise HTTPException(404, _DELETED_DURING_EXPORT)
        try:
            if client is None:
                raise client_error
            pushed = True
            payload = client.push_bundle(bundle, draft_id=draft["id"] if draft else None)
        except (DestinationError, TokenError, ResponseError, OSError, httpx.HTTPError) as exc:
            # The message is one log-safe line; it never holds the token (the token
            # is only ever in the Authorization header, which no exception prints).
            error = one_line(f"{type(exc).__name__}: {exc}", limit=300)
            safe_job_id = one_line(job_id, limit=200)
            logger.warning("[export] job %s -> %s attempt %d/%d failed: %s",
                           safe_job_id, dest["name"], attempts, max_attempts, error)
            with _lock:
                with get_conn() as conn:
                    with transaction(conn):
                        _update_record(conn, record_id, attempts=attempts, error=error)
            if attempts < max_attempts and backoff > 0:
                time.sleep(backoff * attempts)
            continue
        if draft is not None:
            # ADR-0143: the draft id, name and UI link stay in the ledger row's result.
            payload = {**payload, "draft": {
                "id": draft["id"], "name": draft["name"],
                "url": client.draft_url(draft["id"]), "created": draft["created"],
            }}
        result_json = _bounded_result_json(payload, env_int("OPENCTI_MAX_RESULT_CHARS", default=65536))
        with _lock:
            with get_conn() as conn:
                with transaction(conn):
                    # the push completed (per-object refusals are in the result, not a failure)
                    _update_record(conn, record_id, status="delivered", attempts=attempts,
                                   result_json=result_json, error=None)
                    row = conn.execute(
                        "SELECT id, job_id, destination, status, attempts, idempotency_key, result_json, error, "
                        "created_at, updated_at FROM export_jobs WHERE id=?",
                        (record_id,),
                    ).fetchone()
        if row is None:
            # The report was deleted during the push: the ledger row went by cascade.
            # This line is the only record of the delivery.
            logger.warning("[export] job %s -> %s: the report was deleted during the export; attempt %d was "
                           "delivered (key %s, %d imported, %d refused)",
                           one_line(job_id), dest["name"], attempts, idempotency_key[:12],
                           len(payload.get("imported", [])), len(payload.get("refused", [])))
            raise HTTPException(404, _DELETED_DURING_EXPORT)
        logger.info("[export] job %s -> %s delivered (attempt %d/%d, key %s, %d imported, %d refused)",
                    one_line(job_id), dest["name"], attempts, max_attempts, idempotency_key[:12],
                    len(payload.get("imported", [])), len(payload.get("refused", [])))
        return _result_response(row)

    # the attempts are spent: the row says failed, and the answer is that row
    with _lock:
        with get_conn() as conn:
            with transaction(conn):
                _update_record(conn, record_id, status="failed")
                row = conn.execute(
                    "SELECT id, job_id, destination, status, attempts, idempotency_key, result_json, error, "
                    "created_at, updated_at FROM export_jobs WHERE id=?",
                    (record_id,),
                ).fetchone()
    if row is None:
        # The report was deleted during the last push: the ledger row went by cascade.
        logger.warning("[export] job %s -> %s: the report was deleted during the export; attempt %d, the last, failed",
                       one_line(job_id), dest["name"], attempts)
        raise HTTPException(404, _DELETED_DURING_EXPORT)
    # Never silent: the refusal is the answer AND the ledger row.
    raise HTTPException(502, detail=_record_dict(row))


@router.post(
    "/jobs/{job_id}/push/taxii",
    response_model=TaxiiPushResponse,
    response_model_exclude_unset=True,
    responses={
        403: {"description": "The request requires analyst access."},
        404: {"description": "Job not found."},
        409: {"description": "No validated STIX bundle, bundle too large, or job TLP above TAXII_MAX_TLP."},
        429: {"description": "Push rate limit exceeded (10 per minute)."},
        502: {"description": "Upstream TAXII server rejected the push or failed TLS/transport."},
        503: {"description": "TAXII configuration or credentials are missing, invalid, or refused by SSRF rules."},
    },
)
@limiter.limit("10/minute")
def push_taxii(request: Request, job_id: str) -> TaxiiPushResponse:
    """Push the job's validated STIX bundle to the environment-configured TAXII 2.1 collection."""
    with get_conn() as conn:
        require_job(conn, job_id)
        job = conn.execute(
            "SELECT bundle_json, bundle_validation, bundle_validation_errors, tlp_level FROM jobs WHERE id=?",
            (job_id,),
        ).fetchone()
        stale = bundle_is_stale(conn, job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    if not job["bundle_json"]:
        raise HTTPException(409, "no STIX bundle yet — finalize the job first")
    if job["bundle_validation"] == "invalid":
        try:
            errors = json.loads(job["bundle_validation_errors"] or "[]")
        except ValueError:
            errors = []
        raise HTTPException(409, detail={"validation": "invalid", "errors": errors})
    if job["bundle_validation"] != "validated":
        raise HTTPException(409, "a validated STIX bundle is required")
    _refuse_stale(stale)

    bundle = job["bundle_json"].encode("utf-8")
    max_bundle = env_int("TAXII_MAX_BUNDLE_BYTES", default=DEFAULT_MAX_BUNDLE_BYTES)
    if max_bundle < 1:
        raise HTTPException(503, "TAXII_MAX_BUNDLE_BYTES must be >= 1")
    if len(bundle) > max_bundle:
        raise HTTPException(409, f"the bundle is {len(bundle)} bytes, above the TAXII cap of {max_bundle}")
    try:
        parsed = parse_json_bounded(bundle)
    except ResponseError:
        raise HTTPException(409, "the stored bundle is not usable") from None
    if (
        not isinstance(parsed, dict)
        or parsed.get("type") != "bundle"
        or not isinstance(parsed.get("objects"), list)
    ):
        raise HTTPException(409, "the stored bundle is not usable")

    try:
        config = TaxiiConfig.from_env()
    except TaxiiAuthError as exc:
        logger.warning("[taxii] auth configuration unusable: %s", one_line(str(exc)))
        raise HTTPException(
            503,
            "TAXII credentials are not usable (TAXII_AUTH_FILE missing, unreadable, or too permissive)",
        ) from None
    except TaxiiConfigError as exc:
        logger.warning("[taxii] configuration unusable: %s", one_line(str(exc)))
        raise HTTPException(503, one_line(str(exc), limit=200)) from None

    raw_tlp = job["tlp_level"]
    if raw_tlp is not None and raw_tlp.strip():
        try:
            job_tlp = normalise_tlp(raw_tlp)
        except ValueError:
            raise HTTPException(409, "the job TLP is unrecognized") from None
    else:
        try:
            job_tlp = tlp_default()
        except ValueError as exc:
            logger.warning("[taxii] STIX_TLP default is unusable: %s", one_line(str(exc)))
            raise HTTPException(503, "STIX_TLP configuration is unrecognized") from None

    effective_tlp = job_tlp
    try:
        bundle_tlp = extract_bundle_tlp(parsed)
        if bundle_tlp is not None and TLP_LEVELS.index(bundle_tlp) > TLP_LEVELS.index(job_tlp):
            effective_tlp = bundle_tlp
        enforce_tlp(effective_tlp, max_tlp=config.max_tlp)
    except TaxiiConfigError as exc:
        logger.warning("[taxii] configuration unusable: %s", one_line(str(exc)))
        raise HTTPException(503, one_line(str(exc), limit=200)) from None
    except TaxiiTlpError as exc:
        raise HTTPException(
            409,
            detail={
                "error": "tlp_too_high",
                "job_tlp_level": effective_tlp,
                "taxii_max_tlp": config.max_tlp,
                "detail": one_line(str(exc), limit=200),
            },
        ) from None

    try:
        client = TaxiiClient(config)
    except TaxiiAuthError as exc:
        logger.warning("[taxii] credentials unusable: %s", one_line(str(exc)))
        raise HTTPException(
            503,
            "TAXII credentials are not usable (TAXII_AUTH_FILE missing, unreadable, or too permissive)",
        ) from None
    except TaxiiConfigError as exc:
        logger.warning("[taxii] destination/config refused: %s", one_line(str(exc)))
        raise HTTPException(503, one_line(str(exc), limit=200)) from None

    try:
        result = client.push_bundle(bundle)
    except TaxiiBundleError as exc:
        raise HTTPException(409, one_line(str(exc), limit=200)) from None
    except (TaxiiUpstreamError, TaxiiResponseError, TaxiiCollectionError) as exc:
        msg = one_line(f"{type(exc).__name__}: {exc}", limit=300)
        logger.warning("[taxii] job %s push failed: %s", one_line(job_id, limit=200), msg)
        raise HTTPException(502, msg) from None

    logger.info(
        "[taxii] job %s -> collection %s (%d objects, %d batches, status=%s, key=%s)",
        one_line(job_id, limit=200),
        result.collection_id,
        result.objects_sent,
        result.batches,
        result.status,
        result.idempotency_key[:12],
    )
    return TaxiiPushResponse(
        job_id=job_id,
        collection_id=result.collection_id,
        api_root=result.api_root,
        objects_sent=result.objects_sent,
        batches=result.batches,
        status=result.status,
        success_count=result.success_count,
        failure_count=result.failure_count,
        pending_count=result.pending_count,
        status_ids=result.status_ids,
        idempotency_key=result.idempotency_key,
    )
