"""Who decided an entity or relationship was right (ADR-0058).

`accepted` = 1/0 used to be all the store knew, and three very different
events wrote it: an analyst clicking accept on one card, an analyst accepting
a whole type at once, and the review page itself, which on first load wrote
`accepted = 1` for every entity at or above 90 % confidence.  Calibration
(ADR-0051) and the promote list (ADR-0052) then read every `accepted = 1` back
as an analyst's verdict — including the LLM's own name lists, stored at 0.9
and so accepted by the page before anyone looked at them.

Every write of `accepted` now goes through `record()`, which stamps the row
with a `decision_origin` and appends one row per change to `review_decisions`,
a journal that is only ever inserted into:

* `human`       — one decision on one card
* `human_bulk`  — one click that decided many rows (a type, a group, a selection)
* `auto_policy` — `apply_auto_accept()` at the end of a job; `policy_version`
                  records the level and control-sample rate it ran with
* `default`     — accepted at insertion (relationships the pipeline emits)
* `baseline_stix` — accepted at insertion because the analyst's STIX bundle states it
                  (ADR-0090); written by the server, outside HUMAN_ORIGINS
* `propagated`  — copied from an analyst decision (the lexicon rescan, since
                  removed: only older rows carry it, with source `report_lexicon`)
* `legacy`      — decided before this column existed; cannot be told apart

Readers that learn from decisions ask for `HUMAN_ORIGINS` (or only `human`).
"""
from __future__ import annotations

import hashlib
import logging
import math
import os
from collections.abc import Sequence
from typing import Any

from pipeline.env_flags import env_float

logger = logging.getLogger(__name__)

HUMAN = "human"
HUMAN_BULK = "human_bulk"
AUTO_POLICY = "auto_policy"
DEFAULT = "default"
BASELINE_STIX = "baseline_stix"
PROPAGATED = "propagated"
LEGACY = "legacy"
# A rerun's copy of the parent job's decision (#690): written by the worker,
# never by a client, and not a human origin — the analyst did not re-decide here.
INHERITED = "inherited"

# The origins an API client may claim.  Anything automatic is written by the
# server itself, so a client can never label its own write as policy.
CLIENT_ORIGINS: frozenset[str] = frozenset({HUMAN, HUMAN_BULK})

# Decisions an analyst actually made.
HUMAN_ORIGINS: tuple[str, ...] = (HUMAN, HUMAN_BULK)

# The review UI's auto-accept tier, moved server-side.  Also the ceiling
# calibration puts on a proposed cutoff (pipeline.calibration).
AUTO_ACCEPT_LEVEL = 0.90

# The rows of `entities` / `relationships` that ship: accepted, or pending and
# not held back.  A row the pipeline held (ADR-0082: Stage 3d or 3f could not
# decide it, `held_reason` says why) ships only once an analyst accepts it.
# Every reader that describes what a report says — finalize, coverage, rule
# relevance — filters with this, so they cannot drift apart.
SHIPS = "(accepted = 1 OR (accepted IS NULL AND held_reason IS NULL))"

# The rows that do not ship: rejected, or held and not yet decided.  Graph
# completion may not add their triples back (ADR-0013, amendment 2026-10-26).
# Written out, not `NOT SHIPS`: for a held row `accepted = 1` is NULL, so
# `SHIPS` is NULL and so is its negation, and the row would be missed.
WITHHELD = "(accepted = 0 OR (accepted IS NULL AND held_reason IS NOT NULL))"

# ── held_reason vocabulary of Stage 3t, entity type verification (#949) ─────
# The reasons the type-verification pass writes into `entities.held_reason`
# when it cannot type a named-entity candidate with a citation located in the
# report (ADR-0082).  One vocabulary shared by the producer
# (pipeline/stage3b_validate.py) and the tests: a reason is never reworded in
# one place only, and a test refuses a reason outside this list.
TYPE_HELD_REASONS: tuple[str, ...] = (
    "type verification call failed",
    "type verification answer unparseable",
    "type verification answer silent on this entity",
    "type verification gave no type",
    "type outside the closed list",
    "type given without a quote",
    "quote not found in the text",
    "quote does not name the entity",
    "no type established for this name",
    "type verification answers conflict",
)

# ── held_reason of a name the report denies ─────────────────────────────────
# Every mention of the name is in a sentence that says it was not found
# (pipeline/entity_negation.py): held with that sentence, never deleted.
DENIED_PRESENCE_REASON = "the report says it was not observed"

# ── held_reason of a denial the report also contradicts (ADR-0156) ───────────
# One passage states the relationship, another denies it: the statement ships
# with its own dates, the denial waits here with its quote and its dates.  Set by
# the merge of the chunks, so it is not in Stage 3d's own REL_HELD_REASONS.
OPPOSITE_ASSERTION_REASON = "another passage states this relationship"
# The same merge, for two passages that agree on the relationship but not on how sure it is, or on who says it.
WEAKER_ASSERTION_REASON = "another passage says this with more certainty"

#: The entity types Stage 3t checks against a sentence of the report (#949).
TYPE_CHECKED: tuple[str, ...] = ("malware", "threat_actor", "tool", "campaign")

# A relationship whose quote says "the group" where two groups are possible (#951, pipeline/coref.py).
# Decided once the anaphors are resolved, whatever Stage 3d answered: not one of its reasons.
AMBIGUOUS_REFERENCE_REASON = "quote does not say which entity it refers to"

# ── held_reason vocabulary of Stage 3d, relationship verification (#670) ────────
# Same rule as TYPE_HELD_REASONS above: one vocabulary shared by the producer
# (pipeline/stage3d_verify.py, which refuses any reason outside it) and the
# tests.  The first seven reasons are the historical ones; the last six come
# with issue #670 — the verifier now says what the quoted sentence IS
# (`context`), and a claim verified by a sentence that is not a factual
# statement about the subject (a recommendation, a generic example, an
# unattributed citation, a partial negation) is held for review instead of
# shipping as affirmed.  A missing or unknown `context` is held too: with the
# rule on, the verifier that does not say what the quote IS has not decided
# (ADR-0082).  A denied claim is NOT held: it is kept and marked
# polarity=denied (ADR-0119) — the negation is preserved, not dropped.
REL_HELD_REASONS: tuple[str, ...] = (
    "verification call failed",
    "verification answer unparseable",
    "verification answer silent on this claim",
    "verification gave no true/false verdict",
    "verified without a quote",
    "quote not found in the text",
    "modality word missing from the quote",
    "quote is a recommendation, not a statement",
    "quote is a generic example, not a statement",
    "quote only cites a third party",
    "quote partially negates the claim",
    "verification gave an unknown context",
    "verification gave no context",
)

# ── Export modes (ADR-0111, issue #929) ──────────────────────────────────────
#
# The mode `all` ships SHIPS, the mode `reviewed_only` ships only rows with a
# positive decision recorded — `accepted = 1`, whatever decided it (an
# analyst, the auto-accept policy, the pipeline's own relationships).  A
# pending row (`accepted IS NULL`) is "non relu" and ships only in mode `all`;
# a rejected row ships in none.  The mode `human_only` ships only what a person
# decided: an analyst's acceptance, or the analyst's own STIX bundle (ADR-0090,
# `baseline_stix`), whose objects they brought.  The predicates sit beside SHIPS and the
# helpers below are the only way a reader picks one, so no reader writes the
# SQL twice.
EXPORT_MODE_ALL = "all"
EXPORT_MODE_REVIEWED_ONLY = "reviewed_only"
EXPORT_MODE_HUMAN_ONLY = "human_only"
# Named REVIEW_EXPORT_MODES, not EXPORT_MODES: pipeline/temporal.py already has
# an EXPORT_MODES (its temporal_export modes).
REVIEW_EXPORT_MODES: tuple[str, ...] = (EXPORT_MODE_ALL, EXPORT_MODE_REVIEWED_ONLY, EXPORT_MODE_HUMAN_ONLY)

REVIEWED_ONLY = "accepted = 1"
# The rows that do not ship in mode `reviewed_only`: rejected, or not decided
# yet (held or not).  Written out for the same NULL reason as WITHHELD.
_REVIEWED_ONLY_WITHHELD = "(accepted = 0 OR accepted IS NULL)"

_PERSONAL_ORIGINS = ", ".join(f"'{o}'" for o in (*HUMAN_ORIGINS, BASELINE_STIX))
HUMAN_ONLY = f"(accepted = 1 AND decision_origin IN ({_PERSONAL_ORIGINS}))"
# Its complement, NULLs included: `NOT IN` is NULL for a row with no origin.
_HUMAN_ONLY_WITHHELD = (f"(accepted = 0 OR accepted IS NULL OR decision_origin IS NULL "
                        f"OR decision_origin NOT IN ({_PERSONAL_ORIGINS}))")


def ship_predicate(mode: str = EXPORT_MODE_ALL) -> str:
    """The WHERE predicate of an export mode: `all` -> SHIPS, `reviewed_only`
    -> REVIEWED_ONLY, `human_only` -> HUMAN_ONLY.  Any other mode is a caller's bug, not a silent `all`."""
    if mode == EXPORT_MODE_REVIEWED_ONLY:
        return REVIEWED_ONLY
    if mode == EXPORT_MODE_HUMAN_ONLY:
        return HUMAN_ONLY
    if mode == EXPORT_MODE_ALL:
        return SHIPS
    raise ValueError(f"unknown export mode {mode!r}; known: {', '.join(REVIEW_EXPORT_MODES)}")


def withheld_predicate(mode: str = EXPORT_MODE_ALL) -> str:
    """The WHERE predicate of the rows that do NOT ship in `mode` (the refused
    triples Stage 4 may not build back): `all` -> WITHHELD, `reviewed_only` ->
    every rejected or undecided row, `human_only` -> those and every row
    accepted automatically."""
    if mode == EXPORT_MODE_REVIEWED_ONLY:
        return _REVIEWED_ONLY_WITHHELD
    if mode == EXPORT_MODE_HUMAN_ONLY:
        return _HUMAN_ONLY_WITHHELD
    if mode == EXPORT_MODE_ALL:
        return WITHHELD
    raise ValueError(f"unknown export mode {mode!r}; known: {', '.join(REVIEW_EXPORT_MODES)}")


def export_mode_from_env(default: str = EXPORT_MODE_ALL) -> str:
    """The installation's export mode of record: `EXPORT_MODE` (`all` by
    default — ADR-0111 keeps the current behaviour unless an operator opts in).
    The value is case-insensitive and surrounding whitespace is ignored; an
    unrecognised value falls back to `default` with a warning, like env_int."""
    raw = (os.getenv("EXPORT_MODE") or "").strip().lower()
    if raw in REVIEW_EXPORT_MODES:
        return raw
    if raw:
        logger.warning(
            f"EXPORT_MODE={raw!r} is not one of {', '.join(REVIEW_EXPORT_MODES)}; "
            f"using the default {default!r}"
        )
    return default


# The review class of a shipped row, as the bundle stamps it on the object the
# row became (ADR-0111): decided by a human, decided automatically, or not
# read yet.
REVIEW_HUMAN = "human"
REVIEW_AUTOMATIC = "automatic"
REVIEW_UNREVIEWED = "unreviewed"
REVIEW_CLASSES: tuple[str, ...] = (REVIEW_HUMAN, REVIEW_AUTOMATIC, REVIEW_UNREVIEWED)


def review_class(row: Any) -> str:
    """The ADR-0111 review class of an `entities`/`relationships` row:
    `human` when an analyst decided it, `automatic` when anything else did
    (`auto_policy`, `default`, `baseline_stix`, `legacy` — decided, but not
    provably by a person), `unreviewed` when nobody has (`accepted IS NULL`)."""
    if row["accepted"] is None:
        return REVIEW_UNREVIEWED
    if row["decision_origin"] in HUMAN_ORIGINS:
        return REVIEW_HUMAN
    return REVIEW_AUTOMATIC


# What `edit_confirms` read, repeated in the write: a rejection that landed in
# between must not be undone by the correction.
_ORIGINS = ", ".join(f"'{o}'" for o in HUMAN_ORIGINS)
STILL_UNREAD = f"accepted = 1 AND (decision_origin IS NULL OR decision_origin NOT IN ({_ORIGINS}))"


def edit_confirms(row: Any) -> bool:
    """Does correcting this row (its type, its name, its verb…) make its
    acceptance the analyst's?

    Yes for a row accepted automatically: whoever corrects it has read it.  Any
    other row keeps its decision — a pending one is still to be decided (a held
    one on its own card, ADR-0082), a rejected one does not come back, and one
    the analyst accepted is already theirs.

    The acceptance is recorded as `human_bulk`, not `human`: calibration and the
    auto-accept audit read `human` as "what the extractor said was right", and a
    row that had to be corrected says the opposite."""
    return row["accepted"] == 1 and row["decision_origin"] not in HUMAN_ORIGINS


def held_from_bulk_accept(row: Any, accepted: bool | None, origin: str) -> bool:
    """Would this write accept a held, still-pending row as part of a group?

    A held row is accepted one card at a time, by someone who read why it was
    held (ADR-0082); the bulk endpoints skip it, and a single write labelled
    `human_bulk` is refused for it."""
    return (accepted is True and origin == HUMAN_BULK
            and row["held_reason"] is not None and row["accepted"] is None)

_TABLES = {"entity": "entities", "relationship": "relationships"}


def control_sample_rate() -> float:
    """Share of would-be auto-accepts left pending for an analyst to confirm.

    Those confirmations are the only unbiased labels above AUTO_ACCEPT_LEVEL,
    so they measure what auto-accept actually lets through.  0 disables.
    """
    rate = env_float("REVIEW_CONTROL_SAMPLE_RATE", default=0.10)
    if not math.isfinite(rate):   # NaN passes min/max unchanged (#886)
        return 0.10
    return min(max(rate, 0.0), 1.0)


def policy_version(level: float = AUTO_ACCEPT_LEVEL, rate: float | None = None) -> str:
    """The parameters an auto-accept ran with, stored on every row it decided."""
    rate = control_sample_rate() if rate is None else rate
    return f"auto-accept/1 level={level:.2f} control={rate:.2f}"


def in_control_sample(row_id: str, rate: float) -> bool:
    """Deterministic draw on the row id — the same row always lands the same way,
    so a re-run of the policy never flips a row in or out of the sample."""
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    digest = hashlib.sha256(row_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") / 2**64 < rate


def record(
    conn,
    kind: str,
    where: str,
    params: Sequence[Any],
    *,
    accepted: bool | None,
    origin: str,
    decided_at: str,
    policy: str | None = None,
    actor: str | None = None,
) -> int:
    """Set `accepted` on every `kind` row matching `where`, and journal each one.

    One statement, so the journal and the rows cannot disagree: the rows are
    locked and read (for the previous value), updated, and the journal is
    written from what the UPDATE returned.  Rows whose `(accepted,
    decision_origin, policy_version)` already match are skipped, so a pure
    no-op writes neither the row nor a journal line (#1875).  `where` must
    only reference the target table's columns.  Returns the number of rows
    decided.
    """
    table = _TABLES[kind]
    value = None if accepted is None else (1 if accepted else 0)
    sql = (
        f"WITH old AS (SELECT id, accepted AS prev FROM {table} WHERE ({where}) "
        "AND (accepted IS DISTINCT FROM ? "
        "OR decision_origin IS DISTINCT FROM ? "
        "OR policy_version IS DISTINCT FROM ?) FOR UPDATE), "
        f"upd AS (UPDATE {table} t SET accepted=?, decision_origin=?, decided_at=?, policy_version=? "
        "FROM old WHERE t.id = old.id RETURNING t.id, t.job_id, old.prev) "
        "INSERT INTO review_decisions "
        "(job_id, target_kind, target_id, previous, accepted, origin, actor, policy_version, created_at) "
        "SELECT job_id, ?, id, prev, ?, ?, ?, ?, ? FROM upd"
    )
    cur = conn.execute(sql, (
        *params,
        value, origin, policy,
        value, origin, decided_at, policy,
        kind, value, origin, actor, policy, decided_at,
    ))
    return cur.rowcount


def apply_auto_accept(
    conn,
    job_id: str,
    decided_at: str,
    *,
    level: float = AUTO_ACCEPT_LEVEL,
    rate: float | None = None,
) -> dict[str, int]:
    """Accept a finished job's high-confidence entities, minus a control sample.

    Only rows nobody has decided yet (`decision_origin IS NULL`): a row an
    analyst reset to pending keeps `human` and is never re-accepted.  The
    control sample is drawn from the same eligible rows and left pending with
    `control_sample = 1`, for the review page to flag.

    Relationships are not touched: the pipeline already stores them accepted
    (`default`), so the page's old relationship rule never had a pending row
    to act on.
    """
    rate = control_sample_rate() if rate is None else rate
    eligible = conn.execute(
        "SELECT id FROM entities WHERE job_id=? AND accepted IS NULL AND held_reason IS NULL "
        "AND decision_origin IS NULL AND control_sample=0 AND confidence >= ?",
        (job_id, level),
    ).fetchall()
    control = [r["id"] for r in eligible if in_control_sample(r["id"], rate)]
    for i in range(0, len(control), 500):
        batch = control[i:i + 500]
        marks = ",".join("?" for _ in batch)
        conn.execute(
            f"UPDATE entities SET control_sample=1 WHERE id IN ({marks})", tuple(batch),
        )
    accepted = record(
        conn, "entity",
        "job_id=? AND accepted IS NULL AND held_reason IS NULL AND decision_origin IS NULL "
        "AND control_sample=0 AND confidence >= ?",
        (job_id, level),
        accepted=True, origin=AUTO_POLICY, decided_at=decided_at,
        policy=policy_version(level, rate),
    )
    return {"accepted": accepted, "control_sample": len(control)}


def auto_accept_audit(conn) -> list[dict]:
    """What the control sample says about auto-accept, per (source, entity_type).

    `precision` is the share of control-sample rows an analyst accepted, among
    those an analyst has decided one at a time — the estimate of how often an
    auto-accepted row of that kind is right.  A row the analyst reset to
    pending carries `human` but no verdict (accepted IS NULL) and is not
    counted as decided.
    """
    rows = conn.execute(
        "SELECT source, entity_type, "
        "COUNT(*) AS sampled, "
        "SUM(CASE WHEN decision_origin=? AND accepted IS NOT NULL THEN 1 ELSE 0 END) AS decided, "
        "SUM(CASE WHEN decision_origin=? AND accepted=1 THEN 1 ELSE 0 END) AS confirmed "
        "FROM entities WHERE control_sample=1 GROUP BY source, entity_type "
        "ORDER BY source, entity_type",
        (HUMAN, HUMAN),
    ).fetchall()
    out = []
    for r in rows:
        decided = int(r["decided"] or 0)
        confirmed = int(r["confirmed"] or 0)
        out.append({
            "source": r["source"],
            "entity_type": r["entity_type"],
            "sampled": int(r["sampled"]),
            "decided": decided,
            "confirmed": confirmed,
            "precision": round(confirmed / decided, 4) if decided else None,
        })
    return out
