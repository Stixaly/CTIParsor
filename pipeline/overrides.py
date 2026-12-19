"""Analyst-grown deny / promote lists — runtime side (ADR-0052).

`pipeline/stage2d_cyner.py` carries hand-kept lists of things the model gets
wrong (`_ORG_BLOCKLIST`, `_KNOWN_NON_MALWARE`, `_KNOWN_NON_ACTORS`), each
enumerated after someone read a real report's noise.  The `entity_overrides`
table is the same idea fed by the review UI instead of by hand:

* a `deny` row drops an exact `(value, entity_type)` from every NER stage's
  output — the gazetteer, CyNER, GLiNER, and the LLM's name and target lists
  (`without_denied`, called on the worker's store and the CLI's Stage 4);
* a `promote` row adds a term the analysts keep accepting (or created by
  hand) to the Stage 2b gazetteer, so the next report finds it
  deterministically at gazetteer confidence, before any model runs.

Only rows with `status = 'active'` act.  `pipeline/promotion.py` writes
`candidate` rows from the decisions and never touches a status; turning a
candidate active is a human's call (API or CLI).

The list is re-read at the start of every traitement and every finalize — once
per bundle, so every reader of one bundle sees the same version — never once
per process: a row another process activated is used by the next bundle,
without any restart (#1128).  A failed read is never cached: it fails soft
(no row acts), logs a warning when a store is configured (a CLI without one
stays silent), and the next call reads again, so one failure cannot hide the
rows a later, successful read returns.  A failed read on a configured store is
counted per process and exposed at GET /metrics, and the finalisation refuses
to build a bundle on one (#1198).  `reload()` — the API's mutation
routes — still forces a re-read in the receiving process at once.  Asking
never creates a store as a side effect.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
from typing import TYPE_CHECKING

from api.logging_config import get_logger
from models.schemas import RawEntity
from pipeline.env_flags import env_bool

if TYPE_CHECKING:  # pragma: no cover - stage3_llm imports the stages that import this module
    from pipeline.stage3_llm import LLMEnrichmentResult

logger = get_logger(__name__)

# Types a deny row may name: the named SDOs a stage can mislabel.  IoC types
# are per-report facts (an address rejected in one report says nothing about
# the next), and TTPs are keyed by ATT&CK id, not by surface form.
NAMED_TYPES: frozenset[str] = frozenset({
    "malware", "threat_actor", "intrusion_set", "tool",
    "campaign", "infrastructure", "identity", "location",
})

# Types the Stage 2b gazetteer emits — the only ones a promote row can carry.
GAZETTEER_TYPES: frozenset[str] = frozenset({"malware", "threat_actor", "tool"})

ACTIONS: tuple[str, ...] = ("deny", "promote")
STATUSES: tuple[str, ...] = ("candidate", "active", "ignored")


def overrides_enabled() -> bool:
    """True when ENTITY_OVERRIDES_ENABLED is on, which is the default."""
    return env_bool("ENTITY_OVERRIDES_ENABLED", default=True)


def normalise(value: str) -> str:
    """The match key: exact whole value, case-folded, outer whitespace dropped."""
    return value.strip().lower()


# The active rows of the bundle being processed.  begin_bundle() starts a bundle;
# the first read after it re-reads the table and every reader until the next
# begin_bundle() gets that one version.  _run_bundle records the bundle a pipeline
# run opened, so a finalize that follows the run in the same process keeps the
# run's version instead of changing it mid-bundle.
_bundle: int = 0
_run_bundle: int = -1
_snapshot: tuple[frozenset[tuple[str, str]], tuple[dict, ...]] | None = None
_snapshot_bundle: int = -1
# True when the last read of the active rows failed on a CONFIGURED store (a CLI
# without one is not a failure): fail-soft made no row act for this bundle.
_snapshot_failed: bool = False
# How many reads of the active rows failed on a CONFIGURED store in this process,
# never reset (a Prometheus counter is monotonic per process).  A fail-soft read
# is invisible in the data it produced, so it is counted here and exposed at
# GET /metrics as ctiparsor_overrides_read_failures_total (#1198).
_read_failures_total: int = 0
# One process can touch the lists from several threads (the API serves bundle
# exports and override mutations from a thread pool): the bundle counter, the
# snapshot and the gazetteer caches a begin_bundle() invalidates all change under
# this lock, so a begin landing mid-read cannot claim the in-flight result.
_state_lock = threading.RLock()


def _store_configured() -> bool:
    """True when a job store is configured.  The CLI without DATABASE_URL has none."""
    try:
        import api.db as db
        return bool(getattr(db, "DATABASE_URL", None))
    except Exception:  # noqa: BLE001 — api.db always imports here; an import failure just means no store configured
        return False


# The credential part of a URL (user:password@), as a driver or backend_from_url can
# echo it in an error message — in raw or repr-escaped form.
_URL_CREDENTIALS = re.compile(r"(?<=//)[^/\s@]+(?=@)")


def _safe_reason(exc: Exception) -> str:
    """The exception for a log line, with the store URL redacted in every form it can
    take: backend_from_url logs it as {url!r} — repr-escaped, so a password holding a
    backslash or a quote is NOT the raw URL string — and psycopg can echo the raw
    conninfo string.  The credentials of any other URL in the message go too."""
    msg = str(exc)
    db = sys.modules.get("api.db")   # imported by _read_active() before any failure can be logged
    url = getattr(db, "DATABASE_URL", None) if db is not None else None
    if url:
        msg = msg.replace(url, "<redacted DATABASE_URL>")
        msg = msg.replace(repr(url), "<redacted DATABASE_URL>")
    msg = _URL_CREDENTIALS.sub("<redacted>", msg)
    return f"{type(exc).__name__}: {msg}"


def _read_active() -> tuple[frozenset[tuple[str, str]], tuple[dict, ...]]:
    """One read of the active rows.  Raises whatever the store raises."""
    import api.db as db

    rows = db.get_conn().execute(
        "SELECT term, entity_type, action, display FROM entity_overrides WHERE status='active'"
    ).fetchall()
    denied: set[tuple[str, str]] = set()
    promoted: list[dict] = []
    for r in rows:
        term = normalise(r["term"])
        if r["action"] == "deny":
            denied.add((term, r["entity_type"]))
        elif r["action"] == "promote" and r["entity_type"] in GAZETTEER_TYPES:
            promoted.append({
                "name": term,
                "canonical": (r["display"] or "").strip() or r["term"].strip(),
                "entity_type": r["entity_type"],
                "mitre_id": None,
                "domain": "override",
            })
    return frozenset(denied), tuple(promoted)


def _load_active() -> tuple[frozenset[tuple[str, str]], tuple[dict, ...]]:
    """(denied keys, promoted gazetteer entries) for the bundle being processed.

    Cached once per bundle (begin_bundle() starts a new one), so a whole bundle
    sees one version.  A failed read is NEVER cached: it returns the empty list
    — a warning when a store is configured, silent in a CLI without one — and
    the next call reads again, so one failure cannot hide the rows a later,
    successful read returns (#1128).
    """
    global _snapshot, _snapshot_bundle, _snapshot_failed, _read_failures_total
    if not overrides_enabled():
        return frozenset(), ()
    with _state_lock:
        if _snapshot is not None and _snapshot_bundle == _bundle:
            return _snapshot
        # The bundle this read belongs to, captured before the read: a
        # begin_bundle() another thread runs while the read is in flight opens a
        # NEW bundle and must not claim this result for it.
        bundle = _bundle
        try:
            result = _read_active()
        except Exception as exc:  # a missing table or store is the normal CLI case
            _snapshot_failed = _store_configured()
            if _snapshot_failed:
                _read_failures_total += 1
                logger.warning(f"[overrides] entity_overrides unreadable ({_safe_reason(exc)}); "
                               "no deny/promote row acts until a read succeeds")
            else:
                logger.debug(f"[overrides] none loaded ({_safe_reason(exc)})")
            return frozenset(), ()
        if result[0] or result[1]:
            logger.info(f"[overrides] {len(result[0])} deny / {len(result[1])} promote row(s) active")
        _snapshot = result
        _snapshot_bundle = bundle
        _snapshot_failed = False
        return result


def begin_bundle() -> None:
    """Start a new traitement / finalize: the active rows are re-read once, at the
    next read, and every reader until the next begin_bundle() sees that version.
    The gazetteer caches built on the promoted rows go with the snapshot."""
    global _bundle, _snapshot_failed
    with _state_lock:
        _bundle += 1
        _snapshot_failed = False
        try:
            from pipeline import stage2b_gazetteer
            stage2b_gazetteer._read_index.cache_clear()
            stage2b_gazetteer._build_automaton.cache_clear()
            stage2b_gazetteer._policy_index.cache_clear()
            stage2b_gazetteer._shared_groups.cache_clear()
        except ImportError:  # pragma: no cover - the gazetteer module is always importable here
            pass


def begin_run() -> None:
    """A pipeline run starts (Stage 2b's entry): open its bundle, so the whole
    run — every stage, Stage 4 included — reads one version of the lists."""
    global _run_bundle
    with _state_lock:
        begin_bundle()
        _run_bundle = _bundle


def begin_finalize() -> None:
    """A finalize starts (api/worker.py reads the lists through without_denied_listed
    first): re-read the lists once for it — unless a run already opened this bundle
    in this process, in which case the finalize keeps the run's version."""
    with _state_lock:
        if _run_bundle != _bundle:
            begin_bundle()


def denied_keys() -> frozenset[tuple[str, str]]:
    """The active deny rows, as (normalised value, entity type) pairs."""
    return _load_active()[0]


def promoted_entries() -> list[dict]:
    """Gazetteer entries (the shape `pipeline/data/gazetteer.json` uses) for every active promote row."""
    return [dict(e) for e in _load_active()[1]]


def read_failed() -> bool:
    """True when the active rows could not be read for the bundle being processed (a
    store is configured and its read failed): fail-soft made no deny/promote row act
    and a warning was logged; the next read tries again.  Stage 2b's report flags it,
    so a bundle never ships a denied name with no visible trace (#1128), and the
    finalisation paths of api/worker.re_run_final_stages treat it as a failure and
    refuse to build at all (#1198)."""
    return _snapshot_failed


def read_failure_count() -> int:
    """How many reads of the active rows failed on a configured store in this process
    since it started (never reset): exposed at GET /metrics as the
    ctiparsor_overrides_read_failures_total counter (#1198)."""
    with _state_lock:
        return _read_failures_total


def overrides_fingerprint() -> str:
    """A content hash of the active rows, for the run config: the counts alone
    cannot tell that one deny row was swapped for another.  Independent of row
    order; changes with any row's content."""
    payload = {
        "deny": sorted([term, entity_type] for term, entity_type in denied_keys()),
        "promote": sorted(promoted_entries(), key=lambda e: json.dumps(e, sort_keys=True)),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def is_denied(value: str, entity_type: str) -> bool:
    """True when the value, once normalised, with this entity type is an active deny row."""
    return (normalise(value), entity_type) in denied_keys()


def drop_denied(entities: list[RawEntity]) -> list[RawEntity]:
    """*entities* without the ones an active deny row names.  A no-op list
    pass-through when nothing is denied, so a stage pays nothing by default."""
    keys = denied_keys()
    if not keys:
        return entities
    kept = [e for e in entities if (normalise(e.value), e.entity_type.value) not in keys]
    if len(kept) != len(entities):
        logger.info(f"[overrides] deny rows dropped {len(entities) - len(kept)} of {len(entities)} entities")
    return kept


def _not_denied(names: list[str], entity_type: str) -> list[str]:
    return [n for n in names if not is_denied(n, entity_type)]


# The LLM's lists a deny row takes names from, with the entity type each is denied as.
_DENIABLE_LISTS = (
    ("malware_families", "malware"),
    ("threat_actors", "threat_actor"),
    ("tools", "tool"),
    ("targeted_countries", "location"),
    ("targeted_sectors", "identity"),
)


def without_denied_listed(llm_result: LLMEnrichmentResult) -> tuple[LLMEnrichmentResult, tuple[tuple[str, str], ...]]:
    """`without_denied`, and the (name, entity type) pairs it took out, in the
    order the lists hold them (the campaign last).  Both bundle paths record
    them in the ledger as `dropped / denied` (ADR-0061).

    A finalize starts here — api/worker.py reads the lists through this first —
    so the active rows are re-read once for this finalize (#1128).
    """
    begin_finalize()
    if not denied_keys():
        return llm_result, ()
    removed = [(n, etype) for field, etype in _DENIABLE_LISTS
               for n in getattr(llm_result, field) if is_denied(n, etype)]
    campaign = llm_result.campaign_name
    if campaign and is_denied(campaign, "campaign"):
        removed.append((campaign, "campaign"))
    kept = llm_result.model_copy(update={
        "malware_families": _not_denied(llm_result.malware_families, "malware"),
        "threat_actors": _not_denied(llm_result.threat_actors, "threat_actor"),
        "tools": _not_denied(llm_result.tools, "tool"),
        "campaign_name": None if campaign and is_denied(campaign, "campaign") else campaign,
        "targeted_countries": _not_denied(llm_result.targeted_countries, "location"),
        "targeted_sectors": _not_denied(llm_result.targeted_sectors, "identity"),
    })
    return kept, tuple(removed)


def without_denied(llm_result: LLMEnrichmentResult) -> LLMEnrichmentResult:
    """*llm_result* without the names an active deny row names (ADR-0052): the
    LLM's malware, threat-actor, tool and campaign names, and its targeted
    countries (type `location`) and sectors (type `identity`).  Those lists
    reach the bundle without passing through a stage, so the API worker (on
    the store and on finalize) and the CLI's Stage 4 both call this: a denied
    name is dropped on every path.  With nothing denied the object comes back
    as it is; otherwise a copy, and the argument is not changed."""
    return without_denied_listed(llm_result)[0]


def reload() -> None:
    """Forget the cached rows — and the gazetteer automaton built on them.  The
    API's mutation routes call this so the receiving process re-reads at once;
    every process also re-reads on its own at the start of each traitement /
    finalize (begin_bundle()), so the other processes need no call (#1128)."""
    begin_bundle()
