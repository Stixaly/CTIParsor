"""Suggest related reports using whole values that ship on both sides (#694)."""
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response

from api.db import DB_ERRORS, get_conn, transaction
from api.logging_config import get_logger
from api.rate_limit import limiter
from api.response_models.related import (
    EvidenceCounts,
    RelatedEvidence,
    RelatedExclusions,
    RelatedReport,
    RelatedReports,
    Strength,
)
from api.routes.search import SEARCH_RATE_LIMIT
from models.schemas import EntityType
from pipeline.aliases import alias_surface_forms, canonical_name, mitre_id_for
from pipeline.benign import benign_reason
from pipeline.decisions import SHIPS

router = APIRouter(prefix="/api/jobs", tags=["related"])
logger = get_logger(__name__)

SOURCE_ROWS = 256
VALUE_BYTES = 1024
PROBE_ROWS = 256
# Spellings looked up per comparison. A probe returns at most PROBE_ROWS rows, so the work is bounded by
# spellings x rows. Measured on 5,000 reports with 255 rows per spelling: about 170 ms median at 256
# spellings, about 380 ms with the whole 673-spelling set of 256 actor values.
PROBE_SPELLINGS = 256
FILENAME_CHARS = 240
EVIDENCE_LIMIT = 5
FREQUENCY_SAMPLE = 1000
FREQUENCY_MIN_STORE = 20
# A value is common at max(floor, 10 % of the analysed cohort) documents: floor 10 for strong evidence,
# 5 for medium and weak. Disabled under FREQUENCY_MIN_STORE analysed reports.
FREQUENCY_FLOOR = {"strong": 10, "medium": 5, "weak": 5}
FREQUENCY_DIVISOR = 10
STATEMENT_TIMEOUT = "750ms"

_ANALYSED = ("for_review", "reviewing", "completed")
_STRONG = (
    EntityType.MD5, EntityType.SHA1, EntityType.SHA256, EntityType.SHA512,
    EntityType.DOMAIN, EntityType.IPV4, EntityType.IPV6, EntityType.URL, EntityType.EMAIL,
    EntityType.REGISTRY_KEY, EntityType.MUTEX, EntityType.COMMAND_LINE,
)
_MEDIUM = (EntityType.THREAT_ACTOR, EntityType.INTRUSION_SET, EntityType.MALWARE, EntityType.CAMPAIGN, EntityType.CVE)
_WEAK = (EntityType.TOOL, EntityType.TTP, EntityType.TECHNIQUE)
# The shipped gazetteer distinguishes actors and software; it has no campaign
# entries. An actor alias used as a campaign name must stay a literal.
_NAMED = {
    EntityType.THREAT_ACTOR: "threat-actor", EntityType.INTRUSION_SET: "intrusion-set",
    EntityType.MALWARE: "malware",
}
# The index finds case variants; the checks below keep only the ASCII ones. Mutexes and command lines are
# compared exactly. A URL folds its scheme and host only: user info, path, query and fragment are exact.
_EXACT = (EntityType.MUTEX, EntityType.COMMAND_LINE)
_URL_START = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")
_STRENGTHS: tuple[Strength, ...] = ("strong", "medium", "weak")
_RANK = {strength: index for index, strength in enumerate(_STRENGTHS)}
_FORCE = {kind: strength for strength, kinds in zip(_STRENGTHS, (_STRONG, _MEDIUM, _WEAK), strict=True)
          for kind in kinds}

# Bound the source before reading its value texts. The job_id index serves the
# source scan; ordering IDs makes the capped sample reproducible.
_SOURCE_SQL = f"""
    WITH source AS MATERIALIZED (
        SELECT id, status FROM jobs WHERE id = ?
    ), entities_to_read AS MATERIALIZED (
        SELECT id, entity_type, CASE WHEN entity_type = ANY(?) THEN 0
                                    WHEN entity_type = ANY(?) THEN 1 ELSE 2 END AS priority
        FROM entities
        WHERE job_id = (SELECT id FROM source WHERE status = ANY(?))
          AND entity_type = ANY(?) AND {SHIPS}
        ORDER BY priority, id
        LIMIT ?
    ), cohort AS (
        SELECT count(*) AS size FROM (SELECT 1 FROM jobs WHERE status = ANY(?) LIMIT ?) analysed
    )
    SELECT source.status, cohort.size, chosen.entity_type,
           CASE WHEN octet_length(e.value) <= ? THEN e.value END AS value,
           CASE WHEN octet_length(e.value) <= ? THEN lower(e.value) END AS folded
    FROM source CROSS JOIN cohort
    LEFT JOIN entities_to_read chosen ON true
    LEFT JOIN entities e ON e.id = chosen.id
    ORDER BY chosen.priority, chosen.id
"""

# One probe per spelling: the index finds the rows, the LIMIT caps them before the
# type and review filters, so rejected or mis-typed rows cannot force an unbounded scan.
_MATCH_SQL = f"""
    SELECT probe.key, hit.capped, hit.job_id
    FROM unnest(?::int[], ?::text[], ?::text[], ?::int[], ?::text[], ?::int[], ?::text[], ?::int[])
        probe(key, kind, spelling, at1, text1, at2, text2, chars)
    CROSS JOIN LATERAL (
        WITH raw AS MATERIALIZED (
            SELECT job_id, entity_type, accepted, held_reason,
                   CASE WHEN probe.at1 IS NOT NULL OR probe.chars IS NOT NULL THEN value END AS exact_value
            FROM entities
            WHERE lower(value) = lower(probe.spelling)
            LIMIT ?
        ), probe_size AS (SELECT count(*) AS size FROM raw)
        SELECT false AS capped, job_id FROM raw, probe_size
        WHERE probe_size.size <= ? AND entity_type = probe.kind AND {SHIPS}
          AND (probe.at1 IS NULL OR substr(exact_value, probe.at1, length(probe.text1)) = probe.text1)
          AND (probe.at2 IS NULL OR substr(exact_value, probe.at2) = probe.text2)
          AND (probe.chars IS NULL OR octet_length(left(exact_value, probe.chars)) = probe.chars)
        GROUP BY job_id
        UNION ALL
        SELECT true, NULL FROM probe_size WHERE probe_size.size > ?
    ) hit
"""

# One read per distinct candidate, not per matched row: its status, whether it is in the source's rerun
# family (recursive; UNION visits each member once, even in a cycle, and a deleted parent still connects
# its siblings through its id) and whether it is an identical import.
_CANDIDATE_SQL = """
    WITH RECURSIVE source AS MATERIALIZED (
        SELECT id, source_sha256 FROM jobs WHERE id = ?
    ), family(id) AS (
        SELECT id FROM source
        UNION
        SELECT relative.id FROM family f CROSS JOIN LATERAL (
            SELECT parent_job_id AS id FROM jobs WHERE id = f.id AND parent_job_id IS NOT NULL
            UNION ALL
            SELECT id FROM jobs WHERE parent_job_id = f.id
        ) relative
    )
    SELECT j.id, j.status, j.source_sha256 AS fingerprint,
           EXISTS (SELECT 1 FROM family f WHERE f.id = j.id) AS in_family,
           j.source_sha256 = source.source_sha256 AS identical
    FROM jobs j CROSS JOIN source
    WHERE j.id = ANY(?::text[])
"""


@dataclass(frozen=True)
class _Key:
    kind: EntityType
    value: str
    strength: Strength
    spellings: tuple[str, ...]
    # Exact spans (1-based start, text) that a candidate's value must carry verbatim; the lookup covers the rest.
    spans: tuple[tuple[int, str], ...] = ()
    # Characters from the start that a candidate must hold as ASCII: the folded part of a URL.
    prefix: int | None = None


# A URL's authority (scheme-and-host, user info, port) ends at the first of these; a backslash ends it too.
_AUTHORITY_END = "/?#\\"
# A host folds only when it is plainly a host: letters, digits, dots, hyphens, underscores, an optional port,
# or a bracketed IPv6 address. Anything else is compared exactly.
_PLAIN_HOST = re.compile(r"(?:\[[0-9A-Fa-f:.]*\]|[A-Za-z0-9._-]*)(?::[0-9]*)?")


def _exact(kind: EntityType, value: str) -> _Key:
    """A value compared exactly: the candidate's text must be the same."""
    return _Key(kind, value, _FORCE[kind], (value,), ((1, value),))


def _url_key(value: str, folded: str) -> _Key:
    """Scheme and host fold, ASCII only; the user info, the path, the query and the fragment are exact.

    The user info sits between the scheme and the host, so it is one exact span and the rest after the
    host is another. A URL is compared exactly as a whole when it has no scheme, when its scheme, user info
    or host is not ASCII, or when its host is not plainly a host."""
    start = _URL_START.match(value)
    if start is None:
        return _exact(EntityType.URL, value)
    end = start.end()
    stop = next((i for i in range(end, len(value)) if value[i] in _AUTHORITY_END), len(value))
    authority = value[end:stop]
    at = authority.rfind("@")
    userinfo, host = authority[:at + 1], authority[at + 1:]
    if not value[:stop].isascii() or not _PLAIN_HOST.fullmatch(host):
        return _exact(EntityType.URL, value)
    display = value[:end].lower() + userinfo + host.lower() + value[stop:]
    return _Key(EntityType.URL, display, _FORCE[EntityType.URL], (folded,),
                ((end + 1, userinfo), (stop + 1, value[stop:])), prefix=stop)


def _key(kind: EntityType, value: str, folded: str) -> _Key:
    """Expand only aliases that resolve back to the same typed ATT&CK identity."""
    strength = _FORCE[kind]
    if kind is EntityType.URL:
        return _url_key(value, folded)
    if kind in _EXACT:
        return _exact(kind, value)
    stix_type = _NAMED.get(kind)
    mid = mitre_id_for(value, stix_type) if stix_type and value == value.strip() else None
    if mid:
        spellings = tuple(sorted(form for form in alias_surface_forms(value, stix_type)
                                 if mitre_id_for(form, stix_type) == mid))
        name = canonical_name(value, stix_type)
        display = name if mitre_id_for(name, stix_type) == mid else mid
        return _Key(kind, display, strength, spellings)
    # Literal values fold ASCII letters only. PostgreSQL lower() also maps some non-ASCII letters to ASCII
    # (U+0130, U+212A), so a non-ASCII literal is compared exactly.
    if not value.isascii():
        return _exact(kind, value)
    return _Key(kind, folded, strength, (folded,))


def _slots(key: _Key, spelling: str) -> tuple[int | None, str | None, int | None, str | None, int | None]:
    """The exact checks of a probe as SQL columns: two spans, then the ASCII prefix length (NULL where absent).

    A spelling checked for ASCII folding: a candidate whose first characters are not ASCII is another value
    (PostgreSQL lower() may fold it to ASCII). A non-ASCII spelling is compared exactly."""
    if key.spans:
        first, second = [*key.spans, None, None][:2]
        return (*(first or (None, None)), *(second or (None, None)), key.prefix)
    if spelling.isascii():
        return (None, None, None, None, len(spelling))
    return (1, spelling, None, None, None)


def _document(candidate: str, row: Any) -> tuple[str, str]:
    """The document a candidate is: its fingerprint when it has one. A rerun copies its parent's fingerprint
    (api/routes/rerun.py), so the runs and identical imports of one report are one document. Without a
    fingerprint (imports from before fingerprints, and runs of those) a candidate is its own document."""
    return ("fingerprint", row["fingerprint"]) if row["fingerprint"] else ("job", candidate)


def _documents(hits: dict[str, str | None], job_id: str, info: dict[str, Any]) -> int:
    """Distinct documents holding a value: the source, its rerun family and its identical imports are the
    source's one document; each other candidate holding the value counts once per document it is."""
    family = any(candidate == job_id or exclusion for candidate, exclusion in hits.items())
    others = {_document(candidate, info[candidate]) for candidate, exclusion in hits.items()
              if candidate != job_id and not exclusion}
    return int(family) + len(others)


def _common_at(strength: Strength, cohort: int) -> int:
    """Documents at which a value of this strength is common, for a cohort already capped at 1,000."""
    return max(FREQUENCY_FLOOR[strength], -(-cohort // FREQUENCY_DIVISOR))


def _suggest(job_id: str, limit: int) -> RelatedReports:
    """Read the bounded source and probe sets, then resolve live filenames for the ranked page."""
    excluded = RelatedExclusions()
    with transaction(get_conn()) as conn:
        conn.execute("SELECT set_config('statement_timeout', ?, true)", (STATEMENT_TIMEOUT,))
        # The probe takes its spelling as a value. Once the driver prepares the statement (after five runs),
        # PostgreSQL may pick a generic plan that ignores the value; the custom plan is measured far faster.
        conn.execute("SELECT set_config('plan_cache_mode', 'force_custom_plan', true)")
        source = conn.execute(_SOURCE_SQL, (
            job_id, list(_STRONG), list(_MEDIUM), list(_ANALYSED), list(_FORCE),
            SOURCE_ROWS + 1, list(_ANALYSED), FREQUENCY_SAMPLE, VALUE_BYTES, VALUE_BYTES,
        )).fetchall()
        if not source:
            raise HTTPException(404, "Job not found")
        if source[0]["status"] not in _ANALYSED:
            raise HTTPException(409, "Report has not been analysed")

        keys: set[_Key] = set()
        rows = [row for row in source if row["entity_type"] is not None]
        source_limited = len(rows) > SOURCE_ROWS
        for row in rows[:SOURCE_ROWS]:
            value = row["value"]
            if value is None:
                excluded.oversized += 1
            elif not value.strip():
                excluded.blank += 1
            else:
                keys.add(_key(EntityType(row["entity_type"]), value, row["folded"]))

        eligible = []
        for key in sorted(keys, key=lambda item: (_RANK[item.strength], item.kind, item.value, item.spellings)):
            if benign_reason(key.kind, key.value):
                excluded.benign += 1
            else:
                eligible.append(key)

        # Strongest values first. A value whose spellings do not fit the remaining budget is skipped and counted
        # in probe_limited; smaller values after it can still be looked up.
        probes: list[tuple[int, EntityType, str, int | None, str | None, int | None, str | None, int | None]] = []
        skipped: set[int] = set()
        looked_up = 0
        for i, key in enumerate(eligible):
            if looked_up + len(key.spellings) > PROBE_SPELLINGS:
                skipped.add(i)
                continue
            looked_up += len(key.spellings)
            probes.extend((i, key.kind, spelling, *_slots(key, spelling)) for spelling in key.spellings)
        indices, kinds, spellings, at1, text1, at2, text2, chars = (
            zip(*probes, strict=True) if probes else ((), (), (), (), (), (), (), ()))
        matches = conn.execute(_MATCH_SQL, (
            list(indices), list(kinds), list(spellings), list(at1), list(text1), list(at2), list(text2),
            list(chars), PROBE_ROWS + 1, PROBE_ROWS, PROBE_ROWS,
        )).fetchall()
        found = sorted({candidate for _, cap_hit, candidate in matches if not cap_hit})
        info = {row["id"]: row for row in conn.execute(_CANDIDATE_SQL, (job_id, found)).fetchall()}
        reports: dict[int, dict[str, str | None]] = defaultdict(dict)
        capped = set(skipped)
        for index, cap_hit, candidate in matches:
            if cap_hit:
                capped.add(index)
            elif candidate in info and info[candidate]["status"] in _ANALYSED:
                row = info[candidate]
                reports[index][candidate] = ("rerun" if row["in_family"]
                                             else "identical" if row["identical"] else None)

        cohort = source[0]["size"]
        evidence: dict[str, list[tuple[_Key, int]]] = defaultdict(list)
        exclusions: dict[str, str] = {}
        excluded.probe_limited = len(capped)
        for index, key in enumerate(eligible):
            if index in capped:
                continue
            hits = reports[index]
            documents = _documents(hits, job_id, info)
            if cohort >= FREQUENCY_MIN_STORE and documents >= _common_at(key.strength, cohort):
                excluded.common += 1
                continue
            for candidate, exclusion in hits.items():
                if candidate == job_id:
                    continue
                if exclusion:
                    if key.strength != "weak":
                        exclusions[candidate] = exclusion
                else:
                    evidence[candidate].append((key, documents))
        excluded.reruns = sum(reason == "rerun" for reason in exclusions.values())
        excluded.identical_imports = len(exclusions) - excluded.reruns
        compared = len(eligible) - excluded.common - excluded.probe_limited

        ranks: list[tuple[int, int, int, int, str]] = []
        for candidate, keys_and_counts in evidence.items():
            strengths = [key.strength for key, _ in keys_and_counts]
            strong, medium, weak = (strengths.count(force) for force in _STRENGTHS)
            if strong or medium:
                ranks.append((-strong, -medium, -weak, sum(freq for _, freq in keys_and_counts), candidate))
        page = sorted(ranks)[:limit + 1]
        # Decided before the filename read: a report deleted meanwhile cannot hide the others.
        truncated = len(page) > limit
        filenames = dict(conn.execute(
            """SELECT id, CASE WHEN length(filename) > ? THEN left(filename, ? - 1) || '…'
                               ELSE filename END
               FROM (SELECT id, left(original_filename, ?) AS filename FROM jobs
                     WHERE id = ? OR (id = ANY(?) AND status = ANY(?))) visible""",
            (FILENAME_CHARS, FILENAME_CHARS, FILENAME_CHARS + 1, job_id,
             [rank[-1] for rank in page], list(_ANALYSED)),
        ).fetchall())
        if job_id not in filenames:
            raise HTTPException(404, "Job not found")

    results = []
    for strong, medium, weak, _, candidate in page:
        if candidate not in filenames:
            continue
        preview = sorted(evidence[candidate],
                         key=lambda item: (_RANK[item[0].strength], item[1], item[0].kind, item[0].value))
        results.append(RelatedReport(
            job_id=candidate, filename=filenames[candidate],
            counts=EvidenceCounts(strong=-strong, medium=-medium, weak=-weak),
            evidence=[RelatedEvidence(entity_type=key.kind, value=key.value, strength=key.strength)
                      for key, _ in preview[:EVIDENCE_LIMIT]],
        ))
    return RelatedReports(
        state="matches" if results else "no_matches" if compared else "nothing_to_compare",
        reports=results[:limit], truncated=truncated, source_limited=source_limited,
        compared_values=compared, excluded=excluded,
    )


@router.get(
    "/{job_id}/related", response_model=RelatedReports,
    responses={404: {"description": "Job not found"}, 409: {"description": "Report has not been analysed"},
               503: {"description": "Could not compute related reports"}},
)
@limiter.limit(SEARCH_RATE_LIMIT)
def related_reports(request: Request, response: Response, job_id: str, limit: int = Query(10, ge=1, le=20)):
    """Suggest reports that share typed bundle evidence, ranked strongest first."""
    try:
        job_id = str(UUID(job_id))
    except ValueError:
        raise HTTPException(404, "Job not found") from None
    try:
        return _suggest(job_id, limit)
    except DB_ERRORS as exc:
        logger.warning("Related report comparison failed: %s", type(exc).__name__)
        raise HTTPException(503, "Could not compute related reports") from None
