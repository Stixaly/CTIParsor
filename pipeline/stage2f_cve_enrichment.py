"""Stage 2f: CVSS score and description for CVE identifiers, from the CIRCL CVE API.

enrich_cves() answers from the database cache first (get_cached()), then fetches
the missing identifiers from cve.circl.lu (_fetch_from_circl()), within
_MAX_FETCH requests and _MAX_TOTAL_SECONDS, and stores the answers
(save_to_cache()).  enrichment_enabled() is the switch, and is_valid_cve() checks
the identifier's form before any request.
"""

# pipeline/stage2f_cve_enrichment.py
from __future__ import annotations

import http.client
import json
import logging
import math
import time
import urllib.error
import urllib.request

from api.db import get_conn, now_iso
from pipeline.cve_ids import possible_year
from pipeline.env_flags import env_bool
from pipeline.regex_safety import compile_pattern

logger = logging.getLogger(__name__)

_MAX_FETCH = 25
_MAX_TOTAL_SECONDS = 30.0
# The sequence number is 4 to 12 digits (CVE-2024-12345678 exists), as in stage2_extraction.
_CVE_PATTERN = compile_pattern(r"^CVE-[0-9]{4}-[0-9]{4,12}$")


class CirclUnavailable(Exception):
    """CIRCL could not be reached or did not answer: the CVE may exist, so it is no miss."""


def is_valid_cve(cve_id: str) -> bool:
    """Is this a well-formed CVE id, of a year a CVE can have?

    Called before the id ever reaches a URL. The ids come from a regex over
    attacker-controlled report text, and this function is public, so nothing
    upstream can be assumed to have normalised them.
    """
    if not isinstance(cve_id, str):
        return False
    cve_id = cve_id.strip().upper()
    return bool(_CVE_PATTERN.match(cve_id)) and possible_year(cve_id)


def enrichment_enabled() -> bool:
    """Is the CIRCL lookup allowed to reach the network?

    Off by default. Stages 1, 2, 4 and 5 are documented as fully offline, and
    this adds an external call to Stage 2 — so it is opt-in.
    """
    return env_bool("CVE_ENRICHMENT", default=False)


def _cvss_v3(metrics: list) -> tuple[float | None, str | None]:
    """The first CVSS v3 baseScore in a list of CIRCL metrics, with its vector.

    A metric whose baseScore is not a number from 0 to 10 is passed over, not taken
    as the answer: the metrics after it, and cvssV3_0 in the same one, are still
    looked at.  A bool is not a number here, and NaN or infinity is not a score.
    """
    for m in metrics:
        if not isinstance(m, dict):
            continue
        for version in ("cvssV3_1", "cvssV3_0"):
            cvss = m.get(version)
            if not isinstance(cvss, dict):
                continue
            score = cvss.get("baseScore")
            if (isinstance(score, (int, float)) and not isinstance(score, bool)
                    and math.isfinite(score) and 0 <= score <= 10):
                return float(score), cvss.get("vectorString")
    return None, None


def _fetch_from_circl(cve_id: str) -> dict | None:
    """Fetch one CVE's description and CVSS v3 score from CIRCL, or None.

    None means CIRCL has no record of the CVE, or a record with neither a description
    nor a score (what get_cached would not return either). A failure to get an answer raises
    CirclUnavailable instead, so the caller does not remember the CVE as unknown.
    """
    if not is_valid_cve(cve_id):
        return None

    url = f"https://cve.circl.lu/api/cve/{cve_id.strip().upper()}"
    req = urllib.request.Request(url, headers={"User-Agent": "CTIParsor/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=5) as response:  # noqa: S310 — https, a checked CVE id
            if response.status != 200:
                return None
            body = json.loads(response.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError, OSError, http.client.HTTPException,
            UnicodeDecodeError) as e:
        logger.warning("Failed to fetch %s from CIRCL: %s", cve_id, e)
        if isinstance(e, urllib.error.HTTPError) and e.code == 404:
            return None
        raise CirclUnavailable(cve_id) from e

    if not isinstance(body, dict):
        return None

    description = None
    containers = body.get("containers")
    if isinstance(containers, dict):
        cna = containers.get("cna")
        if isinstance(cna, dict):
            descriptions = cna.get("descriptions")
            if isinstance(descriptions, list):
                for d in descriptions:
                    if not isinstance(d, dict) or d.get("lang") != "en":
                        continue
                    val = d.get("value")
                    if isinstance(val, str) and val.strip():
                        description = val
                        break

    score = None
    vector = None
    if isinstance(containers, dict):
        adps = containers.get("adp")
        if isinstance(adps, list):
            for adp in adps:
                if not isinstance(adp, dict):
                    continue
                metrics = adp.get("metrics")
                if not isinstance(metrics, list):
                    continue
                score, vector = _cvss_v3(metrics)
                if score is not None:
                    break

        if score is None:
            cna = containers.get("cna")
            if isinstance(cna, dict):
                metrics = cna.get("metrics")
                if isinstance(metrics, list):
                    score, vector = _cvss_v3(metrics)

    # Nothing usable in the answer: remembered as a miss, the way get_cached reads it.
    if description is None and score is None:
        return None

    return {"description": description, "cvss_score": score, "cvss_vector": vector}


def get_cached(cve_ids: set[str]) -> tuple[dict[str, dict], set[str]]:
    """Return (data, known) for the given ids.

    `known` includes remembered misses — rows with no description and no
    score. Returning only `data` would make an unknown CVE look uncached and
    be re-fetched on every single run.
    """
    if not cve_ids:
        return {}, set()

    data: dict[str, dict] = {}
    known: set[str] = set()

    with get_conn() as conn:
        placeholders = ",".join("?" for _ in cve_ids)
        rows = conn.execute(
            f"SELECT cve_id, description, cvss_score, cvss_vector FROM cve_cache WHERE cve_id IN ({placeholders})",
            list(cve_ids),
        ).fetchall()

        for row in rows:
            known.add(row["cve_id"])
            if row["description"] is not None or row["cvss_score"] is not None:
                data[row["cve_id"]] = {
                    "description": row["description"],
                    "cvss_score": row["cvss_score"],
                    "cvss_vector": row["cvss_vector"],
                }

    return data, known


def save_to_cache(cve_id: str, data: dict | None) -> None:
    """Store a lookup result. `data=None` records the miss, deliberately."""
    with get_conn() as conn:
        if data is None:
            # Standard upsert, valid on SQLite 3.24+ and PostgreSQL (ADR-0045).
            conn.execute(
                "INSERT INTO cve_cache"
                " (cve_id, description, cvss_score, cvss_vector, fetched_at)"
                " VALUES (?, NULL, NULL, NULL, ?)"
                " ON CONFLICT (cve_id) DO UPDATE SET description = NULL, cvss_score = NULL,"
                " cvss_vector = NULL, fetched_at = excluded.fetched_at",
                (cve_id, now_iso()),
            )
        else:
            conn.execute(
                "INSERT INTO cve_cache"
                " (cve_id, description, cvss_score, cvss_vector, fetched_at)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT (cve_id) DO UPDATE SET description = excluded.description,"
                " cvss_score = excluded.cvss_score, cvss_vector = excluded.cvss_vector,"
                " fetched_at = excluded.fetched_at",
                (
                    cve_id,
                    data.get("description"),
                    data.get("cvss_score"),
                    data.get("cvss_vector"),
                    now_iso(),
                ),
            )


def enrich_cves(cve_ids: set[str]) -> dict[str, dict]:
    """Add CIRCL metadata to the CVEs that have it, within a bounded budget.

    Serves the cache unconditionally; reaches the network only when enabled,
    and then for at most _MAX_FETCH ids inside _MAX_TOTAL_SECONDS. Without
    those caps a report carrying 200 CVEs would add minutes of sequential
    5-second timeouts to the pipeline.
    """
    # The ids are normalised (stripped, upper case) and invalid ones dropped. The cache is
    # read first, and cached answers are returned even when enrichment
    # is off. Only the ids that are not in the cache can reach the network.
    valid_ids = {cve.strip().upper() for cve in cve_ids if is_valid_cve(cve)}
    invalid_count = len(cve_ids) - len(valid_ids)
    if invalid_count > 0:
        logger.debug("%d invalid CVE identifiers filtered out", invalid_count)

    data, known = get_cached(valid_ids)

    if not enrichment_enabled():
        return data

    missing = valid_ids - known
    if not missing:
        return data

    # Fetch in sorted order. The loop stops at _MAX_FETCH answers or _MAX_TOTAL_SECONDS of
    # wall time, whichever comes first; the ids left over are counted as skipped. A
    # CIRCL outage stops the loop without a skip count, and the ids are asked again on the
    # next run. Each answer, including a miss, is saved to the cache.
    start_time = time.monotonic()
    fetch_count = 0
    skipped = 0

    for cve in sorted(missing):
        if fetch_count >= _MAX_FETCH:
            skipped = len(missing) - fetch_count
            break

        if time.monotonic() - start_time >= _MAX_TOTAL_SECONDS:
            skipped = len(missing) - fetch_count
            break

        try:
            result = _fetch_from_circl(cve)
        except CirclUnavailable:
            logger.warning("CIRCL is unavailable: %d CVEs not enriched, asked again on the next run",
                           len(missing) - fetch_count)
            break
        save_to_cache(cve, result)
        fetch_count += 1

        if result is not None:
            data[cve] = result

    if skipped > 0:
        logger.warning("%d CVEs not enriched due to fetch limits", skipped)

    return data
