"""
Stage 3c — MITRE ATT&CK TTP normalization.

Problem: the LLM assigns ATT&CK technique IDs from memory, which leads to:
  - Wrong IDs for correct technique names (T1059 vs T1059.001)
  - Invented IDs that don't exist in the framework
  - Deprecated IDs from old ATT&CK versions
  - Paraphrased names that don't match canonical technique names

Solution: use the pre-built compact MITRE index (pipeline/data/mitre_index.json)
covering Enterprise, Mobile, ICS, and CAPEC, and fuzzy-match each extracted TTP
against all known technique/tactic names.  Three tiers:

  Score ≥ 85  → high confidence — use canonical name AND correct ID
  Score 70–84 → medium confidence — keep LLM name, override ID
  Score < 70  → low confidence — leave TTP unchanged (LLM guess)
"""

from __future__ import annotations

import functools

# Initialize logging
from api.logging_config import get_logger
from models.schemas import EvidenceLabel
from pipeline.aliases import _DOMAIN_RANK
from pipeline.attack_ids import reference_id
from pipeline.regex_safety import compile_pattern
from pipeline.stage3_llm import TTPExtracted

logger = get_logger(__name__)

try:
    from rapidfuzz import fuzz
    from rapidfuzz import process as rfprocess
    _RAPIDFUZZ_AVAILABLE = True
except ImportError:
    _RAPIDFUZZ_AVAILABLE = False
    logger.warning("rapidfuzz not installed — MITRE normalization disabled. Run: pip install rapidfuzz")

# Fuzzy match thresholds
_HIGH_CONF   = 85
_MEDIUM_CONF = 70

# Matches ATT&CK technique IDs (t1234 / t1234.001) and tactic IDs (ta0006).
# The index stores everything lowercase, so we match 't1234', 'ta0001', etc.
# Pattern breakdown:
#   t           — all MITRE IDs start with T
#   (a\d{4}     — tactic: TA + exactly 4 digits
#    |\d{4}(\.\d{3})?)  — technique: T + 4 digits + optional sub-technique
_MITRE_ID_RE = compile_pattern(r'^t(a[0-9]{4}|[0-9]{4}(\.[0-9]{3})?)$')


# ---------------------------------------------------------------------------
# Index building — lazy, cached
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def _load_index() -> dict[str, dict] | None:
    """
    Builds a lowercase-name / lowercase-ID → entry lookup from the compact
    MITRE index.  Covers enterprise, mobile, ICS, and CAPEC.
    """
    from pipeline.mitre_db import available, get_tactics, get_techniques

    if not available():
        return None

    index: dict[str, dict] = {}
    # A name several domains share ("Phishing": T1566, Mobile T1660, CAPEC-98)
    # resolves to the Enterprise one: reports are about enterprise intrusions,
    # and the last entry written used to win.
    name_rank: dict[str, int] = {}

    for entry in list(get_tactics()) + list(get_techniques()):
        mid  = entry["id"]
        name = entry["name"]
        url  = (
            f"https://attack.mitre.org/techniques/{mid.replace('.', '/')}/"
            if mid.startswith("T")
            else f"https://attack.mitre.org/tactics/{mid}/"
            if mid.startswith("TA")
            else ""
        )
        rec = {"id": mid, "name": name, "url": url}
        rank = _DOMAIN_RANK.get(entry.get("domain", ""), len(_DOMAIN_RANK))
        if rank < name_rank.get(name.lower(), len(_DOMAIN_RANK) + 1):
            index[name.lower()] = rec
            name_rank[name.lower()] = rank
        index[mid.lower()]  = rec

    # The name of a revoked technique is its replacement's, ahead of a Mobile,
    # ICS or CAPEC technique that kept it: "Impair Defenses" (T1562, revoked
    # for T1685 in 2026) is otherwise only the Mobile T1629.
    from pipeline.mitre_db import revoked_names
    for old_name, new_id in revoked_names().items():
        if new_id.lower() in index and name_rank.get(old_name, len(_DOMAIN_RANK) + 1) > 0:
            index[old_name] = index[new_id.lower()]
            name_rank[old_name] = 0

    return index if index else None


def _resolve(technique_name: str, mitre_id: str | None) -> tuple[str, str | None, str | None]:
    """Returns (canonical_name, mitre_id, url) — falls back to input values."""
    index = _load_index()
    if not index or not _RAPIDFUZZ_AVAILABLE:
        return technique_name, mitre_id, None

    # An id the LLM padded with spaces (" T1566 ") is still that id (#776).
    mid = mitre_id.strip().lower() if mitre_id else None

    # 0. A revoked id the report still writes (T1562) is its replacement
    #    (T1685): resolving it by name instead found the Mobile technique of
    #    the same name (T1629), the only one left with it.
    if mid and mid not in index:
        from pipeline.mitre_db import replacement_for
        new_id = replacement_for(mid)
        if new_id and new_id.lower() in index:
            e = index[new_id.lower()]
            return e["name"], e["id"], e["url"]

    name_lower = technique_name.lower().strip()

    # 1. Try the provided MITRE ID first — it is the highest-authority signal.
    #    This prevents cross-domain name collisions (e.g. "Phishing" exists as
    #    T1566 in Enterprise and T1660 in Mobile; the ID breaks the tie).
    if mid and mid in index:
        e = index[mid]
        return e["name"], e["id"], e["url"]

    # 2. Exact name match (only useful when no valid ID was provided)
    if name_lower in index:
        e = index[name_lower]
        return e["name"], e["id"], e["url"]

    # 3. Fuzzy match — only against name keys, not bare IDs
    name_keys = [k for k in index if not _MITRE_ID_RE.match(k)]

    match_result = rfprocess.extractOne(
        name_lower,
        name_keys,
        scorer=fuzz.WRatio,
    )

    if match_result is None:
        return technique_name, mitre_id, None

    best_key, score, _ = match_result

    if score >= _HIGH_CONF:
        e = index[best_key]
        return e["name"], e["id"], e["url"]

    if score >= _MEDIUM_CONF:
        e = index[best_key]
        return technique_name, e["id"], e["url"]

    return technique_name, mitre_id, None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def normalize_ttps(
    ttps: list[TTPExtracted],
    semantic_entities: list | None = None,
) -> list[TTPExtracted]:
    """
    Verifies and corrects MITRE ATT&CK IDs for every LLM-extracted TTP, then
    merges the results with any TTPs already found by Stage 2c semantic matching.

    Precision rules (ADR precision §2-3):
      • A *high-confidence* semantic match (cosine ≥ the model's high threshold)
        wins over the LLM for the same ID — it is the highest-precision signal.
      • A *medium-confidence* semantic match does NOT override the LLM: when both
        cover the same technique the LLM entry (context-validated, richer) is kept.
        Lower-precision signals must never silently beat higher-precision ones.
      • Parent/sub-technique subsumption: when a sub-technique (T1059.001) is
        present, its parent (T1059) is dropped — the specific entry is strictly
        more precise and the parent is redundant noise (Phase C).

    Returns the list unchanged if the MITRE index is unavailable.

    Args:
        ttps:              LLM-extracted TTPs from stage3_llm.
        semantic_entities: Optional RawEntity list from stage2c_ttp_semantic.
    """
    index = _load_index()
    if not index:
        logger.warning("MITRE index not found — ensure pipeline/data/mitre_index.json exists")
        return ttps

    # The high-confidence cut-point is model-specific; ask Stage 2c so the two
    # stages can never drift apart on what "high confidence" means.
    try:
        from pipeline.stage2c_ttp_semantic import high_confidence_threshold
        high_thresh = high_confidence_threshold()
    except Exception as exc:
        logger.warning(f"[Stage 3c] Stage 2c's high-confidence threshold unavailable, "
                       f"0.62 used: {type(exc).__name__}: {exc}")
        high_thresh = 0.62

    normalized: dict[str, TTPExtracted] = {}
    semantic_high_keys: set[str] = set()   # keys a high-conf semantic match owns

    # Every semantic match by id, at ANY confidence — used only to SUPPLY
    # EVIDENCE, never to create or rename a technique.
    #
    # The two questions are different and the cut-point only answers the first:
    #   "may this match create a technique?"          -> needs high confidence
    #   "may it supply the sentence for a technique   -> the LLM already vouched
    #    the LLM independently found?"                   for the technique
    #
    # In the corroboration case two independent signals agree on the id, and the
    # semantic sentence is SELECTED from the report where the LLM's is written
    # about it — measured 120/120 locatable against 109/280.  Restricting this to
    # high confidence is what left the earlier fix inert: only 16 of 120 semantic
    # matches clear 0.62, so the better evidence reached almost nothing.
    semantic_evidence: dict[str, str] = {}
    if semantic_entities:
        for ent in semantic_entities:
            mid = getattr(ent, "mitre_id", None)
            ctx = (getattr(ent, "context", "") or "").strip()
            if mid and ctx:
                semantic_evidence.setdefault(mid.lower(), ctx)

    # ── 1. Seed with HIGH-confidence semantic findings only ─────────────────
    # Medium-confidence semantic matches are added later (step 3) and only when
    # the LLM has not already covered the technique — so they can never override
    # the LLM's context-aware judgement.
    if semantic_entities:
        for ent in semantic_entities:
            if not getattr(ent, "mitre_id", None):
                continue
            conf = float(getattr(ent, "confidence", 0.0) or 0.0)
            if conf < high_thresh:
                continue
            dedup_key = ent.mitre_id.lower()
            normalized[dedup_key] = TTPExtracted(
                technique_name=ent.value,
                mitre_id=ent.mitre_id,
                description=ent.context or "",
                # Stage 2c SELECTS a sentence from the report rather than writing
                # one, so its context is verbatim by construction — measured
                # 120/120 locatable against 109/280 for LLM descriptions.  It
                # goes in evidence_text, where a summary can no longer displace
                # it (ADR-0028).
                evidence_text=ent.context or None,
            )
            semantic_high_keys.add(dedup_key)

    # ── 2. Resolve and merge LLM TTPs ───────────────────────────────────────
    for ttp in ttps:
        canon_name, canon_id, _ = _resolve(ttp.technique_name, ttp.mitre_id)
        # An id the index does not know, with no name to fall back on, is
        # nothing: #772 keeps such a TTP past normalisation, so it ends here.
        if not canon_name.strip():
            logger.debug(f"[Stage 3c] TTP discarded, id unknown and no name: {ttp.mitre_id!r}")
            continue
        # The id goes into a link and an external reference: one that is not written as
        # an ATT&CK or CAPEC id is not one, and the technique keeps its name only.
        if canon_id and reference_id(canon_id) is None:
            logger.warning("[Stage 3c] id not written as an ATT&CK or CAPEC id, dropped for one technique")
            canon_id = None
        dedup_key = canon_id.lower() if canon_id else canon_name.lower()

        # Prefer the LLM's own quote; fall back to the corroborating semantic
        # sentence when it has none.  The LLM identified the technique either
        # way — this only decides which sentence is cited for it.
        _evidence = ttp.evidence_text or semantic_evidence.get(dedup_key)

        result_ttp = TTPExtracted(
            technique_name=canon_name,
            mitre_id=canon_id,
            description=ttp.description,
            evidence_text=_evidence,
            evidence_label=ttp.evidence_label,
        )

        evidence_text: str | None
        evidence_label: EvidenceLabel
        if dedup_key in semantic_high_keys:
            # A high-confidence semantic match owns this key — keep its canonical
            # name/ID, but adopt the LLM's description if it is richer.
            #
            # The two fields are merged on DIFFERENT rules, on purpose. The
            # description is prose and the longer one is usually the better
            # summary. The evidence is a quote, and "longer" says nothing about
            # it: the semantic sentence is verbatim by construction while the
            # LLM's is verbatim only 38.9% of the time, so the semantic one is
            # kept unless it is absent. Comparing the two by length in a single
            # field is what silently discarded the better evidence before.
            existing = normalized[dedup_key]
            description = (result_ttp.description
                           if len(result_ttp.description) > len(existing.description)
                           else existing.description)
            # The evidence PAIR (quote + label) travels together: keep the
            # existing pair when it holds a quote, else adopt the new one --
            # never a quote paired with the other entry's "gap" label, and
            # never drop a verbatim quote just because the other entry's
            # description is longer.
            if existing.evidence_text:
                evidence_text, evidence_label = existing.evidence_text, existing.evidence_label
            else:
                evidence_text, evidence_label = result_ttp.evidence_text, result_ttp.evidence_label
            normalized[dedup_key] = TTPExtracted(
                technique_name=existing.technique_name,
                mitre_id=existing.mitre_id,
                description=description,
                evidence_text=evidence_text,
                evidence_label=evidence_label,
            )
        elif dedup_key in normalized:
            prev = normalized[dedup_key]
            description = (result_ttp.description
                           if len(result_ttp.description) > len(prev.description)
                           else prev.description)
            if prev.evidence_text:
                evidence_text, evidence_label = prev.evidence_text, prev.evidence_label
            else:
                evidence_text, evidence_label = result_ttp.evidence_text, result_ttp.evidence_label
            normalized[dedup_key] = TTPExtracted(
                technique_name=result_ttp.technique_name or prev.technique_name,
                mitre_id=result_ttp.mitre_id or prev.mitre_id,
                description=description,
                evidence_text=evidence_text,
                evidence_label=evidence_label,
            )
        else:
            normalized[dedup_key] = result_ttp

    # ── 3. Add MEDIUM-confidence semantic matches not covered by the LLM ─────
    if semantic_entities:
        for ent in semantic_entities:
            if not getattr(ent, "mitre_id", None):
                continue
            dedup_key = ent.mitre_id.lower()
            if dedup_key in normalized:
                continue
            normalized[dedup_key] = TTPExtracted(
                technique_name=ent.value,
                mitre_id=ent.mitre_id,
                description=ent.context or "",
                evidence_text=ent.context or None,
            )

    return _subsume_parent_techniques(list(normalized.values()))


def _subsume_parent_techniques(ttps: list[TTPExtracted]) -> list[TTPExtracted]:
    """
    Drop a parent technique (T1059) when one of its sub-techniques (T1059.001)
    is also present.  The sub-technique is strictly more specific, so keeping the
    parent adds a redundant, lower-precision entry (Phase C).

    IDs are matched case-insensitively; only dotted ATT&CK technique IDs are
    considered (tactics 'TA…' and CAPEC 'CAPEC-…' are untouched).
    """
    present_ids = {
        t.mitre_id.upper() for t in ttps
        if t.mitre_id and _MITRE_ID_RE.match(t.mitre_id.lower())
    }
    parents_with_children = {
        mid.rsplit(".", 1)[0] for mid in present_ids if "." in mid
    }
    if not parents_with_children:
        return ttps

    return [
        t for t in ttps
        if not (t.mitre_id and t.mitre_id.upper() in parents_with_children)
    ]


@functools.lru_cache(maxsize=1)
def _tactics_by_id() -> dict[str, list[str]]:
    """Map each technique ID (upper-case) → its ATT&CK tactic (kill-chain) names.

    Used to give the Stage 3f verification prompt the expected tactic for a
    technique, so the fact-checker can also reject a technique whose tactic is
    inconsistent with how the text describes it (Phase B/C)."""
    from pipeline.mitre_db import get_techniques

    out: dict[str, list[str]] = {}
    for t in get_techniques():
        mid = t.get("id")
        tactics = t.get("tactics") or []
        if mid and tactics:
            out[mid.upper()] = list(tactics)
    return out


def tactics_for(mitre_id: str | None) -> list[str]:
    """Return the ATT&CK tactic name(s) for a technique ID, or [] if unknown."""
    if not mitre_id:
        return []
    return _tactics_by_id().get(mitre_id.upper(), [])


def bundle_available() -> bool:
    """Returns True if the MITRE index has been built."""
    from pipeline.mitre_db import available
    return available()
