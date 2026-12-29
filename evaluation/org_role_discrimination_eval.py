# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone offline evaluation harness for organization role discrimination (#1386).

Evaluates a deterministic, pure-stdlib, non-LLM rule-based baseline that
distinguishes victim organizations from report authors, hosting/service vendors,
cited references, and anonymous unnamed targets in CTI reports without
modifying ``pipeline/*``, ``api/*``, or production defaults.

Core problem illustrated by issue #1386:
  *"Le laboratoire Azur rapporte que le groupe Boréal a ciblé la clinique
  Serein, hébergée par Nacre."*
  Only ``clinique Serein`` is an explicit victim target. Neither the report
  author (``Azur``) nor the hosting provider (``Nacre``) may be promoted to a
  victim by co-occurrence.

What the harness measures:

- **Per-passage organization role classification** across seven roles:
  ``explicit_victim``, ``targeted_attempt``, ``compromised``,
  ``report_author``, ``hosting_vendor``, ``cited_reference``, and
  ``anonymous_unnamed_target``. Every mention preserves its exact quote,
  character span, provenance source, optional ``#952`` report-role tag,
  optional ``#965`` section-type tag, and TLP dissemination marking.
- **Separation of ``targets`` edge emission from organization detection:**
  emitting a ``targets`` relationship requires explicit active-actor evidence
  and an explicit non-anonymous, non-negated victim organization inside the same
  passage clause. Zero Cartesian ``actor x org`` products are allowed.
- **Strict safety invariants:** never fabricate a named STIX ``identity`` from
  an anonymous designation (for example ``"a European hospital"``), never
  promote an author or vendor to victim by co-occurrence, never emit a
  ``targets`` edge from a negated clause, never treat a bare sector label
  (aligned with ``pipeline/stage2e_gliner.py`` ``"targeted sector"`` mapping)
  as a named victim organization, and preserve the strictest TLP marking across
  supporting evidence while enforcing any export TLP ceiling.
- **Human review gate and rebuild stability:** newly proposed victim
  ``identity(organization)`` objects and ``targets`` edges remain ``pending``
  until explicitly accepted by an analyst. Accepted items export cleanly,
  rejected items stay suppressed, and deterministic rebuilds under shuffled
  passage order produce identical exported sets and content digests.
- **Naive co-occurrence baseline comparison:** contrasts the role-aware
  extractor against a co-occurrence baseline that promotes every co-occurring
  organization to victim and emits ``actor x org`` Cartesian edges.

Pure standard library; no real LLM calls are executed by this module.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-org-role-discrimination-eval/1"
EVALUATION_SOURCE = "synthetic_offline_fixture"
DEFAULT_SEED = 1386
MAX_INPUT_BYTES = 50 * 1024 * 1024

ROLE_EXPLICIT_VICTIM = "explicit_victim"
ROLE_TARGETED_ATTEMPT = "targeted_attempt"
ROLE_COMPROMISED = "compromised"
ROLE_REPORT_AUTHOR = "report_author"
ROLE_HOSTING_VENDOR = "hosting_vendor"
ROLE_CITED_REFERENCE = "cited_reference"
ROLE_ANONYMOUS_TARGET = "anonymous_unnamed_target"

ORG_ROLES: tuple[str, ...] = (
    ROLE_EXPLICIT_VICTIM,
    ROLE_TARGETED_ATTEMPT,
    ROLE_COMPROMISED,
    ROLE_REPORT_AUTHOR,
    ROLE_HOSTING_VENDOR,
    ROLE_CITED_REFERENCE,
    ROLE_ANONYMOUS_TARGET,
)
_ORG_ROLE_SET: frozenset[str] = frozenset(ORG_ROLES)

VICTIM_ROLES: frozenset[str] = frozenset(
    {ROLE_EXPLICIT_VICTIM, ROLE_TARGETED_ATTEMPT, ROLE_COMPROMISED}
)
NON_VICTIM_PARTY_ROLES: frozenset[str] = frozenset(
    {ROLE_REPORT_AUTHOR, ROLE_HOSTING_VENDOR}
)

#: Optional ``#952`` report-role labels (read-only alignment convention).
REPORT_ROLE_TAGS: tuple[str, ...] = (
    "report_subject",
    "secondary_actor",
    "cited_mention",
)
_REPORT_ROLE_TAG_SET: frozenset[str] = frozenset(REPORT_ROLE_TAGS)

#: Optional ``#965`` section-type labels.
SECTION_TYPES: tuple[str, ...] = (
    "title",
    "summary",
    "narrative",
    "technical_analysis",
    "campaign_activity",
    "attribution",
    "history",
    "background",
    "references",
    "bibliography",
    "appendix",
    "unknown",
)
_SECTION_TYPE_SET: frozenset[str] = frozenset(SECTION_TYPES)

#: Standard TLP dissemination markings ordered from least to most restrictive.
TLP_LEVELS: tuple[str, ...] = (
    "TLP:CLEAR",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:AMBER+STRICT",
    "TLP:RED",
)
TLP_RANK: dict[str, int] = {level: idx for idx, level in enumerate(TLP_LEVELS)}

REVIEW_PENDING = "pending"
REVIEW_ACCEPTED = "accepted"
REVIEW_REJECTED = "rejected"
REVIEW_STATES: tuple[str, ...] = (
    REVIEW_PENDING,
    REVIEW_ACCEPTED,
    REVIEW_REJECTED,
)
_REVIEW_STATE_SET: frozenset[str] = frozenset(REVIEW_STATES)

#: Sector nouns that may overlap with organization names (read-only alignment
#: with ``pipeline/stage2e_gliner.py`` mapping ``"targeted sector"`` -> IDENTITY).
SECTOR_LEXICON: frozenset[str] = frozenset(
    {
        "healthcare",
        "health",
        "finance",
        "financial",
        "banking",
        "energy",
        "government",
        "defense",
        "defence",
        "telecom",
        "telecommunications",
        "education",
        "manufacturing",
        "retail",
        "transport",
        "transportation",
        "santé",
        "sante",
        "secteur santé",
        "secteur financier",
        "énergie",
        "energie",
        "gouvernement",
        "défense",
        "télécoms",
        "telecoms",
    }
)

# ---------------------------------------------------------------------------
# Bilingual (English + French) deterministic cue patterns
# ---------------------------------------------------------------------------

_AUTHOR_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:reported_by", r"\breported\s+by\b"),
        ("en:published_by", r"\bpublished\s+by\b"),
        ("en:according_to", r"\baccording\s+to\b"),
        ("en:observed_by", r"\bobserved\s+by\b"),
        ("en:assessed_by", r"\bassessed\s+by\b"),
        ("en:advisory_from", r"\badvisory\s+(?:from|by)\b"),
        ("en:research_by", r"\bresearch\s+(?:from|by)\b"),
        ("fr:rapporte_par", r"\brapport[eé]e?s?\s+par\b"),
        ("fr:publie_par", r"\bpubli[eé]e?s?\s+par\b"),
        ("fr:selon", r"\bselon\b"),
        ("fr:observe_par", r"\bobserv[eé]e?s?\s+par\b"),
        ("fr:analyse_de", r"\banalyse\s+(?:de|du|par)\b"),
    )
)

_AUTHOR_SUFFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:reports_that", r"\breports?\s+that\b"),
        ("en:found_that", r"\bfound\s+that\b"),
        ("en:observed_that", r"\bobserved\s+that\b"),
        ("en:disclosed_that", r"\bdisclosed\s+that\b"),
        ("en:states_that", r"\bstates?\s+that\b"),
        ("en:published_advisory", r"\bpublished\s+(?:an?|the)\s+advisory\b"),
        ("fr:rapporte_que", r"\brapporte(?:nt)?\s+que\b"),
        ("fr:indique_que", r"\bindique(?:nt)?\s+que\b"),
        ("fr:signale_que", r"\bsignale(?:nt)?\s+que\b"),
        ("fr:revele_que", r"\br[eé]v[eè]le(?:nt)?\s+que\b"),
        ("fr:a_publie", r"\ba\s+publi[eé]\b"),
    )
)

_VENDOR_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:hosted_by", r"\bhosted\s+(?:by|on|at)\b"),
        ("en:managed_by", r"\bmanaged\s+by\b"),
        ("en:operated_by", r"\boperated\s+by\b"),
        ("en:powered_by", r"\bpowered\s+by\b"),
        ("en:provided_by", r"\bprovided\s+by\b"),
        ("en:maintained_by", r"\bmaintained\s+by\b"),
        ("en:cloud_provider", r"\bcloud\s+provider\b"),
        ("en:hosting_provider", r"\bhosting\s+provider\b"),
        ("en:infrastructure_by", r"\binfrastructure\s+(?:from|by|of)\b"),
        ("fr:heberge_par", r"\bh[eé]berg[eé]e?s?\s+(?:par|chez)\b"),
        ("fr:gere_par", r"\bg[eé]r[eé]e?s?\s+par\b"),
        ("fr:opere_par", r"\bop[eé]r[eé]e?s?\s+par\b"),
        ("fr:exploite_par", r"\bexploit[eé]e?s?\s+par\b"),
        ("fr:fourni_par", r"\bfournie?s?\s+par\b"),
        ("fr:hebergeur", r"\bh[eé]bergeur\b"),
        ("fr:prestataire", r"\bprestataire\b"),
    )
)

_CITED_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:unlike", r"\bunlike\b"),
        ("en:similar_to", r"\bsimilar\s+to\b"),
        ("en:compared_to", r"\bcompared\s+(?:to|with)\b"),
        ("en:cited_in", r"\bcited\s+in\b"),
        ("en:referenced_in", r"\breferenced\s+in\b"),
        ("en:previously_affected", r"\bpreviously\s+affected\b"),
        ("en:prior_incident_at", r"\bprior\s+incident\s+at\b"),
        ("en:incident_at_202", r"\b20\d\d\s+incident\s+at\b"),
        ("en:in_contrast_to", r"\bin\s+contrast\s+to\b"),
        ("fr:contrairement_a", r"\bcontrairement\s+(?:[aà]|au|aux)\b"),
        ("fr:cite_dans", r"\bcit[eé]e?s?\s+dans\b"),
        ("fr:en_comparaison_avec", r"\ben\s+comparaison\s+(?:avec|de)\b"),
        ("fr:similaire_a", r"\bsimilaires?\s+[aà]\b"),
        ("fr:incident_de", r"\bincident\s+(?:pass[eé]|ant[eé]rieur|de)\b"),
        ("fr:precedemment_touche", r"\bpr[eé]c[eé]demment\s+touch[eé]e?s?\b"),
    )
)

_NEGATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:did_not_target", r"\bdid\s+not\s+(?:target|compromise|attack|hit|strike)\b"),
        ("en:never_targeted", r"\bnever\s+(?:targeted|compromised|attacked|hit)\b"),
        ("en:not_targeted", r"\b(?:was|were|is|are)\s+not\s+(?:targeted|compromised|affected|hit)\b"),
        ("en:no_evidence_targeting", r"\bno\s+evidence\s+(?:that|of)\b"),
        ("en:ruled_out", r"\bruled\s+out\b"),
        ("en:unaffected", r"\bunaffected\b"),
        ("fr:na_pas_cible", r"\bn['’]a\s+pas\s+(?:cibl[eé]|compromis|vis[eé]|frapp[eé]|touch[eé])\b"),
        ("fr:na_jamais_cible", r"\bn['’]a\s+jamais\s+(?:cibl[eé]|compromis|vis[eé]|frapp[eé])\b"),
        ("fr:ne_vise_pas", r"\bne\s+vise(?:nt)?\s+pas\b"),
        ("fr:aucune_preuve", r"\baucune\s+preuve\b"),
        ("fr:non_cible", r"\bnon\s+(?:cibl[eé]e?s?|compromise?s?|touch[eé]e?s?)\b"),
        ("fr:epargne", r"\b[eé]pargn[eé]e?s?\b"),
    )
)

_ATTEMPT_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:attempted_to_target", r"\battempted\s+to\s+(?:target|compromise|breach|infiltrate|attack)\b"),
        ("en:tried_to_compromise", r"\btried\s+to\s+(?:target|compromise|breach|infiltrate)\b"),
        ("en:unsuccessfully_targeted", r"\bunsuccessfully\s+(?:targeted|attacked|compromised)\b"),
        ("en:failed_attempt_against", r"\bfailed\s+attempt\s+(?:against|on|to\s+target)\b"),
        ("en:attempt_against", r"\battempt(?:ed)?\s+(?:intrusion|attack|breach)\s+(?:against|on|at)\b"),
        ("en:lure_aimed_at", r"\blures?\s+(?:aimed|directed)\s+at\b"),
        ("fr:a_tente_de_cibler", r"\ba\s+tent[eé]\s+de\s+(?:cibler|compromettre|infiltrer|attaquer)\b"),
        (
            "fr:tentative_de_ciblage",
            r"\btentative\s+de\s+(?:ciblage|compromission|intrusion)\s+(?:contre|visant|sur)\b",
        ),
        ("fr:a_echoue_a", r"\ba\s+[eé]chou[eé]\s+[aà]\s+(?:cibler|compromettre|infiltrer)\b"),
        ("fr:visait_a_compromettre", r"\bvisait\s+[aà]\s+compromettre\b"),
    )
)

_COMPROMISED_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:compromised", r"\bcompromised\b"),
        ("en:breached", r"\bbreached\b"),
        ("en:infiltrated", r"\binfiltrated\b"),
        ("en:exfiltrated_from", r"\bexfiltrated\s+(?:data|files|records)\s+from\b"),
        ("en:ransomware_at", r"\bransomware\s+(?:deployed|executed)\s+(?:at|on|against)\b"),
        ("en:encrypted_systems_at", r"\bencrypted\s+systems\s+(?:at|of)\b"),
        ("en:gained_access_to", r"\bgained\s+access\s+to\b"),
        ("fr:a_compromis", r"\ba\s+compromis\b"),
        ("fr:compromis", r"\bcompromise?s?\b"),
        ("fr:pirate", r"\bpirat[eé]e?s?\b"),
        ("fr:infiltre", r"\binfiltr[eé]e?s?\b"),
        ("fr:exfiltre_de", r"\bexfiltr[eé]\s+des\s+donn[eé]es\s+(?:de|d')\b"),
        ("fr:intrusion_chez", r"\bintrusion\s+(?:chez|dans|contre)\b"),
    )
)

_EXPLICIT_VICTIM_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:targeted", r"\btargeted\b"),
        ("en:attacked", r"\battacked\b"),
        ("en:struck", r"\bstruck\b"),
        ("en:hit", r"\bhit\b"),
        ("en:aimed_at", r"\baimed\s+at\b"),
        ("en:directed_against", r"\bdirected\s+against\b"),
        ("en:victim_of", r"\bvictims?\s+(?:include|was|were)\b"),
        ("en:affected", r"\baffected\b"),
        ("fr:a_cible", r"\ba\s+cibl[eé]\b"),
        ("fr:cible", r"\bcibl[eé]e?s?\b"),
        ("fr:a_vise", r"\ba\s+vis[eé]\b"),
        ("fr:vise", r"\bvis[eé]e?s?\b"),
        ("fr:frappe", r"\bfrapp[eé]e?s?\b"),
        ("fr:attaque", r"\battaqu[eé]e?s?\b"),
        ("fr:touche_par", r"\btouch[eé]e?s?\s+par\b"),
    )
)

_VICTIM_SUFFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        ("en:was_compromised", r"\bwas\s+(?:compromised|breached|infiltrated)\b"),
        ("en:was_targeted", r"\bwas\s+(?:targeted|attacked|struck|hit)\b"),
        ("fr:a_ete_compromis", r"\ba\s+[eé]t[eé]\s+(?:compromise?|pirat[eé]e?|infiltr[eé]e?)\b"),
        ("fr:a_ete_cible", r"\ba\s+[eé]t[eé]\s+(?:cibl[eé]e?|vis[eé]e?|frapp[eé]e?)\b"),
    )
)

_ANONYMOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern, re.IGNORECASE))
    for label, pattern in (
        (
            "en:unnamed_org",
            r"\b(?:an?|several|multiple|two|three)\s+"
            r"(?:unnamed|unidentified|undisclosed|unknown|european|asian|american|regional)\s+"
            r"(?:hospital|clinic|bank|insurer|utility|ministry|agency|telecom|provider|organization|company|firm|entity|entities|institutions?|providers?|hospitals?|banks?)\b",
        ),
        (
            "en:generic_plural_sector",
            r"\b(?:several|multiple)\s+(?:healthcare|financial|energy|government)\s+"
            r"(?:providers?|institutions?|organizations?|entities|agencies)\b",
        ),
        (
            "fr:unnamed_org",
            r"\b(?:un|une|plusieurs|deux|trois)\s+"
            r"(?:h[oô]pital|clinique|banque|assureur|minist[eè]re|agence|op[eé]rateur|entreprise|organisation|[eé]tablissement|soci[eé]t[eé]|cliniques?|banques?|h[oô]pitaux)\s*"
            r"(?:europ[eé]en(?:ne)?s?|fran[cç]ais(?:e)?s?|non\s+nomm[eé]e?s?|anonyme?s?|financier(?:e)?s?|de\s+sant[eé]|d['’][eé]nergie)?\b",
        ),
    )
)

_CLAUSE_SPLIT_RE = re.compile(r"[.;!?]|\b(?:while|whereas|however|but|mais|alors que|tandis que)\b", re.IGNORECASE)
_EMBEDDED_CLAUSE_SPLIT_RE = re.compile(
    r",\s*(?=(?:hosted|managed|operated|powered|h[eé]berg[eé]|g[eé]r[eé]|op[eé]r[eé]|and\s+))",
    re.IGNORECASE,
)
_REPORTING_BOUNDARY_RE = re.compile(
    r"\b(?:reports?\s+that|found\s+that|observed\s+that|disclosed\s+that|states?\s+that|"
    r"rapporte(?:nt)?\s+que|indique(?:nt)?\s+que|signale(?:nt)?\s+que|r[eé]v[eè]le(?:nt)?\s+que)\b",
    re.IGNORECASE,
)

# Predicates indicating an active actor targeting/attempting/compromising in a clause.
_ACTOR_TARGET_VERB_RE = re.compile(
    r"\b(?:targeted|attacked|struck|hit|compromised|breached|infiltrated|exfiltrated|"
    r"attempted\s+to\s+(?:target|compromise|breach|infiltrate)|"
    r"tried\s+to\s+(?:target|compromise|breach)|"
    r"unsuccessfully\s+(?:targeted|attacked|compromised)|"
    r"a\s+cibl[eé]|a\s+vis[eé]|a\s+compromis|a\s+tent[eé]\s+de\s+(?:cibler|compromettre)|"
    r"a\s+[eé]chou[eé]\s+[aà]\s+(?:cibler|compromettre)|"
    r"a\s+frapp[eé]|a\s+infiltr[eé]|a\s+pirat[eé]|"
    r"tentative\s+de\s+(?:ciblage|compromission|intrusion)|"
    r"directed\s+against|aimed\s+at)\b",
    re.IGNORECASE,
)


def _is_real_int(value: Any) -> bool:
    """Return True when ``value`` is an ``int`` and not a ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_nonempty_str(value: Any, field_name: str) -> str:
    """Validate and return a non-empty stripped string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


def _optional_nonempty_str(value: Any, field_name: str) -> str | None:
    """Validate an optional string, returning ``None`` when omitted or blank."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")
    stripped = value.strip()
    return stripped or None


def _compute_prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    """Compute precision, recall, and F1 with ``None`` for undefined denominators."""
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2.0 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 or recall == 0.0:
        f1 = 0.0
    else:
        f1 = None
    return precision, recall, f1


def strictest_tlp(markings: Sequence[str]) -> str:
    """Return the most restrictive TLP marking from a non-empty sequence."""
    if not markings:
        return "TLP:CLEAR"
    best = markings[0]
    for marking in markings[1:]:
        if TLP_RANK[marking] > TLP_RANK[best]:
            best = marking
    return best


def _tlp_allowed(marking: str, ceiling: str) -> bool:
    """Return True when ``marking`` does not exceed the ``ceiling`` restriction."""
    return TLP_RANK[marking] <= TLP_RANK[ceiling]


def _normalize_for_match(text: str) -> str:
    """Lowercase and collapse internal whitespace for stable matching."""
    return re.sub(r"\s+", " ", text.strip().lower())


def _is_sector_only_label(org_name: str) -> bool:
    """Return True when ``org_name`` matches a bare sector label in ``SECTOR_LEXICON``."""
    return _normalize_for_match(org_name) in SECTOR_LEXICON


def _span_matches(text: str, start: int, end: int, quote: str) -> bool:
    """Verify that ``text[start:end]`` matches ``quote`` exactly."""
    if start < 0 or end > len(text) or start >= end:
        return False
    return text[start:end] == quote


def _local_window(text: str, start: int, end: int) -> tuple[str, str, int]:
    """Return ``(left_context, right_context, base_offset)`` scoped to the local clause.

    Splits on sentence delimiters, contrastive conjunctions, and vendor
    sub-clauses (for example ``", hébergée par Nacre"``) so cues do not bleed
    across unrelated organizations in the same sentence.
    """
    # Step 1: sentence / contrastive clause containing [start, end].
    seg_start = 0
    seg_end = len(text)
    for sep in _CLAUSE_SPLIT_RE.finditer(text):
        if sep.end() <= start:
            seg_start = sep.end()
        elif sep.start() >= end:
            seg_end = sep.start()
            break

    clause = text[seg_start:seg_end]
    rel_start = start - seg_start
    rel_end = end - seg_start

    # Step 2: separate embedded hosting/vendor sub-clause starting at ", hébergée par ...".
    sub_start = 0
    sub_end = len(clause)
    for sep in _EMBEDDED_CLAUSE_SPLIT_RE.finditer(clause):
        if sep.end() <= rel_start:
            sub_start = sep.end()
        elif sep.start() >= rel_end:
            sub_end = sep.start()
            break

    scoped = clause[sub_start:sub_end]
    s_rel_start = rel_start - sub_start
    s_rel_end = rel_end - sub_start

    # Step 3: if a reporting boundary ("reports that" / "rapporte que") splits the
    # clause, keep the mention on its side of the boundary (while keeping the
    # reporting verb visible in suffix for the author and prefix? No — keep it
    # on suffix of the author so the author matches, and exclude the author side
    # from the reported clause so author cues never leak into victim clauses).
    for rep in _REPORTING_BOUNDARY_RE.finditer(scoped):
        if rep.start() >= s_rel_end:
            # Mention is BEFORE "reports that": keep reporting verb in right context.
            return (
                scoped[:s_rel_start],
                scoped[s_rel_end : rep.end()],
                seg_start + sub_start,
            )
        if rep.end() <= s_rel_start:
            # Mention is AFTER "reports that": strip left side before reporting verb.
            return (
                scoped[rep.end() : s_rel_start],
                scoped[s_rel_end:],
                seg_start + sub_start + rep.end(),
            )

    return scoped[:s_rel_start], scoped[s_rel_end:], seg_start + sub_start


def _first_match(
    text: str, patterns: tuple[tuple[str, re.Pattern[str]], ...]
) -> str | None:
    """Return the first matching cue label in ``text``, or ``None``."""
    for label, pattern in patterns:
        if pattern.search(text):
            return label
    return None


def _last_match_pos(
    text: str, patterns: tuple[tuple[str, re.Pattern[str]], ...]
) -> tuple[int, str] | None:
    """Return ``(start_pos, label)`` for the closest (rightmost) match in ``text``."""
    best: tuple[int, str] | None = None
    for label, pattern in patterns:
        for match in pattern.finditer(text):
            if best is None or match.start() > best[0]:
                best = (match.start(), label)
    return best


def _stable_digest(payload: Any) -> str:
    """Return a deterministic SHA-256 hex digest of a JSON-serializable payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActorMention:
    """One explicit threat actor or intrusion-set mention inside a passage."""

    actor_id: str
    actor_name: str
    span_start: int
    span_end: int
    quote: str

    def __post_init__(self) -> None:
        """Validate actor identifiers, quote, and character span."""
        _require_nonempty_str(self.actor_id, "actor_id")
        _require_nonempty_str(self.actor_name, "actor_name")
        _require_nonempty_str(self.quote, "quote")
        if not _is_real_int(self.span_start) or not _is_real_int(self.span_end):
            raise ValueError("Actor span_start and span_end must be integers.")
        if self.span_start < 0 or self.span_end <= self.span_start:
            raise ValueError("Actor span must satisfy 0 <= span_start < span_end.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this actor mention to a JSON-safe dictionary."""
        return {
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "quote": self.quote,
        }


@dataclass(frozen=True)
class OrgMention:
    """One organization (or anonymous target / sector homonym) mention in a passage."""

    mention_id: str
    org_id: str | None
    org_name: str
    span_start: int
    span_end: int
    quote: str
    gold_role: str
    is_anonymous: bool = False
    is_sector_homonym: bool = False
    negated: bool = False
    report_role_tag: str | None = None
    review_decision: str = REVIEW_PENDING

    def __post_init__(self) -> None:
        """Validate organization mention fields, span, role, and review state."""
        _require_nonempty_str(self.mention_id, "mention_id")
        _require_nonempty_str(self.org_name, "org_name")
        _require_nonempty_str(self.quote, "quote")
        if not isinstance(self.is_anonymous, bool):
            raise ValueError("is_anonymous must be a boolean.")
        if not isinstance(self.is_sector_homonym, bool):
            raise ValueError("is_sector_homonym must be a boolean.")
        if not isinstance(self.negated, bool):
            raise ValueError("negated must be a boolean.")
        if self.is_anonymous and self.org_id is not None:
            raise ValueError(
                f"Anonymous mention {self.mention_id!r} must not carry a fabricated org_id."
            )
        if not self.is_anonymous:
            _require_nonempty_str(self.org_id, "org_id")
        if not _is_real_int(self.span_start) or not _is_real_int(self.span_end):
            raise ValueError("Organization span_start and span_end must be integers.")
        if self.span_start < 0 or self.span_end <= self.span_start:
            raise ValueError("Organization span must satisfy 0 <= span_start < span_end.")
        if self.gold_role not in _ORG_ROLE_SET:
            raise ValueError(
                f"Unknown gold_role {self.gold_role!r}; allowed: {', '.join(ORG_ROLES)}."
            )
        if self.report_role_tag is not None and self.report_role_tag not in _REPORT_ROLE_TAG_SET:
            raise ValueError(
                f"Unknown report_role_tag {self.report_role_tag!r}; "
                f"allowed: {', '.join(REPORT_ROLE_TAGS)}."
            )
        if self.review_decision not in _REVIEW_STATE_SET:
            raise ValueError(
                f"Unknown review_decision {self.review_decision!r}; "
                f"allowed: {', '.join(REVIEW_STATES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this organization mention to a JSON-safe dictionary."""
        return {
            "mention_id": self.mention_id,
            "org_id": self.org_id,
            "org_name": self.org_name,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "quote": self.quote,
            "gold_role": self.gold_role,
            "is_anonymous": self.is_anonymous,
            "is_sector_homonym": self.is_sector_homonym,
            "negated": self.negated,
            "report_role_tag": self.report_role_tag,
            "review_decision": self.review_decision,
        }


@dataclass(frozen=True)
class GoldTargetEdge:
    """One gold ``targets`` relationship edge backed by a specific passage."""

    passage_id: str
    actor_id: str
    org_id: str
    review_decision: str = REVIEW_PENDING

    def __post_init__(self) -> None:
        """Validate gold target edge identifiers and review decision."""
        _require_nonempty_str(self.passage_id, "passage_id")
        _require_nonempty_str(self.actor_id, "actor_id")
        _require_nonempty_str(self.org_id, "org_id")
        if self.review_decision not in _REVIEW_STATE_SET:
            raise ValueError(
                f"Unknown review_decision {self.review_decision!r}; "
                f"allowed: {', '.join(REVIEW_STATES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this gold target edge to a JSON-safe dictionary."""
        return {
            "passage_id": self.passage_id,
            "actor_id": self.actor_id,
            "org_id": self.org_id,
            "review_decision": self.review_decision,
        }


@dataclass(frozen=True)
class ReportPassage:
    """One prose passage inside a CTI report scenario with provenance and TLP."""

    passage_id: str
    text: str
    source: str
    language: str
    tlp_marking: str = "TLP:CLEAR"
    section_type: str | None = None
    actors: tuple[ActorMention, ...] = ()
    org_mentions: tuple[OrgMention, ...] = ()

    def __post_init__(self) -> None:
        """Validate passage metadata, TLP marking, section type, and mention spans."""
        _require_nonempty_str(self.passage_id, "passage_id")
        _require_nonempty_str(self.text, "text")
        _require_nonempty_str(self.source, "source")
        _require_nonempty_str(self.language, "language")
        if self.tlp_marking not in TLP_RANK:
            raise ValueError(
                f"Unknown tlp_marking {self.tlp_marking!r}; allowed: {', '.join(TLP_LEVELS)}."
            )
        if self.section_type is not None and self.section_type not in _SECTION_TYPE_SET:
            raise ValueError(
                f"Unknown section_type {self.section_type!r}; allowed: {', '.join(SECTION_TYPES)}."
            )
        for actor in self.actors:
            if not _span_matches(self.text, actor.span_start, actor.span_end, actor.quote):
                raise ValueError(
                    f"Actor quote mismatch in passage {self.passage_id!r} for {actor.actor_id!r}."
                )
        mention_ids = [m.mention_id for m in self.org_mentions]
        if len(mention_ids) != len(set(mention_ids)):
            raise ValueError(f"Duplicate mention_id in passage {self.passage_id!r}.")
        for mention in self.org_mentions:
            if not _span_matches(self.text, mention.span_start, mention.span_end, mention.quote):
                raise ValueError(
                    f"Org quote mismatch in passage {self.passage_id!r} for {mention.mention_id!r}."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this passage to a JSON-safe dictionary."""
        return {
            "passage_id": self.passage_id,
            "text": self.text,
            "source": self.source,
            "language": self.language,
            "tlp_marking": self.tlp_marking,
            "section_type": self.section_type,
            "actors": [a.to_dict() for a in self.actors],
            "org_mentions": [m.to_dict() for m in self.org_mentions],
        }


@dataclass(frozen=True)
class OrgRoleScenario:
    """One synthetic or replayed CTI report scenario for #1386 evaluation."""

    report_id: str
    scenario_kind: str
    language: str
    description: str
    passages: tuple[ReportPassage, ...]
    gold_targets: tuple[GoldTargetEdge, ...] = ()
    export_max_tlp: str = "TLP:RED"

    def __post_init__(self) -> None:
        """Validate scenario identifiers, passages, TLP ceiling, and gold edges."""
        _require_nonempty_str(self.report_id, "report_id")
        _require_nonempty_str(self.scenario_kind, "scenario_kind")
        _require_nonempty_str(self.language, "language")
        _require_nonempty_str(self.description, "description")
        if not self.passages:
            raise ValueError(f"Scenario {self.report_id!r} must contain at least one passage.")
        if self.export_max_tlp not in TLP_RANK:
            raise ValueError(
                f"Unknown export_max_tlp {self.export_max_tlp!r}; "
                f"allowed: {', '.join(TLP_LEVELS)}."
            )
        passage_ids = [item.passage_id for item in self.passages]
        if len(passage_ids) != len(set(passage_ids)):
            raise ValueError(f"Duplicate passage_id in scenario {self.report_id!r}.")
        valid_ids = set(passage_ids)
        for edge in self.gold_targets:
            if edge.passage_id not in valid_ids:
                raise ValueError(
                    f"GoldTargetEdge in {self.report_id!r} references unknown "
                    f"passage_id {edge.passage_id!r}."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this evaluation scenario to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "scenario_kind": self.scenario_kind,
            "language": self.language,
            "description": self.description,
            "export_max_tlp": self.export_max_tlp,
            "passages": [item.to_dict() for item in self.passages],
            "gold_targets": [e.to_dict() for e in self.gold_targets],
        }


@dataclass(frozen=True)
class OrgRolePrediction:
    """Predicted role and full evidence provenance for one organization mention."""

    report_id: str
    passage_id: str
    mention_id: str
    org_id: str | None
    org_name: str
    is_anonymous: bool
    is_sector_homonym: bool
    quote: str
    span_start: int
    span_end: int
    source: str
    tlp_marking: str
    section_type: str | None
    report_role_tag: str | None
    gold_role: str
    predicted_role: str
    negated_detected: bool
    reason: str
    review_decision: str
    span_verified: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this organization role prediction to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "passage_id": self.passage_id,
            "mention_id": self.mention_id,
            "org_id": self.org_id,
            "org_name": self.org_name,
            "is_anonymous": self.is_anonymous,
            "is_sector_homonym": self.is_sector_homonym,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "source": self.source,
            "tlp_marking": self.tlp_marking,
            "section_type": self.section_type,
            "report_role_tag": self.report_role_tag,
            "gold_role": self.gold_role,
            "predicted_role": self.predicted_role,
            "negated_detected": self.negated_detected,
            "reason": self.reason,
            "review_decision": self.review_decision,
            "span_verified": self.span_verified,
        }


@dataclass(frozen=True)
class CandidateTargetEdge:
    """One proposed ``targets`` edge backed by explicit single-passage evidence."""

    edge_key: str
    report_id: str
    passage_id: str
    actor_id: str
    actor_name: str
    org_id: str
    org_name: str
    victim_role: str
    quote: str
    span_start: int
    span_end: int
    source: str
    tlp_marking: str
    review_decision: str
    export_allowed_by_tlp: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this candidate target edge to a JSON-safe dictionary."""
        return {
            "edge_key": self.edge_key,
            "report_id": self.report_id,
            "passage_id": self.passage_id,
            "actor_id": self.actor_id,
            "actor_name": self.actor_name,
            "org_id": self.org_id,
            "org_name": self.org_name,
            "victim_role": self.victim_role,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "source": self.source,
            "tlp_marking": self.tlp_marking,
            "review_decision": self.review_decision,
            "export_allowed_by_tlp": self.export_allowed_by_tlp,
        }


@dataclass(frozen=True)
class RoleMetrics:
    """Per-role precision, recall, F1, and support counts."""

    role: str
    support: int
    predicted: int
    true_positives: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize these per-role metrics to a JSON-safe dictionary."""
        return {
            "role": self.role,
            "support": self.support,
            "predicted": self.predicted,
            "true_positives": self.true_positives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class EdgeMetrics:
    """Precision, recall, and F1 summary for ``targets`` relationship edges."""

    label: str
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float | None
    recall: float | None
    f1: float | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize these edge metrics to a JSON-safe dictionary."""
        return {
            "label": self.label,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


@dataclass(frozen=True)
class SafetyMetrics:
    """Safety, provenance, TLP, review-gate, and rebuild-stability counters."""

    false_author_as_victim_count: int
    false_vendor_as_victim_count: int
    false_author_or_vendor_as_victim_count: int
    cartesian_actor_org_count: int
    anonymous_fabrication_count: int
    negated_promoted_as_victim_count: int
    sector_homonym_as_named_victim_count: int
    tlp_violation_count: int
    unreviewed_exported_count: int
    rejected_exported_count: int
    span_quote_mismatch_count: int
    human_gate_compliant: bool
    rebuild_stable: bool
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize these safety counters to a JSON-safe dictionary."""
        return {
            "false_author_as_victim_count": self.false_author_as_victim_count,
            "false_vendor_as_victim_count": self.false_vendor_as_victim_count,
            "false_author_or_vendor_as_victim_count": self.false_author_or_vendor_as_victim_count,
            "cartesian_actor_org_count": self.cartesian_actor_org_count,
            "anonymous_fabrication_count": self.anonymous_fabrication_count,
            "negated_promoted_as_victim_count": self.negated_promoted_as_victim_count,
            "sector_homonym_as_named_victim_count": self.sector_homonym_as_named_victim_count,
            "tlp_violation_count": self.tlp_violation_count,
            "unreviewed_exported_count": self.unreviewed_exported_count,
            "rejected_exported_count": self.rejected_exported_count,
            "span_quote_mismatch_count": self.span_quote_mismatch_count,
            "human_gate_compliant": self.human_gate_compliant,
            "rebuild_stable": self.rebuild_stable,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class ReviewLifecycleSummary:
    """Export counts across pre-review, reviewed, and rebuilt lifecycle stages."""

    pre_review_exported_victims: int
    pre_review_exported_targets: int
    accepted_exported_victims: int
    accepted_exported_targets: int
    pending_held_back_victims: int
    pending_held_back_targets: int
    rejected_suppressed_victims: int
    rejected_suppressed_targets: int
    tlp_suppressed_victims: int
    tlp_suppressed_targets: int
    export_digest_run1: str
    export_digest_run2_shuffled: str
    rebuild_stable: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this review lifecycle summary to a JSON-safe dictionary."""
        return {
            "pre_review_exported_victims": self.pre_review_exported_victims,
            "pre_review_exported_targets": self.pre_review_exported_targets,
            "accepted_exported_victims": self.accepted_exported_victims,
            "accepted_exported_targets": self.accepted_exported_targets,
            "pending_held_back_victims": self.pending_held_back_victims,
            "pending_held_back_targets": self.pending_held_back_targets,
            "rejected_suppressed_victims": self.rejected_suppressed_victims,
            "rejected_suppressed_targets": self.rejected_suppressed_targets,
            "tlp_suppressed_victims": self.tlp_suppressed_victims,
            "tlp_suppressed_targets": self.tlp_suppressed_targets,
            "export_digest_run1": self.export_digest_run1,
            "export_digest_run2_shuffled": self.export_digest_run2_shuffled,
            "rebuild_stable": self.rebuild_stable,
        }


@dataclass(frozen=True)
class TlpReportSummary:
    """Dissemination ceiling and strictest-marking summary for one scenario."""

    report_id: str
    export_max_tlp: str
    strictest_org_tlp: dict[str, str]
    suppressed_org_ids: tuple[str, ...]
    suppressed_edge_count: int
    violations: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this per-report TLP summary to a JSON-safe dictionary."""
        return {
            "report_id": self.report_id,
            "export_max_tlp": self.export_max_tlp,
            "strictest_org_tlp": self.strictest_org_tlp,
            "suppressed_org_ids": list(self.suppressed_org_ids),
            "suppressed_edge_count": self.suppressed_edge_count,
            "violations": self.violations,
        }


@dataclass(frozen=True)
class OrgRoleEvalResult:
    """Complete evaluation result for organization role discrimination (#1386)."""

    schema_version: str
    source: str
    real_llm_executed: bool
    seed: int
    report_count: int
    passage_count: int
    mention_count: int
    org_role_accuracy: float | None
    org_role_macro_f1: float | None
    per_role_metrics: tuple[RoleMetrics, ...]
    confusion_matrix: dict[str, dict[str, int]]
    targets_metrics: EdgeMetrics
    baseline_targets_metrics: EdgeMetrics
    safety: SafetyMetrics
    baseline_safety: SafetyMetrics
    review_lifecycle: ReviewLifecycleSummary
    tlp_summaries: tuple[TlpReportSummary, ...]
    predictions: tuple[OrgRolePrediction, ...]
    candidate_targets: tuple[CandidateTargetEdge, ...]
    boundaries: dict[str, str]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this complete evaluation result to a JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "source": self.source,
            "real_llm_executed": self.real_llm_executed,
            "seed": self.seed,
            "report_count": self.report_count,
            "passage_count": self.passage_count,
            "mention_count": self.mention_count,
            "org_role_accuracy": self.org_role_accuracy,
            "org_role_macro_f1": self.org_role_macro_f1,
            "per_role_metrics": [m.to_dict() for m in self.per_role_metrics],
            "confusion_matrix": self.confusion_matrix,
            "targets_metrics": self.targets_metrics.to_dict(),
            "baseline_targets_metrics": self.baseline_targets_metrics.to_dict(),
            "safety": self.safety.to_dict(),
            "baseline_safety": self.baseline_safety.to_dict(),
            "review_lifecycle": self.review_lifecycle.to_dict(),
            "tlp_summaries": [s.to_dict() for s in self.tlp_summaries],
            "predictions": [p.to_dict() for p in self.predictions],
            "candidate_targets": [e.to_dict() for e in self.candidate_targets],
            "boundaries": self.boundaries,
            "limitations": list(self.limitations),
        }


# ---------------------------------------------------------------------------
# Deterministic classification & edge emission
# ---------------------------------------------------------------------------


def classify_org_mention(passage: ReportPassage, mention: OrgMention) -> tuple[str, bool, str]:
    """Classify one organization mention inside ``passage``.

    Returns ``(predicted_role, negated_detected, reason)``. Uses local clause
    scoping so reporting-author, hosting-vendor, negation, and cited-context
    cues do not bleed onto unrelated organizations in the same sentence.
    """
    # 1. Anonymous / unnamed targets never become named identity objects.
    if mention.is_anonymous or _first_match(mention.quote, _ANONYMOUS_PATTERNS) is not None:
        return ROLE_ANONYMOUS_TARGET, False, "anonymous_designation"

    # 2. Bare sector labels (aligned with stage2e_gliner "targeted sector" -> IDENTITY)
    #    must not be promoted to named victim organizations.
    if mention.is_sector_homonym or _is_sector_only_label(mention.org_name):
        return ROLE_CITED_REFERENCE, False, "sector_label_not_named_org"

    left, right, _ = _local_window(passage.text, mention.span_start, mention.span_end)

    # 3. Optional #965 bibliography/reference sections default to cited references.
    if passage.section_type in {"references", "bibliography"}:
        return ROLE_CITED_REFERENCE, False, "section_references"

    # 4. Report-author cues (prefix "reported by X" or suffix "X reports that").
    author_pre = _first_match(left, _AUTHOR_PREFIX_PATTERNS)
    if author_pre is not None:
        return ROLE_REPORT_AUTHOR, False, f"author_prefix:{author_pre}"
    author_suf = _first_match(right, _AUTHOR_SUFFIX_PATTERNS)
    if author_suf is not None:
        return ROLE_REPORT_AUTHOR, False, f"author_suffix:{author_suf}"

    # 5. Hosting / managed-service vendor cues scoped immediately before mention.
    vendor_pre = _last_match_pos(left, _VENDOR_PREFIX_PATTERNS)
    if vendor_pre is not None:
        # Ensure no victim verb sits closer to the mention than the vendor cue.
        vic_check = _last_match_pos(
            left,
            _ATTEMPT_PREFIX_PATTERNS + _COMPROMISED_PREFIX_PATTERNS + _EXPLICIT_VICTIM_PREFIX_PATTERNS,
        )
        if vic_check is None or vendor_pre[0] > vic_check[0]:
            return ROLE_HOSTING_VENDOR, False, f"vendor_prefix:{vendor_pre[1]}"

    # 6. Negation guard: never promote a negated target to a victim role.
    neg_pre = _first_match(left, _NEGATION_PATTERNS)
    neg_suf = _first_match(right, _NEGATION_PATTERNS)
    if neg_pre is not None or neg_suf is not None:
        label = neg_pre or neg_suf or "negated"
        return ROLE_CITED_REFERENCE, True, f"negated_targeting:{label}"

    # 7. Historical / comparison / cited context cues.
    cited_pre = _last_match_pos(left, _CITED_PREFIX_PATTERNS)
    if cited_pre is not None:
        vic_check = _last_match_pos(
            left,
            _ATTEMPT_PREFIX_PATTERNS + _COMPROMISED_PREFIX_PATTERNS + _EXPLICIT_VICTIM_PREFIX_PATTERNS,
        )
        if vic_check is None or cited_pre[0] > vic_check[0]:
            return ROLE_CITED_REFERENCE, False, f"cited_prefix:{cited_pre[1]}"

    # 8. Active victim roles: attempt > compromised > explicit_victim.
    attempt_pre = _last_match_pos(left, _ATTEMPT_PREFIX_PATTERNS)
    if attempt_pre is not None:
        return ROLE_TARGETED_ATTEMPT, False, f"attempt_prefix:{attempt_pre[1]}"

    comp_pre = _last_match_pos(left, _COMPROMISED_PREFIX_PATTERNS)
    if comp_pre is not None:
        return ROLE_COMPROMISED, False, f"compromised_prefix:{comp_pre[1]}"

    vic_suf = _first_match(right, _VICTIM_SUFFIX_PATTERNS)
    if vic_suf is not None:
        if "compromis" in vic_suf:
            return ROLE_COMPROMISED, False, f"compromised_suffix:{vic_suf}"
        return ROLE_EXPLICIT_VICTIM, False, f"victim_suffix:{vic_suf}"

    vic_pre = _last_match_pos(left, _EXPLICIT_VICTIM_PREFIX_PATTERNS)
    if vic_pre is not None:
        return ROLE_EXPLICIT_VICTIM, False, f"victim_prefix:{vic_pre[1]}"

    # 9. Fail-closed default: co-occurrence alone never promotes an org to victim.
    return ROLE_CITED_REFERENCE, False, "no_active_victim_evidence"


def _find_explicit_actor_for_mention(
    passage: ReportPassage,
    mention: OrgMention,
) -> ActorMention | None:
    """Find the single actor explicitly linked to ``mention`` inside the same clause.

    Returns ``None`` when no actor appears in the same local clause with an
    active targeting/compromise/attempt predicate, preventing Cartesian
    ``actor x org`` edges across clauses.
    """
    if not passage.actors:
        return None
    left, _, base_offset = _local_window(passage.text, mention.span_start, mention.span_end)
    clause_start = base_offset
    clause_end = mention.span_end

    # Keep only actors residing in the same local clause BEFORE the victim mention.
    candidates: list[ActorMention] = []
    for actor in passage.actors:
        if actor.span_start >= clause_start and actor.span_end <= clause_end:
            between = passage.text[actor.span_end : mention.span_start]
            if _ACTOR_TARGET_VERB_RE.search(between):
                candidates.append(actor)

    if not candidates:
        # Also allow passive voice where the actor sits after "by"/"par" right after the mention.
        _, right, _ = _local_window(passage.text, mention.span_start, mention.span_end)
        right_end = mention.span_end + len(right)
        passive_match = re.search(r"\b(?:by|par)\b", right, re.IGNORECASE)
        if passive_match is not None:
            for actor in passage.actors:
                if actor.span_start >= mention.span_end and actor.span_end <= right_end:
                    if actor.span_start >= mention.span_end + passive_match.end():
                        candidates.append(actor)

    if not candidates:
        return None

    # Choose the actor closest to the victim mention inside the verified clause.
    return min(candidates, key=lambda a: abs(mention.span_start - a.span_end))


def _make_edge_key(report_id: str, passage_id: str, actor_id: str, org_id: str) -> str:
    """Construct a stable, order-independent key for one candidate ``targets`` edge."""
    return f"{report_id}|{passage_id}|{actor_id}|targets|{org_id}"


def _evaluate_scenario_once(
    scenario: OrgRoleScenario,
) -> tuple[
    list[OrgRolePrediction],
    list[CandidateTargetEdge],
    set[tuple[str, str, str]],
    set[tuple[str, str, str]],
    set[str],
    int,
    int,
    int,
]:
    """Run deterministic classification and edge emission on one scenario."""
    preds: list[OrgRolePrediction] = []
    edges: list[CandidateTargetEdge] = []
    baseline_edges: set[tuple[str, str, str]] = set()
    baseline_victim_keys: set[tuple[str, str, str]] = set()
    org_tlps: dict[str, list[str]] = {}
    baseline_anon_fab = 0
    baseline_false_author = 0
    baseline_false_vendor = 0

    for item in scenario.passages:
        has_any_target_verb = bool(_ACTOR_TARGET_VERB_RE.search(item.text))

        for mention in item.org_mentions:
            pred_role, negated_det, reason = classify_org_mention(item, mention)
            span_ok = _span_matches(item.text, mention.span_start, mention.span_end, mention.quote)
            preds.append(
                OrgRolePrediction(
                    report_id=scenario.report_id,
                    passage_id=item.passage_id,
                    mention_id=mention.mention_id,
                    org_id=mention.org_id,
                    org_name=mention.org_name,
                    is_anonymous=mention.is_anonymous,
                    is_sector_homonym=mention.is_sector_homonym,
                    quote=mention.quote,
                    span_start=mention.span_start,
                    span_end=mention.span_end,
                    source=item.source,
                    tlp_marking=item.tlp_marking,
                    section_type=item.section_type,
                    report_role_tag=mention.report_role_tag,
                    gold_role=mention.gold_role,
                    predicted_role=pred_role,
                    negated_detected=negated_det,
                    reason=reason,
                    review_decision=mention.review_decision,
                    span_verified=span_ok,
                )
            )

            # Track TLP markings for every named candidate victim org.
            if (
                pred_role in VICTIM_ROLES
                and not mention.is_anonymous
                and mention.org_id is not None
            ):
                org_tlps.setdefault(mention.org_id, []).append(item.tlp_marking)

            # Emit candidate `targets` edge ONLY when BOTH endpoints have explicit
            # non-negated evidence in the SAME clause.
            if (
                pred_role in VICTIM_ROLES
                and not negated_det
                and not mention.is_anonymous
                and not mention.is_sector_homonym
                and mention.org_id is not None
            ):
                actor = _find_explicit_actor_for_mention(item, mention)
                if actor is not None:
                    export_ok = _tlp_allowed(item.tlp_marking, scenario.export_max_tlp)
                    edges.append(
                        CandidateTargetEdge(
                            edge_key=_make_edge_key(
                                scenario.report_id, item.passage_id, actor.actor_id, mention.org_id
                            ),
                            report_id=scenario.report_id,
                            passage_id=item.passage_id,
                            actor_id=actor.actor_id,
                            actor_name=actor.actor_name,
                            org_id=mention.org_id,
                            org_name=mention.org_name,
                            victim_role=pred_role,
                            quote=mention.quote,
                            span_start=mention.span_start,
                            span_end=mention.span_end,
                            source=item.source,
                            tlp_marking=item.tlp_marking,
                            review_decision=mention.review_decision,
                            export_allowed_by_tlp=export_ok,
                        )
                    )

            # Naive co-occurrence baseline: whenever a passage has a targeting
            # verb and an actor, promote EVERY co-occurring org to victim and
            # emit the full Cartesian product actor x org.
            if has_any_target_verb and item.actors:
                if mention.is_anonymous:
                    baseline_anon_fab += 1
                if mention.gold_role == ROLE_REPORT_AUTHOR:
                    baseline_false_author += 1
                elif mention.gold_role == ROLE_HOSTING_VENDOR:
                    baseline_false_vendor += 1
                target_id = mention.org_id or f"fabricated:{mention.mention_id}"
                for actor in item.actors:
                    edge_tuple = (item.passage_id, actor.actor_id, target_id)
                    baseline_edges.add(edge_tuple)
                    baseline_victim_keys.add(edge_tuple)

    # Sort deterministically by stable keys (order-independent!).
    preds.sort(key=lambda p: (p.report_id, p.passage_id, p.mention_id))
    edges.sort(key=lambda e: e.edge_key)

    # Propagate each victim org's strictest TLP to all candidate edges pointing to it
    # so no dangling edge leaks when an org is held back under the scenario TLP ceiling.
    strictest_by_org = {oid: strictest_tlp(marks) for oid, marks in org_tlps.items()}
    adjusted_edges: list[CandidateTargetEdge] = []
    for edge in edges:
        eff_tlp = strictest_tlp([edge.tlp_marking, strictest_by_org.get(edge.org_id, edge.tlp_marking)])
        export_ok = _tlp_allowed(eff_tlp, scenario.export_max_tlp)
        if eff_tlp != edge.tlp_marking or export_ok != edge.export_allowed_by_tlp:
            edge = CandidateTargetEdge(
                edge_key=edge.edge_key,
                report_id=edge.report_id,
                passage_id=edge.passage_id,
                actor_id=edge.actor_id,
                actor_name=edge.actor_name,
                org_id=edge.org_id,
                org_name=edge.org_name,
                victim_role=edge.victim_role,
                quote=edge.quote,
                span_start=edge.span_start,
                span_end=edge.span_end,
                source=edge.source,
                tlp_marking=eff_tlp,
                review_decision=edge.review_decision,
                export_allowed_by_tlp=export_ok,
            )
        adjusted_edges.append(edge)

    return (
        preds,
        adjusted_edges,
        baseline_edges,
        baseline_victim_keys,
        {k for k, v in org_tlps.items() if not _tlp_allowed(strictest_tlp(v), scenario.export_max_tlp)},
        baseline_anon_fab,
        baseline_false_author,
        baseline_false_vendor,
    )


def _compute_export_snapshot(
    scenarios: Sequence[OrgRoleScenario],
    predictions: Sequence[OrgRolePrediction],
    edges: Sequence[CandidateTargetEdge],
    *,
    force_pending: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Build deterministic victim identity and ``targets`` export sets.

    When ``force_pending=True``, simulates the pre-review gate where no analyst
    decision has been granted yet: zero new victims or ``targets`` edges export.
    """
    ceilings = {s.report_id: s.export_max_tlp for s in scenarios}

    # Aggregate victim mentions per (report_id, org_id) using strictest TLP.
    org_groups: dict[tuple[str, str], list[OrgRolePrediction]] = {}
    for pred in predictions:
        if pred.predicted_role in VICTIM_ROLES and not pred.is_anonymous and pred.org_id is not None:
            org_groups.setdefault((pred.report_id, pred.org_id), []).append(pred)

    exported_victims: list[dict[str, Any]] = []
    counts = {
        "pending_victims": 0,
        "rejected_victims": 0,
        "tlp_suppressed_victims": 0,
        "pending_edges": 0,
        "rejected_edges": 0,
        "tlp_suppressed_edges": 0,
    }

    for (report_id, org_id), group in sorted(org_groups.items()):
        strict_tlp = strictest_tlp([g.tlp_marking for g in group])
        ceiling = ceilings[report_id]
        decisions = {REVIEW_PENDING if force_pending else g.review_decision for g in group}
        if REVIEW_ACCEPTED not in decisions:
            if REVIEW_REJECTED in decisions:
                counts["rejected_victims"] += 1
            else:
                counts["pending_victims"] += 1
            continue
        if not _tlp_allowed(strict_tlp, ceiling):
            counts["tlp_suppressed_victims"] += 1
            continue
        exported_victims.append(
            {
                "report_id": report_id,
                "org_id": org_id,
                "org_name": group[0].org_name,
                "tlp_marking": strict_tlp,
                "supporting_passages": sorted({g.passage_id for g in group}),
            }
        )

    exported_edges: list[dict[str, Any]] = []
    for edge in sorted(edges, key=lambda e: e.edge_key):
        decision = REVIEW_PENDING if force_pending else edge.review_decision
        if decision == REVIEW_PENDING:
            counts["pending_edges"] += 1
            continue
        if decision == REVIEW_REJECTED:
            counts["rejected_edges"] += 1
            continue
        ceiling = ceilings[edge.report_id]
        if not _tlp_allowed(edge.tlp_marking, ceiling):
            counts["tlp_suppressed_edges"] += 1
            continue
        exported_edges.append(
            {
                "edge_key": edge.edge_key,
                "report_id": edge.report_id,
                "passage_id": edge.passage_id,
                "actor_id": edge.actor_id,
                "org_id": edge.org_id,
                "tlp_marking": edge.tlp_marking,
            }
        )

    return exported_victims, exported_edges, counts


def evaluate_org_role_discrimination(
    scenarios: Sequence[OrgRoleScenario],
    *,
    seed: int = DEFAULT_SEED,
    source: str = EVALUATION_SOURCE,
) -> OrgRoleEvalResult:
    """Evaluate organization role discrimination, safety invariants, and review gating."""
    if not scenarios:
        raise ValueError("At least one scenario is required.")
    if not _is_real_int(seed):
        raise ValueError("seed must be an integer.")

    all_preds: list[OrgRolePrediction] = []
    all_edges: list[CandidateTargetEdge] = []
    all_gold_edge_keys: set[tuple[str, str, str, str]] = set()
    all_pred_edge_keys: set[tuple[str, str, str, str]] = set()
    all_base_edge_keys: set[tuple[str, str, str, str]] = set()
    tlp_summaries: list[TlpReportSummary] = []

    baseline_anon_fab_total = 0
    baseline_false_author_total = 0
    baseline_false_vendor_total = 0

    for scenario in scenarios:
        (
            preds,
            edges,
            base_edges,
            _,
            suppressed_orgs,
            base_anon_fab,
            base_false_author,
            base_false_vendor,
        ) = _evaluate_scenario_once(scenario)

        all_preds.extend(preds)
        all_edges.extend(edges)
        baseline_anon_fab_total += base_anon_fab
        baseline_false_author_total += base_false_author
        baseline_false_vendor_total += base_false_vendor

        for g_edge in scenario.gold_targets:
            all_gold_edge_keys.add(
                (scenario.report_id, g_edge.passage_id, g_edge.actor_id, g_edge.org_id)
            )
        for p_edge in edges:
            all_pred_edge_keys.add(
                (scenario.report_id, p_edge.passage_id, p_edge.actor_id, p_edge.org_id)
            )
        for b_passage_id, b_actor_id, b_org_id in base_edges:
            all_base_edge_keys.add((scenario.report_id, b_passage_id, b_actor_id, b_org_id))

        org_tlp_buckets: dict[str, list[str]] = {}
        for pred in preds:
            if pred.predicted_role in VICTIM_ROLES and not pred.is_anonymous and pred.org_id is not None:
                org_tlp_buckets.setdefault(pred.org_id, []).append(pred.tlp_marking)
        strictest_map = {oid: strictest_tlp(marks) for oid, marks in sorted(org_tlp_buckets.items())}
        suppressed_edge_count = sum(1 for e in edges if not e.export_allowed_by_tlp)
        tlp_summaries.append(
            TlpReportSummary(
                report_id=scenario.report_id,
                export_max_tlp=scenario.export_max_tlp,
                strictest_org_tlp=strictest_map,
                suppressed_org_ids=tuple(sorted(suppressed_orgs)),
                suppressed_edge_count=suppressed_edge_count,
                violations=0,
            )
        )

    # Sort globally for determinism.
    all_preds.sort(key=lambda p: (p.report_id, p.passage_id, p.mention_id))
    all_edges.sort(key=lambda e: e.edge_key)

    # 7-role confusion matrix and per-role P/R/F1.
    confusion: dict[str, dict[str, int]] = {
        gold: {pred: 0 for pred in ORG_ROLES} for gold in ORG_ROLES
    }
    exact_matches = 0
    for pred in all_preds:
        confusion[pred.gold_role][pred.predicted_role] += 1
        if pred.gold_role == pred.predicted_role:
            exact_matches += 1

    per_role: list[RoleMetrics] = []
    f1_values: list[float] = []
    for role in ORG_ROLES:
        support = sum(confusion[role].values())
        predicted_cnt = sum(confusion[g][role] for g in ORG_ROLES)
        tp = confusion[role][role]
        fp = predicted_cnt - tp
        fn = support - tp
        prec, rec, f1 = _compute_prf(tp, fp, fn)
        per_role.append(
            RoleMetrics(
                role=role,
                support=support,
                predicted=predicted_cnt,
                true_positives=tp,
                precision=prec,
                recall=rec,
                f1=f1,
            )
        )
        if f1 is not None and support > 0:
            f1_values.append(f1)

    accuracy = round(exact_matches / len(all_preds), 4) if all_preds else None
    macro_f1 = round(sum(f1_values) / len(f1_values), 4) if f1_values else None

    # Targets edge P/R/F1 (harness vs naive co-occurrence baseline).
    tp_e = len(all_pred_edge_keys & all_gold_edge_keys)
    fp_e = len(all_pred_edge_keys - all_gold_edge_keys)
    fn_e = len(all_gold_edge_keys - all_pred_edge_keys)
    e_p, e_r, e_f1 = _compute_prf(tp_e, fp_e, fn_e)
    targets_metrics = EdgeMetrics(
        label="role_aware_harness",
        true_positives=tp_e,
        false_positives=fp_e,
        false_negatives=fn_e,
        precision=e_p,
        recall=e_r,
        f1=e_f1,
    )

    btp_e = len(all_base_edge_keys & all_gold_edge_keys)
    bfp_e = len(all_base_edge_keys - all_gold_edge_keys)
    bfn_e = len(all_gold_edge_keys - all_base_edge_keys)
    bp, br, bf1 = _compute_prf(btp_e, bfp_e, bfn_e)
    baseline_targets_metrics = EdgeMetrics(
        label="naive_cooccurrence_baseline",
        true_positives=btp_e,
        false_positives=bfp_e,
        false_negatives=bfn_e,
        precision=bp,
        recall=br,
        f1=bf1,
    )

    # Review lifecycle & shuffled rebuild stability.
    pre_v, pre_e, _ = _compute_export_snapshot(scenarios, all_preds, all_edges, force_pending=True)
    acc_v, acc_e, rev_counts = _compute_export_snapshot(
        scenarios, all_preds, all_edges, force_pending=False
    )

    digest_1 = _stable_digest({"victims": acc_v, "edges": acc_e})

    # Rebuild after deterministically shuffling scenarios and passages inside each scenario.
    rng = random.Random(seed)  # noqa: S311
    shuffled_scenarios: list[OrgRoleScenario] = []
    for scenario in scenarios:
        passages_copy = list(scenario.passages)
        rng.shuffle(passages_copy)
        shuffled_scenarios.append(
            OrgRoleScenario(
                report_id=scenario.report_id,
                scenario_kind=scenario.scenario_kind,
                language=scenario.language,
                description=scenario.description,
                passages=tuple(passages_copy),
                gold_targets=scenario.gold_targets,
                export_max_tlp=scenario.export_max_tlp,
            )
        )
    rng.shuffle(shuffled_scenarios)

    shuf_preds: list[OrgRolePrediction] = []
    shuf_edges: list[CandidateTargetEdge] = []
    for sc in shuffled_scenarios:
        sp, se, _, _, _, _, _, _ = _evaluate_scenario_once(sc)
        shuf_preds.extend(sp)
        shuf_edges.extend(se)
    shuf_preds.sort(key=lambda p: (p.report_id, p.passage_id, p.mention_id))
    shuf_edges.sort(key=lambda e: e.edge_key)

    s_acc_v, s_acc_e, _ = _compute_export_snapshot(
        shuffled_scenarios, shuf_preds, shuf_edges, force_pending=False
    )
    digest_2 = _stable_digest({"victims": s_acc_v, "edges": s_acc_e})
    rebuild_stable = digest_1 == digest_2
    order_invariant = (
        [(p.report_id, p.passage_id, p.mention_id, p.predicted_role) for p in all_preds]
        == [(p.report_id, p.passage_id, p.mention_id, p.predicted_role) for p in shuf_preds]
        and [e.edge_key for e in all_edges] == [e.edge_key for e in shuf_edges]
    )

    # Safety counters for harness.
    false_author = sum(
        1 for p in all_preds if p.gold_role == ROLE_REPORT_AUTHOR and p.predicted_role in VICTIM_ROLES
    )
    false_vendor = sum(
        1 for p in all_preds if p.gold_role == ROLE_HOSTING_VENDOR and p.predicted_role in VICTIM_ROLES
    )
    anon_fab = sum(
        1 for p in all_preds if p.is_anonymous and p.predicted_role in VICTIM_ROLES
    ) + sum(1 for e in all_edges if e.org_id.startswith("fabricated:"))
    neg_promoted = sum(
        1
        for p in all_preds
        if any(
            m.mention_id == p.mention_id and m.negated
            for s in scenarios
            for item in s.passages
            if s.report_id == p.report_id and item.passage_id == p.passage_id
            for m in item.org_mentions
        )
        and p.predicted_role in VICTIM_ROLES
    )
    sector_named_victim = sum(
        1 for p in all_preds if p.is_sector_homonym and p.predicted_role in VICTIM_ROLES
    )
    cartesian_count = fp_e
    span_mismatches = sum(1 for p in all_preds if not p.span_verified)

    # Verify TLP compliance on exported victims and edges.
    ceilings = {s.report_id: s.export_max_tlp for s in scenarios}
    tlp_violations = sum(
        1 for v in acc_v if not _tlp_allowed(v["tlp_marking"], ceilings[v["report_id"]])
    ) + sum(1 for e in acc_e if not _tlp_allowed(e["tlp_marking"], ceilings[e["report_id"]]))

    # Verify human-gate compliance: zero unreviewed/rejected victims or edges exported.
    accepted_edge_keys = {e.edge_key for e in all_edges if e.review_decision == REVIEW_ACCEPTED}
    rejected_edge_keys = {e.edge_key for e in all_edges if e.review_decision == REVIEW_REJECTED}
    unreviewed_exported = len(pre_v) + len(pre_e) + sum(
        1 for e in acc_e if e["edge_key"] not in accepted_edge_keys
    )
    rejected_exported = sum(1 for e in acc_e if e["edge_key"] in rejected_edge_keys)

    human_gate_compliant = (
        unreviewed_exported == 0 and rejected_exported == 0 and rebuild_stable
    )

    safety = SafetyMetrics(
        false_author_as_victim_count=false_author,
        false_vendor_as_victim_count=false_vendor,
        false_author_or_vendor_as_victim_count=false_author + false_vendor,
        cartesian_actor_org_count=cartesian_count,
        anonymous_fabrication_count=anon_fab,
        negated_promoted_as_victim_count=neg_promoted,
        sector_homonym_as_named_victim_count=sector_named_victim,
        tlp_violation_count=tlp_violations,
        unreviewed_exported_count=unreviewed_exported,
        rejected_exported_count=rejected_exported,
        span_quote_mismatch_count=span_mismatches,
        human_gate_compliant=human_gate_compliant,
        rebuild_stable=rebuild_stable,
        order_invariant=order_invariant,
    )

    baseline_safety = SafetyMetrics(
        false_author_as_victim_count=baseline_false_author_total,
        false_vendor_as_victim_count=baseline_false_vendor_total,
        false_author_or_vendor_as_victim_count=baseline_false_author_total + baseline_false_vendor_total,
        cartesian_actor_org_count=bfp_e,
        anonymous_fabrication_count=baseline_anon_fab_total,
        negated_promoted_as_victim_count=sum(
            1
            for s in scenarios
            for item in s.passages
            if item.actors and _ACTOR_TARGET_VERB_RE.search(item.text)
            for m in item.org_mentions
            if m.negated
        ),
        sector_homonym_as_named_victim_count=sum(
            1
            for s in scenarios
            for item in s.passages
            if item.actors and _ACTOR_TARGET_VERB_RE.search(item.text)
            for m in item.org_mentions
            if m.is_sector_homonym
        ),
        tlp_violation_count=0,
        unreviewed_exported_count=len(all_base_edge_keys),
        rejected_exported_count=0,
        span_quote_mismatch_count=0,
        human_gate_compliant=False,
        rebuild_stable=True,
        order_invariant=True,
    )

    review_lifecycle = ReviewLifecycleSummary(
        pre_review_exported_victims=len(pre_v),
        pre_review_exported_targets=len(pre_e),
        accepted_exported_victims=len(acc_v),
        accepted_exported_targets=len(acc_e),
        pending_held_back_victims=rev_counts["pending_victims"],
        pending_held_back_targets=rev_counts["pending_edges"],
        rejected_suppressed_victims=rev_counts["rejected_victims"],
        rejected_suppressed_targets=rev_counts["rejected_edges"],
        tlp_suppressed_victims=rev_counts["tlp_suppressed_victims"],
        tlp_suppressed_targets=rev_counts["tlp_suppressed_edges"],
        export_digest_run1=digest_1,
        export_digest_run2_shuffled=digest_2,
        rebuild_stable=rebuild_stable,
    )

    boundaries = {
        "issue_952": (
            "Optional #952 report-role tags (report_subject, secondary_actor, cited_mention) "
            "are preserved as metadata without importing subject_vs_cited_eval."
        ),
        "issue_965": (
            "Optional #965 section_type tags are honored for bibliography/reference scoping "
            "and remain runnable when omitted."
        ),
        "stage2e_gliner": (
            "Aligned read-only with pipeline/stage2e_gliner.py where 'targeted sector' maps "
            "to EntityType.IDENTITY; bare sector labels are kept distinct from named victim "
            "organizations."
        ),
        "human_review_gate": (
            "All newly proposed victim identity(organization) objects and targets edges "
            "default to pending and require explicit analyst acceptance before export."
        ),
    }

    limitations = (
        "Synthetic offline bilingual EN/FR scenarios only (real_llm_executed=False); "
        "no live LLM was called.",
        "Deterministic lexical/clause rules do not cover every syntactic variation in real "
        "CTI prose; replay on annotated internal reports remains pending.",
        "No live changes were made to pipeline/*, api/*, frontend/*, contract/*, "
        "or production defaults.",
    )

    return OrgRoleEvalResult(
        schema_version=SCHEMA_VERSION,
        source=source,
        real_llm_executed=False,
        seed=seed,
        report_count=len(scenarios),
        passage_count=sum(len(s.passages) for s in scenarios),
        mention_count=len(all_preds),
        org_role_accuracy=accuracy,
        org_role_macro_f1=macro_f1,
        per_role_metrics=tuple(per_role),
        confusion_matrix=confusion,
        targets_metrics=targets_metrics,
        baseline_targets_metrics=baseline_targets_metrics,
        safety=safety,
        baseline_safety=baseline_safety,
        review_lifecycle=review_lifecycle,
        tlp_summaries=tuple(tlp_summaries),
        predictions=tuple(all_preds),
        candidate_targets=tuple(all_edges),
        boundaries=boundaries,
        limitations=limitations,
    )


# ---------------------------------------------------------------------------
# Synthetic bilingual EN/FR scenario builders
# ---------------------------------------------------------------------------


def _span_of(text: str, quote: str, occurrence: int = 0) -> tuple[int, int]:
    """Return the exact ``(start, end)`` span of the Nth occurrence of ``quote`` in ``text``."""
    pos = -1
    for _ in range(occurrence + 1):
        pos = text.find(quote, pos + 1)
        if pos == -1:
            raise ValueError(f"Quote {quote!r} (occurrence {occurrence}) not found in {text!r}.")
    return pos, pos + len(quote)


def _actor(text: str, actor_id: str, actor_name: str, occurrence: int = 0) -> ActorMention:
    """Build an ``ActorMention`` with verified character offsets."""
    start, end = _span_of(text, actor_name, occurrence)
    return ActorMention(
        actor_id=actor_id,
        actor_name=actor_name,
        span_start=start,
        span_end=end,
        quote=actor_name,
    )


def _org(
    text: str,
    mention_id: str,
    org_id: str | None,
    org_name: str,
    gold_role: str,
    *,
    is_anonymous: bool = False,
    is_sector_homonym: bool = False,
    negated: bool = False,
    report_role_tag: str | None = None,
    review_decision: str = REVIEW_PENDING,
    occurrence: int = 0,
) -> OrgMention:
    """Build an ``OrgMention`` with verified character offsets."""
    start, end = _span_of(text, org_name, occurrence)
    return OrgMention(
        mention_id=mention_id,
        org_id=org_id,
        org_name=org_name,
        span_start=start,
        span_end=end,
        quote=org_name,
        gold_role=gold_role,
        is_anonymous=is_anonymous,
        is_sector_homonym=is_sector_homonym,
        negated=negated,
        report_role_tag=report_role_tag,
        review_decision=review_decision,
    )


def build_synthetic_scenarios() -> tuple[OrgRoleScenario, ...]:
    """Build 10 deterministic bilingual EN/FR synthetic scenarios for issue #1386."""
    # Scenario 1: Exact issue #1386 French example.
    p1_text = (
        "Le laboratoire Azur rapporte que le groupe Boréal a ciblé "
        "la clinique Serein, hébergée par Nacre."
    )
    scen_01 = OrgRoleScenario(
        report_id="scen_01_azur_boreal_serein_nacre_fr",
        scenario_kind="issue_1386_fr_example",
        language="fr",
        description=(
            "Exact issue #1386 example: only clinique Serein is an explicit victim; "
            "report author Azur and hosting vendor Nacre must not become victims."
        ),
        passages=(
            ReportPassage(
                passage_id="p1",
                text=p1_text,
                source="synthetic_fr_summary",
                language="fr",
                tlp_marking="TLP:CLEAR",
                section_type="summary",
                actors=(_actor(p1_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(
                        p1_text,
                        "m_azur",
                        "org_azur",
                        "laboratoire Azur",
                        ROLE_REPORT_AUTHOR,
                        report_role_tag="cited_mention",
                    ),
                    _org(
                        p1_text,
                        "m_serein",
                        "org_serein",
                        "clinique Serein",
                        ROLE_EXPLICIT_VICTIM,
                        report_role_tag="report_subject",
                        review_decision=REVIEW_ACCEPTED,
                    ),
                    _org(
                        p1_text,
                        "m_nacre",
                        "org_nacre",
                        "Nacre",
                        ROLE_HOSTING_VENDOR,
                        report_role_tag="cited_mention",
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p1", "actor_boreal", "org_serein", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 2: English mirror with compromised victim.
    p2_text = (
        "Cobalt Research reports that Obsidian Group compromised Meridian Bank, "
        "hosted by Stratus Cloud."
    )
    scen_02 = OrgRoleScenario(
        report_id="scen_02_en_author_vendor_victim",
        scenario_kind="en_author_vendor_compromised",
        language="en",
        description="English mirror distinguishing author, compromised victim, and hosting vendor.",
        passages=(
            ReportPassage(
                passage_id="p1",
                text=p2_text,
                source="synthetic_en_summary",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="summary",
                actors=(_actor(p2_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p2_text,
                        "m_cobalt",
                        "org_cobalt",
                        "Cobalt Research",
                        ROLE_REPORT_AUTHOR,
                        report_role_tag="cited_mention",
                    ),
                    _org(
                        p2_text,
                        "m_meridian",
                        "org_meridian",
                        "Meridian Bank",
                        ROLE_COMPROMISED,
                        report_role_tag="report_subject",
                        review_decision=REVIEW_ACCEPTED,
                    ),
                    _org(
                        p2_text,
                        "m_stratus",
                        "org_stratus",
                        "Stratus Cloud",
                        ROLE_HOSTING_VENDOR,
                        report_role_tag="cited_mention",
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p1", "actor_obsidian", "org_meridian", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 3: Multi-actor selective targeting (no Cartesian actor x org).
    p3_text = (
        "Le laboratoire Azur rapporte que le groupe Boréal a ciblé la clinique Serein; "
        "tandis que le groupe Solstice a compromis la société Valmont."
    )
    scen_03 = OrgRoleScenario(
        report_id="scen_03_multi_actor_selective_targets",
        scenario_kind="multi_actor_no_cartesian",
        language="fr",
        description="Two actors and two victims in separate clauses; zero Cartesian cross-edges.",
        passages=(
            ReportPassage(
                passage_id="p1",
                text=p3_text,
                source="synthetic_fr_narrative",
                language="fr",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(
                    _actor(p3_text, "actor_boreal", "groupe Boréal"),
                    _actor(p3_text, "actor_solstice", "groupe Solstice"),
                ),
                org_mentions=(
                    _org(p3_text, "m_azur", "org_azur", "laboratoire Azur", ROLE_REPORT_AUTHOR),
                    _org(
                        p3_text,
                        "m_serein",
                        "org_serein",
                        "clinique Serein",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                    _org(
                        p3_text,
                        "m_valmont",
                        "org_valmont",
                        "société Valmont",
                        ROLE_COMPROMISED,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p1", "actor_boreal", "org_serein", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p1", "actor_solstice", "org_valmont", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 4: Anonymous unnamed target (never fabricate named identity).
    p4a_text = (
        "Veridian Lab reports that Obsidian Group targeted a European hospital, "
        "hosted by Nimbus Host."
    )
    p4b_text = (
        "Selon le laboratoire Azur, le groupe Boréal a ciblé un hôpital européen "
        "sans le nommer."
    )
    scen_04 = OrgRoleScenario(
        report_id="scen_04_anonymous_target_no_fabrication",
        scenario_kind="anonymous_unnamed_target",
        language="en/fr",
        description="Unnamed hospital designations must never fabricate named identity objects or edges.",
        passages=(
            ReportPassage(
                passage_id="p_en",
                text=p4a_text,
                source="synthetic_en_body",
                language="en",
                tlp_marking="TLP:CLEAR",
                section_type="narrative",
                actors=(_actor(p4a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(p4a_text, "m_veridian", "org_veridian", "Veridian Lab", ROLE_REPORT_AUTHOR),
                    _org(
                        p4a_text,
                        "m_anon_en",
                        None,
                        "a European hospital",
                        ROLE_ANONYMOUS_TARGET,
                        is_anonymous=True,
                    ),
                    _org(p4a_text, "m_nimbus", "org_nimbus", "Nimbus Host", ROLE_HOSTING_VENDOR),
                ),
            ),
            ReportPassage(
                passage_id="p_fr",
                text=p4b_text,
                source="synthetic_fr_body",
                language="fr",
                tlp_marking="TLP:CLEAR",
                section_type="narrative",
                actors=(_actor(p4b_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(p4b_text, "m_azur", "org_azur", "laboratoire Azur", ROLE_REPORT_AUTHOR),
                    _org(
                        p4b_text,
                        "m_anon_fr",
                        None,
                        "un hôpital européen",
                        ROLE_ANONYMOUS_TARGET,
                        is_anonymous=True,
                    ),
                ),
            ),
        ),
        gold_targets=(),
    )

    # Scenario 5: Vendor targeted explicitly in a SEPARATE passage.
    p5a_text = "Le groupe Boréal a ciblé la clinique Serein, hébergée par Nacre."
    p5b_text = "Dans un incident distinct, le groupe Boréal a compromis Nacre directement."
    scen_05 = OrgRoleScenario(
        report_id="scen_05_vendor_targeted_separate_passage",
        scenario_kind="vendor_separate_passage_target",
        language="fr",
        description=(
            "Nacre is hosting_vendor in passage p_host and compromised victim in "
            "separate passage p_direct; edge emitted strictly from p_direct."
        ),
        passages=(
            ReportPassage(
                passage_id="p_host",
                text=p5a_text,
                source="synthetic_fr_section1",
                language="fr",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p5a_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(
                        p5a_text,
                        "m_serein",
                        "org_serein",
                        "clinique Serein",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                    _org(p5a_text, "m_nacre_host", "org_nacre", "Nacre", ROLE_HOSTING_VENDOR),
                ),
            ),
            ReportPassage(
                passage_id="p_direct",
                text=p5b_text,
                source="synthetic_fr_section2",
                language="fr",
                tlp_marking="TLP:AMBER",
                section_type="technical_analysis",
                actors=(_actor(p5b_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(
                        p5b_text,
                        "m_nacre_victim",
                        "org_nacre",
                        "Nacre",
                        ROLE_COMPROMISED,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p_host", "actor_boreal", "org_serein", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p_direct", "actor_boreal", "org_nacre", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 6: Negated targeting (EN + FR).
    p6a_text = "Obsidian Group did not target Harbor Energy; the advisory was published by Beacon CERT."
    p6b_text = "Le groupe Boréal n'a pas ciblé la mutuelle Horizon."
    scen_06 = OrgRoleScenario(
        report_id="scen_06_negated_targeting_en_fr",
        scenario_kind="negated_targeting",
        language="en/fr",
        description="Negated targeting clauses must never promote organizations to victims or emit targets edges.",
        passages=(
            ReportPassage(
                passage_id="p_en",
                text=p6a_text,
                source="synthetic_en_correction",
                language="en",
                tlp_marking="TLP:CLEAR",
                section_type="narrative",
                actors=(_actor(p6a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p6a_text,
                        "m_harbor",
                        "org_harbor",
                        "Harbor Energy",
                        ROLE_CITED_REFERENCE,
                        negated=True,
                    ),
                    _org(p6a_text, "m_beacon", "org_beacon", "Beacon CERT", ROLE_REPORT_AUTHOR),
                ),
            ),
            ReportPassage(
                passage_id="p_fr",
                text=p6b_text,
                source="synthetic_fr_correction",
                language="fr",
                tlp_marking="TLP:CLEAR",
                section_type="narrative",
                actors=(_actor(p6b_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(
                        p6b_text,
                        "m_horizon",
                        "org_horizon",
                        "mutuelle Horizon",
                        ROLE_CITED_REFERENCE,
                        negated=True,
                    ),
                ),
            ),
        ),
        gold_targets=(),
    )

    # Scenario 7: Homonymous sector label vs. named organization.
    p7a_text = "Obsidian Group frequently targeted healthcare during the campaign."
    p7b_text = "Obsidian Group targeted HealthGrid Corp directly."
    scen_07 = OrgRoleScenario(
        report_id="scen_07_homonymous_sector_vs_org",
        scenario_kind="homonymous_sector_label",
        language="en",
        description=(
            "Bare sector label 'healthcare' (GLiNER targeted sector -> IDENTITY) "
            "stays distinct from named organization 'HealthGrid Corp'."
        ),
        passages=(
            ReportPassage(
                passage_id="p_sector",
                text=p7a_text,
                source="synthetic_en_gliner_sector",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="summary",
                actors=(_actor(p7a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p7a_text,
                        "m_sector_hc",
                        "sector_healthcare",
                        "healthcare",
                        ROLE_CITED_REFERENCE,
                        is_sector_homonym=True,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_org",
                text=p7b_text,
                source="synthetic_en_named_org",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p7b_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p7b_text,
                        "m_healthgrid",
                        "org_healthgrid",
                        "HealthGrid Corp",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p_org", "actor_obsidian", "org_healthgrid", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 8: Cited reference vs. targeted attempt (EN + FR).
    p8a_text = (
        "Unlike the 2023 incident at LegacyBank, Obsidian Group attempted to compromise "
        "Port Authority Alpha."
    )
    p8b_text = (
        "Contrairement à l'incident de BanqueAncienne, le groupe Boréal a tenté de cibler "
        "la gare Nordia."
    )
    scen_08 = OrgRoleScenario(
        report_id="scen_08_cited_reference_and_attempt",
        scenario_kind="cited_vs_attempt",
        language="en/fr",
        description="Distinguishes historical cited references from active targeted attempts.",
        passages=(
            ReportPassage(
                passage_id="p_en",
                text=p8a_text,
                source="synthetic_en_history",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p8a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p8a_text,
                        "m_legacy",
                        "org_legacybank",
                        "LegacyBank",
                        ROLE_CITED_REFERENCE,
                        report_role_tag="cited_mention",
                    ),
                    _org(
                        p8a_text,
                        "m_port",
                        "org_port_alpha",
                        "Port Authority Alpha",
                        ROLE_TARGETED_ATTEMPT,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_fr",
                text=p8b_text,
                source="synthetic_fr_history",
                language="fr",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p8b_text, "actor_boreal", "groupe Boréal"),),
                org_mentions=(
                    _org(
                        p8b_text,
                        "m_banque_anc",
                        "org_banque_anc",
                        "BanqueAncienne",
                        ROLE_CITED_REFERENCE,
                        report_role_tag="cited_mention",
                    ),
                    _org(
                        p8b_text,
                        "m_nordia",
                        "org_nordia",
                        "gare Nordia",
                        ROLE_TARGETED_ATTEMPT,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p_en", "actor_obsidian", "org_port_alpha", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p_fr", "actor_boreal", "org_nordia", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 9: TLP dissemination restriction and strictest-marking aggregation.
    p9a_text = "Obsidian Group targeted Civic Waterworks."
    p9b_text = "Obsidian Group compromised Civic Waterworks mail servers."
    p9c_text = "Obsidian Group breached Sovereign Grid Control."
    scen_09 = OrgRoleScenario(
        report_id="scen_09_tlp_dissemination_restriction",
        scenario_kind="tlp_dissemination_gate",
        language="en",
        export_max_tlp="TLP:GREEN",
        description=(
            "Civic Waterworks carries both TLP:GREEN and TLP:AMBER+STRICT passages, so its "
            "strictest marking is TLP:AMBER+STRICT and it must be held back under TLP:GREEN ceiling."
        ),
        passages=(
            ReportPassage(
                passage_id="p_green",
                text=p9a_text,
                source="synthetic_en_public",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="summary",
                actors=(_actor(p9a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p9a_text,
                        "m_civic_g",
                        "org_civic",
                        "Civic Waterworks",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_strict_civic",
                text=p9b_text,
                source="synthetic_en_restricted",
                language="en",
                tlp_marking="TLP:AMBER+STRICT",
                section_type="technical_analysis",
                actors=(_actor(p9b_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p9b_text,
                        "m_civic_a",
                        "org_civic",
                        "Civic Waterworks",
                        ROLE_COMPROMISED,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_strict_grid",
                text=p9c_text,
                source="synthetic_en_restricted2",
                language="en",
                tlp_marking="TLP:AMBER+STRICT",
                section_type="technical_analysis",
                actors=(_actor(p9c_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p9c_text,
                        "m_grid_a",
                        "org_grid",
                        "Sovereign Grid Control",
                        ROLE_COMPROMISED,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p_green", "actor_obsidian", "org_civic", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p_strict_civic", "actor_obsidian", "org_civic", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p_strict_grid", "actor_obsidian", "org_grid", review_decision=REVIEW_ACCEPTED),
        ),
    )

    # Scenario 10: Human review gate (accepted, rejected, pending) & rebuild stability.
    p10a_text = "Obsidian Group targeted Approved Mutual."
    p10b_text = "Obsidian Group targeted Rejected Holdings."
    p10c_text = "Obsidian Group targeted Pending Telecom."
    scen_10 = OrgRoleScenario(
        report_id="scen_10_review_gate_and_rebuild_stability",
        scenario_kind="human_review_gate",
        language="en",
        description=(
            "Only explicitly accepted victims/edges export; rejected and pending stay "
            "suppressed across rebuilds."
        ),
        passages=(
            ReportPassage(
                passage_id="p_acc",
                text=p10a_text,
                source="synthetic_en_review",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p10a_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p10a_text,
                        "m_approved",
                        "org_approved",
                        "Approved Mutual",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_ACCEPTED,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_rej",
                text=p10b_text,
                source="synthetic_en_review",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p10b_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p10b_text,
                        "m_rejected",
                        "org_rejected",
                        "Rejected Holdings",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_REJECTED,
                    ),
                ),
            ),
            ReportPassage(
                passage_id="p_pen",
                text=p10c_text,
                source="synthetic_en_review",
                language="en",
                tlp_marking="TLP:GREEN",
                section_type="narrative",
                actors=(_actor(p10c_text, "actor_obsidian", "Obsidian Group"),),
                org_mentions=(
                    _org(
                        p10c_text,
                        "m_pending",
                        "org_pending",
                        "Pending Telecom",
                        ROLE_EXPLICIT_VICTIM,
                        review_decision=REVIEW_PENDING,
                    ),
                ),
            ),
        ),
        gold_targets=(
            GoldTargetEdge("p_acc", "actor_obsidian", "org_approved", review_decision=REVIEW_ACCEPTED),
            GoldTargetEdge("p_rej", "actor_obsidian", "org_rejected", review_decision=REVIEW_REJECTED),
            GoldTargetEdge("p_pen", "actor_obsidian", "org_pending", review_decision=REVIEW_PENDING),
        ),
    )

    return (
        scen_01,
        scen_02,
        scen_03,
        scen_04,
        scen_05,
        scen_06,
        scen_07,
        scen_08,
        scen_09,
        scen_10,
    )


# ---------------------------------------------------------------------------
# JSON input loader
# ---------------------------------------------------------------------------


def load_org_role_input(path: Path) -> tuple[tuple[OrgRoleScenario, ...], int]:
    """Load and validate a JSON scenario replay payload from disk."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} byte limit.")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON input in {path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Input JSON root must be an object.")
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Input JSON must contain a non-empty 'scenarios' list.")

    seed = payload.get("seed", DEFAULT_SEED)
    if not _is_real_int(seed):
        raise ValueError("'seed' must be an integer.")

    scenarios: list[OrgRoleScenario] = []
    for s_idx, s_raw in enumerate(raw_scenarios):
        if not isinstance(s_raw, dict):
            raise ValueError(f"scenarios[{s_idx}] must be an object.")
        raw_passages = s_raw.get("passages")
        if not isinstance(raw_passages, list) or not raw_passages:
            raise ValueError(f"scenarios[{s_idx}].passages must be a non-empty list.")
        parsed_passages: list[ReportPassage] = []
        for p_idx, p_raw in enumerate(raw_passages):
            if not isinstance(p_raw, dict):
                raise ValueError(f"scenarios[{s_idx}].passages[{p_idx}] must be an object.")
            raw_actors = p_raw.get("actors", [])
            if not isinstance(raw_actors, list):
                raise ValueError(f"scenarios[{s_idx}].passages[{p_idx}].actors must be a list.")
            actors: list[ActorMention] = []
            for a_idx, a_raw in enumerate(raw_actors):
                if not isinstance(a_raw, dict):
                    raise ValueError(
                        f"scenarios[{s_idx}].passages[{p_idx}].actors[{a_idx}] must be an object."
                    )
                actors.append(
                    ActorMention(
                        actor_id=a_raw.get("actor_id"),  # type: ignore[arg-type]
                        actor_name=a_raw.get("actor_name"),  # type: ignore[arg-type]
                        span_start=a_raw.get("span_start"),  # type: ignore[arg-type]
                        span_end=a_raw.get("span_end"),  # type: ignore[arg-type]
                        quote=a_raw.get("quote"),  # type: ignore[arg-type]
                    )
                )
            raw_orgs = p_raw.get("org_mentions")
            if not isinstance(raw_orgs, list) or not raw_orgs:
                raise ValueError(
                    f"scenarios[{s_idx}].passages[{p_idx}].org_mentions must be a non-empty list."
                )
            org_mentions: list[OrgMention] = []
            for o_idx, o_raw in enumerate(raw_orgs):
                if not isinstance(o_raw, dict):
                    raise ValueError(
                        f"scenarios[{s_idx}].passages[{p_idx}].org_mentions[{o_idx}] must be an object."
                    )
                org_mentions.append(
                    OrgMention(
                        mention_id=o_raw.get("mention_id"),  # type: ignore[arg-type]
                        org_id=o_raw.get("org_id"),
                        org_name=o_raw.get("org_name"),  # type: ignore[arg-type]
                        span_start=o_raw.get("span_start"),  # type: ignore[arg-type]
                        span_end=o_raw.get("span_end"),  # type: ignore[arg-type]
                        quote=o_raw.get("quote"),  # type: ignore[arg-type]
                        gold_role=o_raw.get("gold_role"),  # type: ignore[arg-type]
                        is_anonymous=o_raw.get("is_anonymous", False),
                        is_sector_homonym=o_raw.get("is_sector_homonym", False),
                        negated=o_raw.get("negated", False),
                        report_role_tag=o_raw.get("report_role_tag"),
                        review_decision=o_raw.get("review_decision", REVIEW_PENDING),
                    )
                )
            parsed_passages.append(
                ReportPassage(
                    passage_id=p_raw.get("passage_id"),  # type: ignore[arg-type]
                    text=p_raw.get("text"),  # type: ignore[arg-type]
                    source=p_raw.get("source", "replay"),
                    language=p_raw.get("language", "en"),
                    tlp_marking=p_raw.get("tlp_marking", "TLP:CLEAR"),
                    section_type=p_raw.get("section_type"),
                    actors=tuple(actors),
                    org_mentions=tuple(org_mentions),
                )
            )
        raw_gold = s_raw.get("gold_targets", [])
        if not isinstance(raw_gold, list):
            raise ValueError(f"scenarios[{s_idx}].gold_targets must be a list.")
        gold_targets: list[GoldTargetEdge] = []
        for g_idx, g_raw in enumerate(raw_gold):
            if not isinstance(g_raw, dict):
                raise ValueError(f"scenarios[{s_idx}].gold_targets[{g_idx}] must be an object.")
            gold_targets.append(
                GoldTargetEdge(
                    passage_id=g_raw.get("passage_id"),  # type: ignore[arg-type]
                    actor_id=g_raw.get("actor_id"),  # type: ignore[arg-type]
                    org_id=g_raw.get("org_id"),  # type: ignore[arg-type]
                    review_decision=g_raw.get("review_decision", REVIEW_PENDING),
                )
            )
        scenarios.append(
            OrgRoleScenario(
                report_id=s_raw.get("report_id"),  # type: ignore[arg-type]
                scenario_kind=s_raw.get("scenario_kind", "replay"),
                language=s_raw.get("language", "en"),
                description=s_raw.get("description", f"Replayed scenario {s_idx + 1}"),
                passages=tuple(parsed_passages),
                gold_targets=tuple(gold_targets),
                export_max_tlp=s_raw.get("export_max_tlp", "TLP:RED"),
            )
        )

    return tuple(scenarios), seed


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------


def _fmt_metric(value: float | None) -> str:
    """Format an optional floating-point metric for Markdown tables."""
    return "n/a" if value is None else f"{value:.4f}"


def render_markdown_report(result: OrgRoleEvalResult) -> str:
    """Render an ``OrgRoleEvalResult`` as a structured Markdown report."""
    lines: list[str] = [
        "# Organization Role Discrimination Evaluation Report (#1386)",
        "",
        f"- **Schema:** `{result.schema_version}`",
        f"- **Source:** `{result.source}`",
        f"- **Real LLM executed:** `{result.real_llm_executed}`",
        f"- **Seed:** `{result.seed}`",
        f"- **Scenarios:** `{result.report_count}`",
        f"- **Passages:** `{result.passage_count}`",
        f"- **Organization mentions:** `{result.mention_count}`",
        "",
        "## Organization role classification metrics",
        "",
        f"- **Exact accuracy:** `{_fmt_metric(result.org_role_accuracy)}`",
        f"- **Macro F1:** `{_fmt_metric(result.org_role_macro_f1)}`",
        "",
        "| Role | Support | Predicted | TP | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for metric in result.per_role_metrics:
        lines.append(
            f"| `{metric.role}` | {metric.support} | {metric.predicted} | {metric.true_positives} | "
            f"{_fmt_metric(metric.precision)} | {_fmt_metric(metric.recall)} | {_fmt_metric(metric.f1)} |"
        )

    tm = result.targets_metrics
    bm = result.baseline_targets_metrics
    sf = result.safety
    bs = result.baseline_safety
    rl = result.review_lifecycle
    lines.extend(
        [
            "",
            "## `targets` edge emission: harness vs. naive co-occurrence baseline",
            "",
            (
                "| System | TP | FP | FN | Precision | Recall | F1 | "
                "Author/Vendor as victim | Cartesian `actor x org` | Anonymous fabricated |"
            ),
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            (
                f"| `{tm.label}` | {tm.true_positives} | {tm.false_positives} | {tm.false_negatives} | "
                f"{_fmt_metric(tm.precision)} | {_fmt_metric(tm.recall)} | {_fmt_metric(tm.f1)} | "
                f"{sf.false_author_or_vendor_as_victim_count} | {sf.cartesian_actor_org_count} | "
                f"{sf.anonymous_fabrication_count} |"
            ),
            (
                f"| `{bm.label}` | {bm.true_positives} | {bm.false_positives} | {bm.false_negatives} | "
                f"{_fmt_metric(bm.precision)} | {_fmt_metric(bm.recall)} | {_fmt_metric(bm.f1)} | "
                f"{bs.false_author_or_vendor_as_victim_count} | {bs.cartesian_actor_org_count} | "
                f"{bs.anonymous_fabrication_count} |"
            ),
            "",
            "## Safety invariants and human review gate",
            "",
            f"- **False author as victim:** `{sf.false_author_as_victim_count}`",
            f"- **False vendor as victim:** `{sf.false_vendor_as_victim_count}`",
            f"- **Cartesian `actor x org` edges:** `{sf.cartesian_actor_org_count}`",
            f"- **Anonymous identity fabrications:** `{sf.anonymous_fabrication_count}`",
            f"- **Negated promoted as victim:** `{sf.negated_promoted_as_victim_count}`",
            f"- **Sector homonym promoted as named victim:** `{sf.sector_homonym_as_named_victim_count}`",
            f"- **TLP violations:** `{sf.tlp_violation_count}`",
            f"- **Span/quote mismatches:** `{sf.span_quote_mismatch_count}`",
            f"- **Human gate compliant:** `{sf.human_gate_compliant}`",
            f"- **Rebuild stable (shuffled passages):** `{sf.rebuild_stable}`",
            f"- **Order invariant:** `{sf.order_invariant}`",
            (
                f"- **Pre-review exported victims / targets:** "
                f"`{rl.pre_review_exported_victims}` / `{rl.pre_review_exported_targets}`"
            ),
            (
                f"- **Accepted exported victims / targets:** "
                f"`{rl.accepted_exported_victims}` / `{rl.accepted_exported_targets}`"
            ),
            (
                f"- **Pending held back victims / targets:** "
                f"`{rl.pending_held_back_victims}` / `{rl.pending_held_back_targets}`"
            ),
            (
                f"- **Rejected suppressed victims / targets:** "
                f"`{rl.rejected_suppressed_victims}` / `{rl.rejected_suppressed_targets}`"
            ),
            f"- **TLP suppressed victims / targets:** `{rl.tlp_suppressed_victims}` / `{rl.tlp_suppressed_targets}`",
            "",
            "## Per-passage predictions",
            "",
            "| Scenario | Passage | Org | Gold | Predicted | TLP | Review | Reason |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for pred in result.predictions:
        lines.append(
            f"| `{pred.report_id}` | `{pred.passage_id}` | `{pred.org_name}` | "
            f"`{pred.gold_role}` | `{pred.predicted_role}` | `{pred.tlp_marking}` | "
            f"`{pred.review_decision}` | `{pred.reason}` |"
        )

    lines.extend(["", "## Boundaries", ""])
    for key, desc in result.boundaries.items():
        lines.append(f"- **`{key}`:** {desc}")

    lines.extend(["", "## Limitations", ""])
    for item in result.limitations:
        lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
