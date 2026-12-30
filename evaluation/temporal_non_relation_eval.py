# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for non-relation temporal assertions (#957).

Pure-stdlib, deterministic evaluator covering temporal expressions outside
SRO relationships (which are already governed by ADR-0063 and
``pipeline/temporal.py``):

* **Object-level bounds** (``first_seen`` / ``last_seen``) on domain objects
  (``malware``, ``campaign``, ``intrusion-set``, ``infrastructure``,
  ``threat-actor``), with verbatim quote, character span, precision, and
  relative-expression resolution anchored strictly to a publication-grade
  document date.
* **Report-stated sightings** guarded against ADR-0061 regressions: only
  explicitly observed, non-negated sightings with grounded evidence qualify.
  Implied mentions and processing-time timestamps (the old ``ObservedData``
  anti-pattern) are rejected.
* **Vulnerability dates** (``disclosure_date``, ``patch_date``,
  ``exploited_in_wild_date``) explicitly bound to their CVE or advisory.
* **Strict precision preservation (ADR-0063).**  Values are stored in EDTF
  (ISO 8601-2) and never padded: ``"2019"`` stays year-precision,
  ``"March 2023"`` / ``"mars 2023"`` stays month-precision.  Under
  ``faithful`` export mode, only verified offset-aware instants reach native
  STIX timestamp fields.
* **End-to-end 3-dimension scoring** beyond ``evaluation/annoctr_time.py``:
  every assertion is scored on (1) normalized date value and precision,
  (2) temporal role attribution, and (3) assertion/object binding.
* **Pure stdlib & offline.**  Zero network calls, zero LLM calls
  (``real_llm_executed=False``), and no custom top-level ``*Error`` or
  ``*Exception`` classes (validation failures raise stdlib ``ValueError``).
"""
from __future__ import annotations

import ast
import json
import random
import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "ctiparsor-temporal-non-relation-eval/1"
EVALUATOR_VERSION = "temporal_non_relation_eval/1.0"
DEFAULT_SYNTHETIC_DATASET_VERSION = "synthetic-temporal-non-relations-v1"
DEFAULT_SEED = 957
EVALUATION_SOURCE_SYNTHETIC = "synthetic_offline_fixture"
EVALUATION_SOURCE_ARCHIVE = "archived_input"

MAX_INPUT_BYTES = 20 * 1024 * 1024

EXPORT_MODES: tuple[str, ...] = ("faithful", "day")
DEFAULT_EXPORT_MODE = "faithful"

DOMAIN_OBJECT_TYPES: tuple[str, ...] = (
    "malware",
    "campaign",
    "intrusion-set",
    "infrastructure",
    "threat-actor",
)
SIGHTING_OBJECT_TYPES: tuple[str, ...] = (
    "indicator",
    "malware",
    "threat-actor",
    "intrusion-set",
    "infrastructure",
    "campaign",
    "tool",
)
ALL_OBJECT_TYPES: tuple[str, ...] = tuple(
    dict.fromkeys((*DOMAIN_OBJECT_TYPES, *SIGHTING_OBJECT_TYPES, "vulnerability", "report"))
)

PRECISIONS: tuple[str, ...] = ("year", "half", "quarter", "month", "day", "instant")
PRECISION_RANK: dict[str, int] = {
    "year": 0,
    "half": 1,
    "quarter": 2,
    "month": 3,
    "day": 4,
    "instant": 5,
}

OBJECT_BOUND_ROLES: tuple[str, ...] = ("first_seen", "last_seen")
VULNERABILITY_ROLES: tuple[str, ...] = (
    "disclosure_date",
    "patch_date",
    "exploited_in_wild_date",
)
SIGHTING_ROLE = "sighting_observed"
PUBLICATION_ROLE = "publication_date"
WINDOW_ROLES: tuple[str, ...] = ("within", "observed")
ALL_ROLES: tuple[str, ...] = (
    *OBJECT_BOUND_ROLES,
    SIGHTING_ROLE,
    *VULNERABILITY_ROLES,
    PUBLICATION_ROLE,
    *WINDOW_ROLES,
)

ANCHOR_SOURCES: tuple[str, ...] = (
    "publication_meta",
    "text_header",
    "analyst",
    "file_metadata",
)
WEAK_ANCHOR_SOURCES: frozenset[str] = frozenset({"file_metadata"})

STATUSES: tuple[str, ...] = ("verified", "ambiguous", "unresolved", "conflict", "rejected")

SIGHTING_REPORT_STATED = "report_stated"
SIGHTING_REJECTED_IMPLIED = "rejected_implied"
SIGHTING_REJECTED_PROCESSING_TIME = "rejected_processing_time"
SIGHTING_REJECTED_NEGATED = "rejected_negated"
SIGHTING_REJECTED_UNGROUNDED = "rejected_ungrounded"
SIGHTING_STATUSES: tuple[str, ...] = (
    SIGHTING_REPORT_STATED,
    SIGHTING_REJECTED_IMPLIED,
    SIGHTING_REJECTED_PROCESSING_TIME,
    SIGHTING_REJECTED_NEGATED,
    SIGHTING_REJECTED_UNGROUNDED,
)

ANOMALY_INVERTED_FIRST_LAST = "inverted_first_last"
ANOMALY_PUBDATE_CONFUSION = "publication_date_as_first_seen"
ANOMALY_PATCH_PRECEDES_DISCLOSURE = "patch_precedes_disclosure"

ORIGIN_LLM = "llm"
ORIGIN_RULE = "rule"
ORIGIN_ANALYST = "analyst"
ORIGIN_PROCESSING_TIME = "processing_time"
ORIGIN_OBSERVED_DATA_WRAPPER = "observed_data_wrapper"
ORIGIN_REPORT_HEADER = "report_header"

# ── Typography folding & quote location (mirrors pipeline/temporal.py) ────────

_ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad")
_DASHES = frozenset("\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d")
_QUOTES: dict[str, str] = {
    "\u2018": "'",
    "\u2019": "'",
    "\u201a": "'",
    "\u201b": "'",
    "\u2032": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u201e": '"',
    "\u00ab": '"',
    "\u00bb": '"',
}

_MONTHS: dict[str, int] = {
    "january": 1, "jan": 1, "janvier": 1, "janv": 1,
    "february": 2, "feb": 2, "février": 2, "fevrier": 2, "févr": 2, "fevr": 2, "fév": 2,
    "march": 3, "mar": 3, "mars": 3,
    "april": 4, "apr": 4, "avril": 4, "avr": 4,
    "may": 5, "mai": 5,
    "june": 6, "jun": 6, "juin": 6,
    "july": 7, "jul": 7, "juillet": 7, "juil": 7,
    "august": 8, "aug": 8, "août": 8, "aout": 8,
    "september": 9, "sep": 9, "sept": 9, "septembre": 9,
    "october": 10, "oct": 10, "octobre": 10,
    "november": 11, "nov": 11, "novembre": 11,
    "december": 12, "dec": 12, "décembre": 12, "decembre": 12, "déc": 12,
}

_WEEKDAYS: frozenset[str] = frozenset(
    {
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        "mon", "tue", "tues", "wed", "thu", "thur", "thurs", "fri", "sat", "sun",
        "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche",
    }
)

_NUMBER_WORDS: dict[str, int] = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "sept": 7,
    "huit": 8, "neuf": 9, "dix": 10, "onze": 11, "douze": 12,
}

_ORDINALS: dict[str, int] = {
    "first": 1, "1st": 1, "second": 2, "2nd": 2, "third": 3, "3rd": 3,
    "fourth": 4, "4th": 4, "premier": 1, "1er": 1, "deuxième": 2, "deuxieme": 2,
    "troisième": 3, "troisieme": 3, "quatrième": 4, "quatrieme": 4,
}

_FR_UNITS: dict[str, str] = {
    "jour": "day", "jours": "day",
    "semaine": "week", "semaines": "week",
    "mois": "month",
    "an": "year", "ans": "year",
    "année": "year", "années": "year", "annee": "year", "annees": "year",
}

_LEADING_PHRASES: tuple[tuple[str, str], ...] = tuple(
    sorted(
        [
            ("first publicly disclosed on", "none"),
            ("publicly disclosed on", "none"),
            ("first observed in", "none"),
            ("first observed on", "none"),
            ("first seen in", "none"),
            ("first seen on", "none"),
            ("first seen", "none"),
            ("last observed in", "none"),
            ("last observed on", "none"),
            ("last seen in", "none"),
            ("last seen on", "none"),
            ("last seen", "none"),
            ("active since", "none"),
            ("exploited in the wild since", "none"),
            ("disclosed on", "none"),
            ("patched on", "none"),
            ("published on", "none"),
            ("published", "none"),
            ("no later than", "by"),
            ("prior to", "before"),
            ("as early as", "none"),
            ("as of", "none"),
            ("at the beginning of", "early"),
            ("at the start of", "early"),
            ("beginning of", "early"),
            ("start of", "early"),
            ("at the end of", "late"),
            ("end of", "late"),
            ("middle of", "mid"),
            ("starting in", "none"),
            ("starting from", "none"),
            ("starting", "none"),
            ("beginning in", "none"),
            ("since", "none"),
            ("from", "none"),
            ("during", "none"),
            ("in", "none"),
            ("on", "none"),
            ("at", "none"),
            ("of", "none"),
            ("until", "none"),
            ("through", "none"),
            ("throughout", "none"),
            ("before", "before"),
            ("after", "after"),
            ("by", "by"),
            ("around", "approx"),
            ("about", "approx"),
            ("approximately", "approx"),
            ("roughly", "approx"),
            ("circa", "approx"),
            ("early", "early"),
            ("mid", "mid"),
            ("late", "late"),
            ("the", "none"),
            ("observé dès", "none"),
            ("observe des", "none"),
            ("observée dès", "none"),
            ("observee des", "none"),
            ("observé en", "none"),
            ("observé le", "none"),
            ("observe le", "none"),
            ("actif depuis", "none"),
            ("dès", "none"),
            ("des", "none"),
            ("depuis", "none"),
            ("à partir de", "none"),
            ("a partir de", "none"),
            ("au début de", "early"),
            ("au debut de", "early"),
            ("à la fin de", "late"),
            ("a la fin de", "late"),
            ("en", "none"),
            ("le", "none"),
            ("du", "none"),
            ("de", "none"),
            ("au", "none"),
            ("avant", "before"),
            ("après", "after"),
            ("apres", "after"),
            ("vers", "approx"),
            ("environ", "approx"),
            ("début", "early"),
            ("debut", "early"),
            ("mi", "mid"),
            ("fin", "late"),
        ],
        key=lambda pair: -len(pair[0]),
    )
)

_REL_FIXED: dict[str, tuple[str, int]] = {
    "last month": ("month", -1),
    "previous month": ("month", -1),
    "this month": ("month", 0),
    "next month": ("month", 1),
    "last year": ("year", -1),
    "previous year": ("year", -1),
    "this year": ("year", 0),
    "next year": ("year", 1),
    "yesterday": ("day", -1),
    "today": ("day", 0),
    "last week": ("week", -1),
    "previous week": ("week", -1),
    "this week": ("week", 0),
    "le mois dernier": ("month", -1),
    "mois dernier": ("month", -1),
    "ce mois-ci": ("month", 0),
    "ce mois": ("month", 0),
    "l'année dernière": ("year", -1),
    "l'annee derniere": ("year", -1),
    "l'an dernier": ("year", -1),
    "cette année": ("year", 0),
    "cette annee": ("year", 0),
    "hier": ("day", -1),
    "aujourd'hui": ("day", 0),
    "la semaine dernière": ("week", -1),
    "la semaine derniere": ("week", -1),
}

_R_INSTANT = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[t ]([0-9]{2}):([0-9]{2})"
    r"(?::([0-9]{2})(?:\.([0-9]{1,6}))?)?"
    r"\s*(z|utc|gmt|[+-][0-9]{2}:?[0-9]{2})?$"
)
_R_ISO_DAY = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})$")
_R_ISO_MONTH = re.compile(r"^([0-9]{4})-([0-9]{2})$")
_R_YEAR = re.compile(r"^([0-9]{4})$")
_R_YMD = re.compile(r"^([0-9]{4})[/.]([0-9]{1,2})[/.]([0-9]{1,2})$")
_R_NUMERIC = re.compile(r"^([0-9]{1,2})([/.-])([0-9]{1,2})([/.-])([0-9]{4})$")
_R_D_M_Y = re.compile(
    r"^([0-9]{1,2})(?:st|nd|rd|th|er)?\s+(?:of\s+)?([^\s0-9]+?)\.?,?(?:\s+of)?\s*([0-9]{4})$"
)
_R_M_D_Y = re.compile(
    r"^([^\s0-9]+?)\.?\s+([0-9]{1,2})(?:st|nd|rd|th)?(?:,\s*|\s+)(?:of\s+)?([0-9]{4})$"
)
_R_M_Y = re.compile(r"^([^\s0-9]+?)\.?,?\s+(?:of\s+)?([0-9]{4})$")
_R_Q = re.compile(r"^q([1-4])\s*(?:[-/]\s*)?([0-9]{4})$")
_R_Y_Q = re.compile(r"^([0-9]{4})\s*(?:[-/]\s*)?q([1-4])$")
_R_Q_WORDS = re.compile(r"^([^\s]+)\s+(?:quarter|trimestre)\s+(?:of\s+|de\s+|d')?([0-9]{4})$")
_R_H = re.compile(r"^h([12])\s*(?:[-/]\s*)?([0-9]{4})$")
_R_H_WORDS = re.compile(r"^([^\s]+)\s+(?:half|semestre)\s+(?:of\s+|de\s+|d')?([0-9]{4})$")
_R_AGO_OR_EARLIER = re.compile(r"^([0-9]+|[a-z]+)\s+(day|week|month|year)s?\s+(?:ago|earlier)$")
_R_IL_Y_A = re.compile(
    r"^il y a\s+([0-9]+|[a-z]+)\s+(jours?|semaines?|mois|ans|années?|annees?)$"
)
_R_FR_AUPARAVANT = re.compile(
    r"^([0-9]+|[a-z]+)\s+(jours?|semaines?|mois|ans|années?|annees?)\s+(?:plus tôt|plus tot|auparavant)$"
)
_R_LAST_MONTHNAME = re.compile(r"^(?:last|previous)\s+([^\s0-9]+)$")
_R_FR_MONTH_DERNIER = re.compile(r"^(?:en\s+)?([^\s0-9]+)\s+dernier$")

_R_EXPLICIT_SIGHTING_CUE = re.compile(
    r"\b("
    r"observed|observation|sighting|sighted|detected|seen|spotted|recorded|"
    r"captured|logged|beaconed|targeting|"
    r"observé|observée|observés|observe|observee|détecté|détectée|detecte|"
    r"repéré|repérée|reperé|vu|vue|signalé|signalée|signale"
    r")\b",
    re.IGNORECASE,
)
_R_IMPLIED_CUE = re.compile(
    r"\b("
    r"linked to|associated with|known infrastructure|referenced|mentioned|"
    r"listed in|appendix|historical reference|similar to|probably related|"
    r"associé à|mentionné dans|référencé dans|annexe"
    r")\b",
    re.IGNORECASE,
)
_R_NEGATION_CUE = re.compile(
    r"\b("
    r"no activity|no sighting|no sightings|no evidence|never observed|"
    r"never seen|not observed|not seen|not active|not detected|not sighted|"
    r"no longer active|without any sighting|without observing|not patched|"
    r"aucune activité|aucun signalement|jamais observé|jamais vu|"
    r"non observé|n'a pas été observé|n'a pas ete observe|pas détecté|pas vu"
    r")\b",
    re.IGNORECASE,
)
_R_PUBDATE_HEADER_CUE = re.compile(
    r"^\s*(published|posted|publication date|date published|publié|publie|release date)\s*[:\-]",
    re.IGNORECASE,
)

_FAR_TZ = timedelta(hours=14)


# ── Public data structures ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class TemporalAnchor:
    """Reference date for resolving relative expressions in a report."""

    value: str
    source: str
    detail: str | None = None

    @property
    def publication_grade(self) -> bool:
        """Return True when the anchor may legally resolve relative expressions."""
        return self.source not in WEAK_ANCHOR_SOURCES

    def day(self) -> date:
        """Return the anchor's calendar date as a ``datetime.date``."""
        return date.fromisoformat(self.value[:10])

    def to_dict(self) -> dict[str, Any]:
        """Serialize the anchor to a JSON-compatible dictionary."""
        return {
            "value": self.value,
            "source": self.source,
            "detail": self.detail,
            "publication_grade": self.publication_grade,
        }


@dataclass(frozen=True)
class NormalizedDate:
    """Result of strictly normalizing one temporal text expression."""

    value: str | None
    precision: str | None
    qualifier: str = "none"
    status: str = "verified"
    reason: str | None = None
    anchored: bool = False
    alternatives: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the normalized reading to a JSON-compatible dictionary."""
        return {
            "value": self.value,
            "precision": self.precision,
            "qualifier": self.qualifier,
            "status": self.status,
            "reason": self.reason,
            "anchored": self.anchored,
            "alternatives": list(self.alternatives),
        }


@dataclass
class ObjectRef:
    """Domain, vulnerability, indicator, or report object referenced by a scenario."""

    object_id: str
    object_type: str
    name: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the object reference to a JSON-compatible dictionary."""
        return {
            "object_id": self.object_id,
            "object_type": self.object_type,
            "name": self.name,
        }


@dataclass
class CandidateClaim:
    """Raw candidate non-relation temporal assertion fed into the evaluator."""

    claim_id: str
    object_id: str
    object_type: str
    object_name: str
    role: str
    time_text: str
    quote: str
    span_start: int | None = None
    span_end: int | None = None
    proposed_value: str | None = None
    proposed_precision: str | None = None
    origin: str = ORIGIN_RULE
    negated_hint: bool | None = None
    sighting_hint: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the raw candidate claim to a JSON-compatible dictionary."""
        return {
            "claim_id": self.claim_id,
            "object_id": self.object_id,
            "object_type": self.object_type,
            "object_name": self.object_name,
            "role": self.role,
            "time_text": self.time_text,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "proposed_value": self.proposed_value,
            "proposed_precision": self.proposed_precision,
            "origin": self.origin,
            "negated_hint": self.negated_hint,
            "sighting_hint": self.sighting_hint,
        }


@dataclass
class EvaluatedClaim:
    """Checked, normalized, and guarded non-relation temporal assertion."""

    claim_id: str
    object_id: str
    object_type: str
    object_name: str
    role: str
    time_text: str
    quote: str
    span_start: int | None
    span_end: int | None
    value: str | None
    precision: str | None
    qualifier: str
    anchor_kind: str
    anchor_source: str | None
    anchor_value: str | None
    status: str
    reason: str | None
    negated: bool
    is_sighting_candidate: bool
    sighting_status: str | None
    accepted: bool
    input_padding_detected: bool
    output_padding_detected: bool
    pubdate_confusion_blocked: bool
    native_export_value: str | None
    native_export_mode: str
    native_export_reason: str | None
    origin: str
    anomaly_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the evaluated claim to a JSON-compatible dictionary."""
        return {
            "claim_id": self.claim_id,
            "object_id": self.object_id,
            "object_type": self.object_type,
            "object_name": self.object_name,
            "role": self.role,
            "time_text": self.time_text,
            "quote": self.quote,
            "span_start": self.span_start,
            "span_end": self.span_end,
            "value": self.value,
            "precision": self.precision,
            "qualifier": self.qualifier,
            "anchor_kind": self.anchor_kind,
            "anchor_source": self.anchor_source,
            "anchor_value": self.anchor_value,
            "status": self.status,
            "reason": self.reason,
            "negated": self.negated,
            "is_sighting_candidate": self.is_sighting_candidate,
            "sighting_status": self.sighting_status,
            "accepted": self.accepted,
            "input_padding_detected": self.input_padding_detected,
            "output_padding_detected": self.output_padding_detected,
            "pubdate_confusion_blocked": self.pubdate_confusion_blocked,
            "native_export_value": self.native_export_value,
            "native_export_mode": self.native_export_mode,
            "native_export_reason": self.native_export_reason,
            "origin": self.origin,
            "anomaly_flags": list(self.anomaly_flags),
        }


@dataclass(frozen=True)
class GoldExpectation:
    """Gold-standard expectation for one temporal assertion or negative guard."""

    expectation_id: str
    object_id: str
    object_type: str
    role: str
    expected_value: str | None
    expected_precision: str | None
    expected_status: str = "verified"
    should_emit: bool = True
    expect_sighting_status: str | None = None
    expect_negated: bool = False
    expect_anomaly: str | None = None
    expect_native_export: bool = False
    expect_relative_anchored: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the gold expectation to a JSON-compatible dictionary."""
        return {
            "expectation_id": self.expectation_id,
            "object_id": self.object_id,
            "object_type": self.object_type,
            "role": self.role,
            "expected_value": self.expected_value,
            "expected_precision": self.expected_precision,
            "expected_status": self.expected_status,
            "should_emit": self.should_emit,
            "expect_sighting_status": self.expect_sighting_status,
            "expect_negated": self.expect_negated,
            "expect_anomaly": self.expect_anomaly,
            "expect_native_export": self.expect_native_export,
            "expect_relative_anchored": self.expect_relative_anchored,
            "notes": self.notes,
        }


@dataclass
class TemporalScenario:
    """One offline evaluation scenario containing text, anchor, objects, candidates, and gold."""

    scenario_id: str
    title: str
    category: str
    language: str
    text: str
    anchor: TemporalAnchor | None
    objects: list[ObjectRef]
    candidates: list[CandidateClaim]
    expectations: list[GoldExpectation]
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "category": self.category,
            "language": self.language,
            "text": self.text,
            "anchor": self.anchor.to_dict() if self.anchor else None,
            "objects": [obj.to_dict() for obj in self.objects],
            "candidates": [cand.to_dict() for cand in self.candidates],
            "expectations": [exp.to_dict() for exp in self.expectations],
            "notes": self.notes,
        }


@dataclass(frozen=True)
class DimensionScore:
    """Accuracy summary for one of the three end-to-end scoring dimensions."""

    dimension: str
    correct: int
    total: int
    accuracy: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize the dimension score to a JSON-compatible dictionary."""
        return {
            "dimension": self.dimension,
            "correct": self.correct,
            "total": self.total,
            "accuracy": self.accuracy,
        }


@dataclass
class ScenarioResult:
    """Evaluation outcome for a single scenario."""

    scenario_id: str
    title: str
    category: str
    language: str
    evaluated_claims: list[EvaluatedClaim]
    expectation_outcomes: list[dict[str, Any]]
    anomalies_detected: list[str]
    true_positives: int
    false_positives: int
    false_negatives: int
    fabricated_padding_count: int
    ungrounded_sighting_count: int
    pubdate_confusion_count: int
    input_padding_violations_detected: int
    sightings_rejected_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scenario result to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "category": self.category,
            "language": self.language,
            "evaluated_claims": [c.to_dict() for c in self.evaluated_claims],
            "expectation_outcomes": list(self.expectation_outcomes),
            "anomalies_detected": list(self.anomalies_detected),
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "fabricated_padding_count": self.fabricated_padding_count,
            "ungrounded_sighting_count": self.ungrounded_sighting_count,
            "pubdate_confusion_count": self.pubdate_confusion_count,
            "input_padding_violations_detected": self.input_padding_violations_detected,
            "sightings_rejected_count": self.sightings_rejected_count,
        }


@dataclass
class TemporalEvalReport:
    """Complete offline evaluation report for issue #957."""

    schema_version: str
    evaluator_version: str
    source: str
    dataset_version: str
    seed: int
    export_mode: str
    real_llm_executed: bool
    order_invariant: bool
    pipeline_temporal_contract: dict[str, Any]
    scenario_count: int
    expectation_count: int
    value_accuracy: float
    precision_preservation_rate: float
    role_accuracy: float
    binding_accuracy: float
    end_to_end_precision: float
    end_to_end_recall: float
    end_to_end_f1: float
    fabricated_padding_count: int
    input_padding_violations_detected: int
    ungrounded_sighting_count: int
    sightings_rejected_count: int
    sighting_rejection_accuracy: float
    negation_handling_accuracy: float
    anomaly_detection_accuracy: float
    pubdate_confusion_count: int
    french_date_accuracy: float
    relative_resolution_accuracy: float
    dimension_scores: list[DimensionScore]
    category_breakdown: dict[str, dict[str, Any]]
    annoctr_scope_gap: dict[str, Any]
    scenario_results: list[ScenarioResult]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete evaluation report to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "evaluator_version": self.evaluator_version,
            "source": self.source,
            "dataset_version": self.dataset_version,
            "seed": self.seed,
            "export_mode": self.export_mode,
            "real_llm_executed": self.real_llm_executed,
            "order_invariant": self.order_invariant,
            "pipeline_temporal_contract": dict(self.pipeline_temporal_contract),
            "scenario_count": self.scenario_count,
            "expectation_count": self.expectation_count,
            "metrics": {
                "value_accuracy": self.value_accuracy,
                "precision_preservation_rate": self.precision_preservation_rate,
                "role_accuracy": self.role_accuracy,
                "binding_accuracy": self.binding_accuracy,
                "end_to_end_precision": self.end_to_end_precision,
                "end_to_end_recall": self.end_to_end_recall,
                "end_to_end_f1": self.end_to_end_f1,
                "fabricated_padding_count": self.fabricated_padding_count,
                "input_padding_violations_detected": self.input_padding_violations_detected,
                "ungrounded_sighting_count": self.ungrounded_sighting_count,
                "sightings_rejected_count": self.sightings_rejected_count,
                "sighting_rejection_accuracy": self.sighting_rejection_accuracy,
                "negation_handling_accuracy": self.negation_handling_accuracy,
                "anomaly_detection_accuracy": self.anomaly_detection_accuracy,
                "pubdate_confusion_count": self.pubdate_confusion_count,
                "french_date_accuracy": self.french_date_accuracy,
                "relative_resolution_accuracy": self.relative_resolution_accuracy,
            },
            "dimension_scores": [d.to_dict() for d in self.dimension_scores],
            "category_breakdown": dict(self.category_breakdown),
            "annoctr_scope_gap": dict(self.annoctr_scope_gap),
            "scenario_results": [r.to_dict() for r in self.scenario_results],
            "warnings": list(self.warnings),
        }


# ── Typography folding & exact word-boundary location ─────────────────────────


def fold_text(text: str) -> tuple[str, list[int]]:
    """Fold typography for exact matching and return an offset map back into ``text``.

    Collapses whitespace runs, normalizes dashes and curly quotes, removes
    zero-width characters, and lower-cases letters.  Digits are never
    approximated, so OCR mistakes such as ``2O23`` are never silently repaired.
    """
    out: list[str] = []
    imap: list[int] = []
    prev_space = False
    for idx, ch in enumerate(text):
        if ch in _ZERO_WIDTH:
            continue
        if ch.isspace():
            if not prev_space:
                out.append(" ")
                imap.append(idx)
                prev_space = True
            continue
        prev_space = False
        if ch in _DASHES:
            ch = "-"
        else:
            ch = _QUOTES.get(ch, ch)
        low = ch.lower()
        out.append(low if len(low) == 1 else ch)
        imap.append(idx)
    return "".join(out), imap


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _boundary_ok(hay: str, start: int, end: int) -> bool:
    """Verify word boundaries so digits inside identifiers like CVE-2024-50001 never match."""
    if start > 0:
        prev = hay[start - 1]
        if _is_word_char(prev):
            return False
        if prev in "-/." and hay[start].isdigit() and start > 1 and hay[start - 2].isalnum():
            return False
    if end < len(hay):
        nxt = hay[end]
        if _is_word_char(nxt):
            return False
        if nxt in "-/" and hay[end - 1].isdigit() and end + 1 < len(hay) and hay[end + 1].isalnum():
            return False
    return True


def locate_expression(needle_text: str, haystack_text: str) -> tuple[list[tuple[int, int]], str | None]:
    """Locate ``needle_text`` inside ``haystack_text`` on exact folded word boundaries.

    Returns ``(spans, miss_reason)`` where ``miss_reason`` is ``None`` on a hit,
    ``"boundary"`` when the text appears only inside an identifier token, or
    ``"not_found"`` when absent.
    """
    needle = fold_text(needle_text)[0].strip(" ").strip(" .,;:")
    if not needle:
        return [], "not_found"
    hay, imap = fold_text(haystack_text)
    spans: list[tuple[int, int]] = []
    boundary_miss = False
    pos = hay.find(needle)
    while pos != -1:
        end = pos + len(needle)
        if _boundary_ok(hay, pos, end):
            spans.append((imap[pos], imap[end - 1] + 1))
        else:
            boundary_miss = True
        pos = hay.find(needle, pos + 1)
    if spans:
        return spans, None
    return [], ("boundary" if boundary_miss else "not_found")


# ── Strict EDTF date normalizer (never pads!) ──────────────────────────────────


def _plausible_year(year: int) -> bool:
    return 1900 <= year <= 2100


def _month_number(token: str) -> int | None:
    return _MONTHS.get(token.strip(".").strip(","))


def _number_value(token: str) -> int | None:
    if token.isdigit():
        return int(token)
    return _NUMBER_WORDS.get(token)


def _shift_month(year: int, month: int, delta: int) -> tuple[int, int]:
    total = year * 12 + (month - 1) + delta
    return total // 12, total % 12 + 1


def _day_reading(year: int, month: int, day: int) -> NormalizedDate:
    if not _plausible_year(year):
        return NormalizedDate(None, "day", status="unresolved", reason="implausible_year")
    try:
        date(year, month, day)
    except ValueError:
        return NormalizedDate(None, "day", status="unresolved", reason="invalid_date")
    return NormalizedDate(value=f"{year:04d}-{month:02d}-{day:02d}", precision="day")


def _month_reading(year: int, month: int) -> NormalizedDate:
    if not _plausible_year(year):
        return NormalizedDate(None, "month", status="unresolved", reason="implausible_year")
    if not 1 <= month <= 12:
        return NormalizedDate(None, "month", status="unresolved", reason="invalid_date")
    return NormalizedDate(value=f"{year:04d}-{month:02d}", precision="month")


def _year_reading(year: int) -> NormalizedDate:
    if not _plausible_year(year):
        return NormalizedDate(None, "year", status="unresolved", reason="implausible_year")
    return NormalizedDate(value=f"{year:04d}", precision="year")


def _strip_leading(text: str) -> tuple[str, str]:
    qualifier = "none"
    current = text
    changed = True
    while changed and current:
        changed = False
        for phrase, qual in _LEADING_PHRASES:
            if current == phrase:
                break
            if (
                current.startswith(phrase)
                and len(current) > len(phrase)
                and current[len(phrase)] in " -"
            ):
                current = current[len(phrase) + 1:].lstrip(" -")
                if qualifier == "none" and qual != "none":
                    qualifier = qual
                changed = True
                break
    first, _, rest = current.partition(" ")
    if first.rstrip(",") in _WEEKDAYS and rest:
        current = rest.lstrip(", ")
    return current, qualifier


def _read_absolute(text: str) -> NormalizedDate | None:
    m = _R_INSTANT.match(text)
    if m:
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
        base = _day_reading(year, month, day)
        if base.status != "verified":
            return NormalizedDate(None, "instant", status=base.status, reason=base.reason)
        hour, minute = int(m.group(4)), int(m.group(5))
        second = int(m.group(6)) if m.group(6) else 0
        frac = (m.group(7) or "").ljust(6, "0")[:6]
        tz = m.group(8)
        try:
            dt = datetime(year, month, day, hour, minute, second, int(frac or 0))
        except ValueError:
            return NormalizedDate(None, "instant", status="unresolved", reason="invalid_date")
        if tz:
            if tz in ("z", "utc", "gmt"):
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                sign = 1 if tz[0] == "+" else -1
                digits = tz[1:].replace(":", "")
                hh_off = int(digits[:2])
                mm_off = int(digits[2:4] or 0)
                if hh_off > 23 or mm_off > 59:
                    return NormalizedDate(None, "instant", status="unresolved", reason="invalid_date")
                offset = timedelta(hours=hh_off, minutes=mm_off)
                if offset >= timedelta(hours=24):
                    return NormalizedDate(None, "instant", status="unresolved", reason="invalid_date")
                dt = dt.replace(tzinfo=timezone(sign * offset))
        return NormalizedDate(value=dt.isoformat(), precision="instant")

    m = _R_ISO_DAY.match(text)
    if m:
        return _day_reading(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    m = _R_ISO_MONTH.match(text)
    if m:
        return _month_reading(int(m.group(1)), int(m.group(2)))

    m = _R_YEAR.match(text)
    if m:
        return _year_reading(int(m.group(1)))

    m = _R_YMD.match(text)
    if m:
        return _day_reading(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    m = _R_NUMERIC.match(text)
    if m:
        if m.group(2) != m.group(4):
            return NormalizedDate(None, "day", status="unresolved", reason="unparsed")
        a, b, year = int(m.group(1)), int(m.group(3)), int(m.group(5))
        dmy = _day_reading(year, b, a)
        mdy = _day_reading(year, a, b)
        if a == b or (dmy.status == "verified") != (mdy.status == "verified"):
            return dmy if dmy.status == "verified" else mdy
        if dmy.status != "verified":
            return dmy
        alts = tuple(v for v in (dmy.value, mdy.value) if v)
        return NormalizedDate(
            None, "day", status="ambiguous", reason="numeric_order", alternatives=alts
        )

    m = _R_D_M_Y.match(text)
    if m and _month_number(m.group(2)):
        return _day_reading(int(m.group(3)), _month_number(m.group(2)) or 0, int(m.group(1)))

    m = _R_M_D_Y.match(text)
    if m and _month_number(m.group(1)):
        return _day_reading(int(m.group(3)), _month_number(m.group(1)) or 0, int(m.group(2)))

    m = _R_M_Y.match(text)
    if m and _month_number(m.group(1)):
        return _month_reading(int(m.group(2)), _month_number(m.group(1)) or 0)

    for rx, q_idx, y_idx in ((_R_Q, 1, 2), (_R_Y_Q, 2, 1)):
        m = rx.match(text)
        if m:
            year = int(m.group(y_idx))
            if not _plausible_year(year):
                return NormalizedDate(None, "quarter", status="unresolved", reason="implausible_year")
            return NormalizedDate(value=f"{year:04d}-{32 + int(m.group(q_idx))}", precision="quarter")

    m = _R_Q_WORDS.match(text)
    if m and _ORDINALS.get(m.group(1)) in (1, 2, 3, 4):
        year = int(m.group(2))
        if not _plausible_year(year):
            return NormalizedDate(None, "quarter", status="unresolved", reason="implausible_year")
        return NormalizedDate(
            value=f"{year:04d}-{32 + _ORDINALS[m.group(1)]}", precision="quarter"
        )

    m = _R_H.match(text)
    if m:
        year = int(m.group(2))
        if not _plausible_year(year):
            return NormalizedDate(None, "half", status="unresolved", reason="implausible_year")
        return NormalizedDate(value=f"{year:04d}-{39 + int(m.group(1))}", precision="half")

    m = _R_H_WORDS.match(text)
    if m and _ORDINALS.get(m.group(1)) in (1, 2):
        year = int(m.group(2))
        if not _plausible_year(year):
            return NormalizedDate(None, "half", status="unresolved", reason="implausible_year")
        return NormalizedDate(value=f"{year:04d}-{39 + _ORDINALS[m.group(1)]}", precision="half")

    return None


def _read_relative(text: str, anchor_day: date) -> NormalizedDate | None:
    year, month = anchor_day.year, anchor_day.month
    fixed = _REL_FIXED.get(text)
    if fixed:
        unit, delta = fixed
        if unit == "month":
            ny, nm = _shift_month(year, month, delta)
            return _month_reading(ny, nm)
        if unit == "year":
            return _year_reading(year + delta)
        if unit == "day":
            d = anchor_day + timedelta(days=delta)
            return _day_reading(d.year, d.month, d.day)
        monday = anchor_day - timedelta(days=anchor_day.weekday()) + timedelta(weeks=delta)
        sunday = monday + timedelta(days=6)
        return NormalizedDate(value=f"{monday.isoformat()}/{sunday.isoformat()}", precision="day")

    for rx, is_fr in ((_R_AGO_OR_EARLIER, False), (_R_IL_Y_A, True), (_R_FR_AUPARAVANT, True)):
        m = rx.match(text)
        if m:
            n = _number_value(m.group(1))
            unit = _FR_UNITS.get(m.group(2), m.group(2)) if is_fr else m.group(2)
            if n is None:
                return None
            if unit == "day":
                d = anchor_day - timedelta(days=n)
                return _day_reading(d.year, d.month, d.day)
            if unit == "week":
                d = anchor_day - timedelta(weeks=n)
                r = _day_reading(d.year, d.month, d.day)
                return NormalizedDate(
                    value=r.value,
                    precision=r.precision,
                    qualifier="approx",
                    status=r.status,
                    reason=r.reason,
                )
            if unit == "month":
                ny, nm = _shift_month(year, month, -n)
                return _month_reading(ny, nm)
            return _year_reading(year - n)

    m = _R_LAST_MONTHNAME.match(text) or _R_FR_MONTH_DERNIER.match(text)
    if m and _month_number(m.group(1)):
        target = _month_number(m.group(1)) or 0
        return _month_reading(year if target < month else year - 1, target)

    return None


def _looks_relative(text: str) -> bool:
    if text in _REL_FIXED:
        return True
    return any(
        rx.match(text)
        for rx in (_R_AGO_OR_EARLIER, _R_IL_Y_A, _R_FR_AUPARAVANT, _R_LAST_MONTHNAME, _R_FR_MONTH_DERNIER)
    )


def normalize_temporal_text(
    time_text: str,
    *,
    anchor: TemporalAnchor | None = None,
) -> NormalizedDate:
    """Strictly normalize ``time_text`` into EDTF without ever inventing precision.

    Year-only phrases stay year-precision (``"2019"``), month-only phrases stay
    month-precision (``"2023-03"``), and relative phrases resolve only against
    a publication-grade ``TemporalAnchor``.  File-metadata anchors return
    ``unresolved`` / ``weak_anchor``.
    """
    folded = fold_text(time_text)[0].strip(" .,;:()[]\"'")
    if not folded:
        return NormalizedDate(None, None, status="unresolved", reason="not_found")
    stripped, qualifier = _strip_leading(folded)
    for candidate in (folded, stripped):
        if _looks_relative(candidate):
            if anchor is None:
                return NormalizedDate(None, None, qualifier=qualifier, status="unresolved", reason="no_anchor")
            got = _read_relative(candidate, anchor.day())
            if got is None:
                return NormalizedDate(None, None, qualifier=qualifier, status="unresolved", reason="unparsed")
            final_qual = got.qualifier if got.qualifier != "none" else qualifier
            if not anchor.publication_grade:
                alts = (got.value,) if got.value else ()
                return NormalizedDate(
                    None,
                    got.precision,
                    qualifier=final_qual,
                    status="unresolved",
                    reason="weak_anchor",
                    anchored=False,
                    alternatives=alts,
                )
            return NormalizedDate(
                value=got.value,
                precision=got.precision,
                qualifier=final_qual,
                status=got.status,
                reason=got.reason,
                anchored=got.status == "verified",
            )
    got = _read_absolute(stripped)
    if got is None:
        return NormalizedDate(None, None, qualifier=qualifier, status="unresolved", reason="unparsed")
    final_qual = got.qualifier if got.qualifier != "none" else qualifier
    return NormalizedDate(
        value=got.value,
        precision=got.precision,
        qualifier=final_qual,
        status=got.status,
        reason=got.reason,
        anchored=False,
        alternatives=got.alternatives,
    )


def infer_value_precision(value: str | None) -> str | None:
    """Infer the EDTF precision of a formatted date string without mutating it."""
    if not value:
        return None
    val = value.strip()
    if "T" in val or "t" in val:
        return "instant"
    if re.fullmatch(r"[0-9]{4}", val):
        return "year"
    if re.fullmatch(r"[0-9]{4}-(40|41)", val):
        return "half"
    if re.fullmatch(r"[0-9]{4}-(33|34|35|36)", val):
        return "quarter"
    if re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", val):
        return "month"
    if re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])-[0-9]{2}", val):
        return "day"
    return None


def is_fabricated_padding(
    proposed_value: str | None,
    proposed_precision: str | None,
    strict_reading: NormalizedDate,
) -> bool:
    """Return True when ``proposed_value`` invents finer precision than the source stated.

    Examples: ``"2019"`` padded to ``"2019-01-01"``, or ``"March 2023"`` padded
    to ``"2023-03-01"`` or ``"2023-03-01T00:00:00Z"``.
    """
    if strict_reading.precision is None:
        return False
    source_rank = PRECISION_RANK.get(strict_reading.precision, -1)
    if proposed_value:
        inferred = infer_value_precision(proposed_value)
        if inferred is not None and PRECISION_RANK.get(inferred, -1) > source_rank:
            return True
    if proposed_precision and proposed_precision in PRECISION_RANK:
        if PRECISION_RANK[proposed_precision] > source_rank:
            return True
    return False


def edtf_window(value: str | None) -> tuple[datetime, datetime] | None:
    """Convert an EDTF date value into a naive civil half-open ``[start, end)`` window."""
    if not value:
        return None
    if "/" in value:
        left, _, right = value.partition("/")
        wl, wr = edtf_window(left), edtf_window(right)
        if wl is None or wr is None:
            return None
        return wl[0], wr[1]
    try:
        if "t" in value.lower() and len(value) > 10:
            dt = datetime.fromisoformat(value)
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
                return dt, dt + timedelta(microseconds=1)
            return dt - _FAR_TZ, dt + _FAR_TZ
        parts = value.split("-")
        year = int(parts[0])
        if len(parts) == 1:
            return datetime(year, 1, 1), datetime(year + 1, 1, 1)
        code = int(parts[1])
        if len(parts) == 2:
            if 1 <= code <= 12:
                ny, nm = _shift_month(year, code, 1)
                return datetime(year, code, 1), datetime(ny, nm, 1)
            if 33 <= code <= 36:
                first = 3 * (code - 33) + 1
                ny, nm = _shift_month(year, first, 3)
                return datetime(year, first, 1), datetime(ny, nm, 1)
            if code in (40, 41):
                first = 1 if code == 40 else 7
                ny, nm = _shift_month(year, first, 6)
                return datetime(year, first, 1), datetime(ny, nm, 1)
            return None
        day = int(parts[2][:2])
        d = datetime(year, code, day)
        return d, d + timedelta(days=1)
    except (ValueError, IndexError):
        return None


# ── Guards: negation, sighting grounding (ADR-0061), pubdate confusion, export ─


def detect_negation(quote: str, hint: bool | None = None) -> bool:
    """Detect whether a temporal statement is negated in English or French."""
    if hint is True:
        return True
    return bool(_R_NEGATION_CUE.search(quote))


def classify_sighting(
    candidate: CandidateClaim,
    *,
    quote_found: bool,
    time_found: bool,
    negated: bool,
) -> tuple[bool, str | None]:
    """Apply the ADR-0061 sighting guard: only report-stated observations qualify.

    Returns ``(is_candidate, sighting_status)``.  Processing-time timestamps,
    legacy ``ObservedData`` wrappers, implied mentions, negated statements, and
    ungrounded quotes are explicitly rejected.
    """
    is_sighting = candidate.role == SIGHTING_ROLE or candidate.sighting_hint
    if not is_sighting:
        return False, None
    if candidate.origin in (ORIGIN_PROCESSING_TIME, ORIGIN_OBSERVED_DATA_WRAPPER):
        return True, SIGHTING_REJECTED_PROCESSING_TIME
    if negated:
        return True, SIGHTING_REJECTED_NEGATED
    if not quote_found or not time_found:
        return True, SIGHTING_REJECTED_UNGROUNDED
    if _R_EXPLICIT_SIGHTING_CUE.search(candidate.quote):
        return True, SIGHTING_REPORT_STATED
    if _R_IMPLIED_CUE.search(candidate.quote):
        return True, SIGHTING_REJECTED_IMPLIED
    return True, SIGHTING_REJECTED_IMPLIED


def is_pubdate_confused_as_first_seen(candidate: CandidateClaim, anchor: TemporalAnchor | None) -> bool:
    """Return True when a report header publication date is misattributed as ``first_seen``."""
    if candidate.role != "first_seen":
        return False
    if candidate.origin == ORIGIN_REPORT_HEADER:
        return True
    if _R_PUBDATE_HEADER_CUE.search(candidate.quote):
        return True
    if (
        anchor is not None
        and anchor.publication_grade
        and candidate.object_type in DOMAIN_OBJECT_TYPES
        and not _R_EXPLICIT_SIGHTING_CUE.search(candidate.quote)
        and "active" not in candidate.quote.lower()
        and "actif" not in candidate.quote.lower()
        and "dès" not in candidate.quote.lower()
        and "depuis" not in candidate.quote.lower()
        and "since" not in candidate.quote.lower()
        and "first" not in candidate.quote.lower()
        and candidate.time_text.strip() == anchor.value
        and "published" in candidate.quote.lower()
    ):
        return True
    return False


def decide_native_export(
    *,
    role: str,
    value: str | None,
    precision: str | None,
    qualifier: str,
    status: str,
    negated: bool,
    accepted: bool,
    mode: str = DEFAULT_EXPORT_MODE,
) -> tuple[str | None, str | None]:
    """Decide whether an assertion may populate a native STIX timestamp field (ADR-0063 §7).

    Returns ``(native_iso_utc, reason_if_withheld)``.  Under ``faithful`` mode
    (default), only accepted, verified, non-negated, unqualified instants with
    an explicit timezone offset are exported.  Under ``day`` mode, verified
    unqualified day values are projected to UTC day bounds; month and year
    values are never projected.
    """
    if mode not in EXPORT_MODES:
        raise ValueError(f"Unsupported export mode {mode!r}; expected one of {EXPORT_MODES}")
    if not accepted:
        return None, "rejected"
    if negated:
        return None, "negated"
    if status != "verified":
        return None, f"status_{status}"
    if qualifier != "none":
        return None, "qualified"
    if precision == "instant" and value:
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None, "unparsed"
        if dt.tzinfo is None:
            return None, "no_offset"
        utc_dt = dt.astimezone(timezone.utc)
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None
    if precision == "day" and value and "/" not in value and mode == "day":
        d = date.fromisoformat(value)
        if role == "last_seen":
            return f"{d.isoformat()}T23:59:59.999Z", None
        return f"{d.isoformat()}T00:00:00.000Z", None
    return None, "precision_below_policy"


# ── Evaluate a single scenario & detect object-level anomalies ─────────────────


def evaluate_candidate(
    candidate: CandidateClaim,
    scenario_text: str,
    anchor: TemporalAnchor | None,
    *,
    export_mode: str = DEFAULT_EXPORT_MODE,
) -> EvaluatedClaim:
    """Validate, strictly normalize, and guard one candidate temporal claim."""
    quote_spans, _ = locate_expression(candidate.quote, scenario_text)
    quote_found = bool(quote_spans)
    time_spans, time_miss = locate_expression(candidate.time_text, candidate.quote)
    time_found = bool(time_spans)

    span_start = candidate.span_start
    span_end = candidate.span_end
    if quote_spans and (span_start is None or span_end is None):
        span_start, span_end = quote_spans[0]

    negated = detect_negation(candidate.quote, candidate.negated_hint)
    reading = normalize_temporal_text(candidate.time_text, anchor=anchor)

    input_padding = is_fabricated_padding(
        candidate.proposed_value, candidate.proposed_precision, reading
    )

    is_sighting, sighting_status = classify_sighting(
        candidate, quote_found=quote_found, time_found=time_found, negated=negated
    )
    pubdate_confused = is_pubdate_confused_as_first_seen(candidate, anchor)

    status = reading.status
    reason = reading.reason
    anchor_kind = "explicit"
    anchor_source: str | None = None
    anchor_value: str | None = None
    if reading.anchored or reading.reason == "weak_anchor":
        anchor_kind = "document"
        anchor_source = anchor.source if anchor else None
        anchor_value = anchor.value if anchor else None
    elif reading.reason == "no_anchor":
        anchor_kind = "none"

    accepted = True
    anomaly_flags: list[str] = []

    if candidate.origin in (ORIGIN_PROCESSING_TIME, ORIGIN_OBSERVED_DATA_WRAPPER):
        status = "rejected"
        reason = SIGHTING_REJECTED_PROCESSING_TIME
        accepted = False
    elif pubdate_confused:
        status = "rejected"
        reason = ANOMALY_PUBDATE_CONFUSION
        anomaly_flags.append(ANOMALY_PUBDATE_CONFUSION)
        accepted = False
    elif is_sighting and sighting_status != SIGHTING_REPORT_STATED:
        status = "rejected"
        reason = sighting_status
        accepted = False
    elif not quote_found:
        status = "conflict"
        reason = "quote_not_found"
        accepted = False
    elif not time_found:
        status = "conflict"
        reason = time_miss or "time_not_found"
        accepted = False
    elif negated:
        accepted = False
        reason = "negated"
    elif reading.status == "unresolved" and reading.reason == "weak_anchor":
        accepted = False
    elif reading.status == "unresolved":
        accepted = False
    elif reading.status == "ambiguous":
        accepted = False

    output_padding = is_fabricated_padding(reading.value, reading.precision, reading)

    native_val, native_reason = decide_native_export(
        role=candidate.role,
        value=reading.value,
        precision=reading.precision,
        qualifier=reading.qualifier,
        status=status,
        negated=negated,
        accepted=accepted,
        mode=export_mode,
    )

    return EvaluatedClaim(
        claim_id=candidate.claim_id,
        object_id=candidate.object_id,
        object_type=candidate.object_type,
        object_name=candidate.object_name,
        role=candidate.role,
        time_text=candidate.time_text,
        quote=candidate.quote,
        span_start=span_start,
        span_end=span_end,
        value=reading.value,
        precision=reading.precision,
        qualifier=reading.qualifier,
        anchor_kind=anchor_kind,
        anchor_source=anchor_source,
        anchor_value=anchor_value,
        status=status,
        reason=reason,
        negated=negated,
        is_sighting_candidate=is_sighting,
        sighting_status=sighting_status,
        accepted=accepted,
        input_padding_detected=input_padding,
        output_padding_detected=output_padding,
        pubdate_confusion_blocked=pubdate_confused,
        native_export_value=native_val,
        native_export_mode=export_mode,
        native_export_reason=native_reason,
        origin=candidate.origin,
        anomaly_flags=anomaly_flags,
    )


def detect_object_anomalies(claims: list[EvaluatedClaim], export_mode: str = DEFAULT_EXPORT_MODE) -> list[str]:
    """Flag inverted ``last_seen < first_seen`` bounds and advisory vulnerability ordering notes.

    Coarse equal bounds (for example ``first_seen="2022"`` and
    ``last_seen="2022"``) are compatible under ADR-0063 and are NOT flagged.
    """
    by_object: dict[str, list[EvaluatedClaim]] = defaultdict(list)
    for claim in claims:
        if claim.accepted and claim.value is not None and not claim.negated:
            by_object[claim.object_id].append(claim)

    detected: list[str] = []
    for obj_claims in by_object.values():
        firsts = [c for c in obj_claims if c.role == "first_seen"]
        lasts = [c for c in obj_claims if c.role == "last_seen"]
        for fc in firsts:
            wf = edtf_window(fc.value)
            if wf is None:
                continue
            for lc in lasts:
                wl = edtf_window(lc.value)
                if wl is None:
                    continue
                if wl[1] <= wf[0]:
                    for target in (fc, lc):
                        if ANOMALY_INVERTED_FIRST_LAST not in target.anomaly_flags:
                            target.anomaly_flags.append(ANOMALY_INVERTED_FIRST_LAST)
                        target.status = "conflict"
                        target.reason = ANOMALY_INVERTED_FIRST_LAST
                        target.native_export_value = None
                        target.native_export_reason = "conflict"
                    if ANOMALY_INVERTED_FIRST_LAST not in detected:
                        detected.append(ANOMALY_INVERTED_FIRST_LAST)

        disclosed = [c for c in obj_claims if c.role == "disclosure_date"]
        patched = [c for c in obj_claims if c.role == "patch_date"]
        for dc in disclosed:
            wd = edtf_window(dc.value)
            if wd is None:
                continue
            for pc in patched:
                wp = edtf_window(pc.value)
                if wp is None:
                    continue
                if wp[1] <= wd[0]:
                    for target in (dc, pc):
                        if ANOMALY_PATCH_PRECEDES_DISCLOSURE not in target.anomaly_flags:
                            target.anomaly_flags.append(ANOMALY_PATCH_PRECEDES_DISCLOSURE)
                    if ANOMALY_PATCH_PRECEDES_DISCLOSURE not in detected:
                        detected.append(ANOMALY_PATCH_PRECEDES_DISCLOSURE)

    # Keep parameter referenced cleanly for callers inspecting policy mode.
    _ = export_mode
    return sorted(detected)


# ── Read-only AST inspection of pipeline/temporal.py ──────────────────────────


def inspect_pipeline_temporal_contract(repo_root: Path | None = None) -> dict[str, Any]:
    """Inspect ``pipeline/temporal.py`` read-only via AST without importing runtime code."""
    root = repo_root or Path(__file__).resolve().parent.parent
    temporal_path = root / "pipeline" / "temporal.py"
    if not temporal_path.is_file():
        return {"available": False, "path": str(temporal_path)}

    source = temporal_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(temporal_path))
    constants: dict[str, Any] = {}
    tracked = ("ROLES", "BOUND_ROLES", "EXPORT_MODES", "DEFAULT_EXPORT_MODE", "_PRECISION_RANK")
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        if target_name in tracked and value_node is not None:
            try:
                constants[target_name] = ast.literal_eval(value_node)
            except (TypeError, ValueError):
                constants[target_name] = None

    return {
        "available": True,
        "path": "pipeline/temporal.py",
        "export_modes": list(constants.get("EXPORT_MODES") or ()),
        "default_export_mode": constants.get("DEFAULT_EXPORT_MODE"),
        "relationship_roles": list(constants.get("ROLES") or ()),
        "relationship_bound_roles": list(constants.get("BOUND_ROLES") or ()),
        "precision_rank_aligned": constants.get("_PRECISION_RANK") == PRECISION_RANK,
        "non_relation_roles_covered_by_pipeline": False,
    }


# ── Input loading & validation ─────────────────────────────────────────────────


def _require_str(mapping: Mapping[str, Any], key: str, ctx: str) -> str:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{ctx}: field {key!r} must be a non-empty string")
    return val


def _optional_str(mapping: Mapping[str, Any], key: str, ctx: str) -> str | None:
    val = mapping.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"{ctx}: field {key!r} must be a string or null")
    return val


def _parse_anchor(raw: Any, ctx: str) -> TemporalAnchor | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError(f"{ctx}: anchor must be an object or null")
    value = _require_str(raw, "value", f"{ctx}.anchor")
    source = _require_str(raw, "source", f"{ctx}.anchor")
    if source not in ANCHOR_SOURCES:
        raise ValueError(f"{ctx}.anchor: unsupported source {source!r}")
    detail = _optional_str(raw, "detail", f"{ctx}.anchor")
    try:
        date.fromisoformat(value[:10])
    except ValueError as exc:
        raise ValueError(f"{ctx}.anchor: invalid ISO date {value!r}") from exc
    return TemporalAnchor(value=value[:10], source=source, detail=detail)


def load_scenarios_from_json(path: Path) -> tuple[list[TemporalScenario], str]:
    """Load and strictly validate archived scenarios from a JSON file."""
    if not path.is_file():
        raise ValueError(f"Input file not found: {path}")
    size = path.stat().st_size
    if size > MAX_INPUT_BYTES:
        raise ValueError(f"Input file exceeds {MAX_INPUT_BYTES} bytes: {size}")
    raw_text = path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, Mapping):
        raise ValueError("Input JSON root must be an object")
    dataset_version = payload.get("dataset_version", "custom-input-v1")
    if not isinstance(dataset_version, str) or not dataset_version.strip():
        raise ValueError("dataset_version must be a non-empty string")
    raw_scenarios = payload.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ValueError("Input JSON must contain a non-empty 'scenarios' list")

    scenarios: list[TemporalScenario] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_scenarios):
        ctx = f"scenarios[{idx}]"
        if not isinstance(item, Mapping):
            raise ValueError(f"{ctx}: must be an object")
        sid = _require_str(item, "scenario_id", ctx)
        if sid in seen_ids:
            raise ValueError(f"{ctx}: duplicate scenario_id {sid!r}")
        seen_ids.add(sid)
        title = _require_str(item, "title", ctx)
        category = _require_str(item, "category", ctx)
        language = _require_str(item, "language", ctx)
        text = _require_str(item, "text", ctx)
        anchor = _parse_anchor(item.get("anchor"), ctx)

        raw_objs = item.get("objects")
        if not isinstance(raw_objs, list) or not raw_objs:
            raise ValueError(f"{ctx}: 'objects' must be a non-empty list")
        objects: list[ObjectRef] = []
        for oi, ro in enumerate(raw_objs):
            octx = f"{ctx}.objects[{oi}]"
            if not isinstance(ro, Mapping):
                raise ValueError(f"{octx}: must be an object")
            otype = _require_str(ro, "object_type", octx)
            if otype not in ALL_OBJECT_TYPES:
                raise ValueError(f"{octx}: unsupported object_type {otype!r}")
            objects.append(
                ObjectRef(
                    object_id=_require_str(ro, "object_id", octx),
                    object_type=otype,
                    name=_require_str(ro, "name", octx),
                )
            )

        raw_cands = item.get("candidates")
        if not isinstance(raw_cands, list):
            raise ValueError(f"{ctx}: 'candidates' must be a list")
        candidates: list[CandidateClaim] = []
        for ci, rc in enumerate(raw_cands):
            cctx = f"{ctx}.candidates[{ci}]"
            if not isinstance(rc, Mapping):
                raise ValueError(f"{cctx}: must be an object")
            role = _require_str(rc, "role", cctx)
            if role not in ALL_ROLES:
                raise ValueError(f"{cctx}: unsupported role {role!r}")
            otype = _require_str(rc, "object_type", cctx)
            if otype not in ALL_OBJECT_TYPES:
                raise ValueError(f"{cctx}: unsupported object_type {otype!r}")
            span_start = rc.get("span_start")
            span_end = rc.get("span_end")
            if span_start is not None and (not isinstance(span_start, int) or span_start < 0):
                raise ValueError(f"{cctx}: span_start must be a non-negative integer or null")
            if span_end is not None and (not isinstance(span_end, int) or span_end < 0):
                raise ValueError(f"{cctx}: span_end must be a non-negative integer or null")
            if span_start is not None and span_end is not None and span_end < span_start:
                raise ValueError(f"{cctx}: span_end must be >= span_start")
            proposed_precision = _optional_str(rc, "proposed_precision", cctx)
            if proposed_precision is not None and proposed_precision not in PRECISIONS:
                raise ValueError(f"{cctx}: invalid proposed_precision {proposed_precision!r}")
            origin = rc.get("origin", ORIGIN_RULE)
            if not isinstance(origin, str) or not origin.strip():
                raise ValueError(f"{cctx}: origin must be a non-empty string")
            candidates.append(
                CandidateClaim(
                    claim_id=_require_str(rc, "claim_id", cctx),
                    object_id=_require_str(rc, "object_id", cctx),
                    object_type=otype,
                    object_name=_require_str(rc, "object_name", cctx),
                    role=role,
                    time_text=_require_str(rc, "time_text", cctx),
                    quote=_require_str(rc, "quote", cctx),
                    span_start=span_start,
                    span_end=span_end,
                    proposed_value=_optional_str(rc, "proposed_value", cctx),
                    proposed_precision=proposed_precision,
                    origin=origin,
                    negated_hint=(
                        bool(rc["negated_hint"])
                        if "negated_hint" in rc and rc["negated_hint"] is not None
                        else None
                    ),
                    sighting_hint=bool(rc.get("sighting_hint", False)),
                )
            )

        raw_exps = item.get("expectations")
        if not isinstance(raw_exps, list) or not raw_exps:
            raise ValueError(f"{ctx}: 'expectations' must be a non-empty list")
        expectations: list[GoldExpectation] = []
        for ei, rexp in enumerate(raw_exps):
            ectx = f"{ctx}.expectations[{ei}]"
            if not isinstance(rexp, Mapping):
                raise ValueError(f"{ectx}: must be an object")
            role = _require_str(rexp, "role", ectx)
            if role not in ALL_ROLES:
                raise ValueError(f"{ectx}: unsupported role {role!r}")
            otype = _require_str(rexp, "object_type", ectx)
            if otype not in ALL_OBJECT_TYPES:
                raise ValueError(f"{ectx}: unsupported object_type {otype!r}")
            eprec = _optional_str(rexp, "expected_precision", ectx)
            if eprec is not None and eprec not in PRECISIONS:
                raise ValueError(f"{ectx}: invalid expected_precision {eprec!r}")
            estatus = rexp.get("expected_status", "verified")
            if not isinstance(estatus, str) or estatus not in STATUSES:
                raise ValueError(f"{ectx}: invalid expected_status {estatus!r}")
            esight = _optional_str(rexp, "expect_sighting_status", ectx)
            if esight is not None and esight not in SIGHTING_STATUSES:
                raise ValueError(f"{ectx}: invalid expect_sighting_status {esight!r}")
            expectations.append(
                GoldExpectation(
                    expectation_id=_require_str(rexp, "expectation_id", ectx),
                    object_id=_require_str(rexp, "object_id", ectx),
                    object_type=otype,
                    role=role,
                    expected_value=_optional_str(rexp, "expected_value", ectx),
                    expected_precision=eprec,
                    expected_status=estatus,
                    should_emit=bool(rexp.get("should_emit", True)),
                    expect_sighting_status=esight,
                    expect_negated=bool(rexp.get("expect_negated", False)),
                    expect_anomaly=_optional_str(rexp, "expect_anomaly", ectx),
                    expect_native_export=bool(rexp.get("expect_native_export", False)),
                    expect_relative_anchored=bool(rexp.get("expect_relative_anchored", False)),
                    notes=str(rexp.get("notes", "")),
                )
            )

        scenarios.append(
            TemporalScenario(
                scenario_id=sid,
                title=title,
                category=category,
                language=language,
                text=text,
                anchor=anchor,
                objects=objects,
                candidates=candidates,
                expectations=expectations,
                notes=str(item.get("notes", "")),
            )
        )
    return scenarios, dataset_version


# ── Bundled synthetic offline suite (RFC 5737 / RFC 2606 / synthetic CVEs) ────


def build_synthetic_scenarios() -> list[TemporalScenario]:
    """Build the 12 deterministic offline synthetic scenarios for issue #957."""
    scenarios: list[TemporalScenario] = [
        TemporalScenario(
            scenario_id="sc-01-year-only-first-seen",
            title="Year-only first_seen never padded",
            category="object_bounds_partial",
            language="en",
            text="Analysts tracked the CopperWasp malware family as active since 2019 across regional banks.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("malware-copperwasp", "malware", "CopperWasp")],
            candidates=[
                CandidateClaim(
                    claim_id="c-01-1",
                    object_id="malware-copperwasp",
                    object_type="malware",
                    object_name="CopperWasp",
                    role="first_seen",
                    time_text="active since 2019",
                    quote="CopperWasp malware family as active since 2019",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-01-1",
                    object_id="malware-copperwasp",
                    object_type="malware",
                    role="first_seen",
                    expected_value="2019",
                    expected_precision="year",
                    expected_status="verified",
                    should_emit=True,
                    expect_native_export=False,
                    notes="Year-only bound must stay 2019, never 2019-01-01.",
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-02-month-only-first-seen",
            title="Month-only first_seen preserves month precision",
            category="object_bounds_partial",
            language="en",
            text="The intrusion set APT-Example-1 was first observed in March 2023 targeting energy operators.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("intrusion-set-apt-ex-1", "intrusion-set", "APT-Example-1")],
            candidates=[
                CandidateClaim(
                    claim_id="c-02-1",
                    object_id="intrusion-set-apt-ex-1",
                    object_type="intrusion-set",
                    object_name="APT-Example-1",
                    role="first_seen",
                    time_text="first observed in March 2023",
                    quote="APT-Example-1 was first observed in March 2023 targeting energy operators",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-02-1",
                    object_id="intrusion-set-apt-ex-1",
                    object_type="intrusion-set",
                    role="first_seen",
                    expected_value="2023-03",
                    expected_precision="month",
                    expected_status="verified",
                    should_emit=True,
                    expect_native_export=False,
                    notes="Month-only bound must stay 2023-03, never 2023-03-01.",
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-03-relative-two-weeks-earlier",
            title="Relative expression resolved against publication anchor",
            category="relative_resolution",
            language="en",
            text="Published: 2024-06-15\nThe relay infrastructure relay.example.net was first seen two weeks earlier.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="article:published_time"),
            objects=[ObjectRef("infra-relay", "infrastructure", "relay.example.net")],
            candidates=[
                CandidateClaim(
                    claim_id="c-03-1",
                    object_id="infra-relay",
                    object_type="infrastructure",
                    object_name="relay.example.net",
                    role="first_seen",
                    time_text="two weeks earlier",
                    quote="relay.example.net was first seen two weeks earlier",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-03-1",
                    object_id="infra-relay",
                    object_type="infrastructure",
                    role="first_seen",
                    expected_value="2024-06-01",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                    expect_relative_anchored=True,
                    notes="Resolved deterministically against publication date 2024-06-15.",
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-04-explicit-sighting",
            title="Explicitly report-stated sighting accepted",
            category="sighting_grounding",
            language="en",
            text="Defenders explicitly observed 203.0.113.42 targeting the mail gateway on 2024-04-12.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("ind-203-0-113-42", "indicator", "203.0.113.42")],
            candidates=[
                CandidateClaim(
                    claim_id="c-04-1",
                    object_id="ind-203-0-113-42",
                    object_type="indicator",
                    object_name="203.0.113.42",
                    role=SIGHTING_ROLE,
                    time_text="on 2024-04-12",
                    quote="Defenders explicitly observed 203.0.113.42 targeting the mail gateway on 2024-04-12",
                    sighting_hint=True,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-04-1",
                    object_id="ind-203-0-113-42",
                    object_type="indicator",
                    role=SIGHTING_ROLE,
                    expected_value="2024-04-12",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                    expect_sighting_status=SIGHTING_REPORT_STATED,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-05-implied-mention-no-sighting",
            title="Implied mention and processing-time wrapper rejected (ADR-0061)",
            category="sighting_grounding",
            language="en",
            text="Appendix A mentions 198.51.100.14 as linked to known infrastructure from 2022.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("ind-198-51-100-14", "indicator", "198.51.100.14")],
            candidates=[
                CandidateClaim(
                    claim_id="c-05-1",
                    object_id="ind-198-51-100-14",
                    object_type="indicator",
                    object_name="198.51.100.14",
                    role=SIGHTING_ROLE,
                    time_text="2022",
                    quote="Appendix A mentions 198.51.100.14 as linked to known infrastructure from 2022",
                    sighting_hint=True,
                ),
                CandidateClaim(
                    claim_id="c-05-2",
                    object_id="ind-198-51-100-14",
                    object_type="indicator",
                    object_name="198.51.100.14",
                    role=SIGHTING_ROLE,
                    time_text="2024-06-15T12:00:00Z",
                    quote="Appendix A mentions 198.51.100.14 as linked to known infrastructure from 2022",
                    origin=ORIGIN_OBSERVED_DATA_WRAPPER,
                    sighting_hint=True,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-05-1",
                    object_id="ind-198-51-100-14",
                    object_type="indicator",
                    role=SIGHTING_ROLE,
                    expected_value=None,
                    expected_precision=None,
                    expected_status="rejected",
                    should_emit=False,
                    expect_sighting_status=SIGHTING_REJECTED_IMPLIED,
                ),
                GoldExpectation(
                    expectation_id="e-05-2",
                    object_id="ind-198-51-100-14",
                    object_type="indicator",
                    role=SIGHTING_ROLE,
                    expected_value=None,
                    expected_precision=None,
                    expected_status="rejected",
                    should_emit=False,
                    expect_sighting_status=SIGHTING_REJECTED_PROCESSING_TIME,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-06-pubdate-not-first-seen",
            title="Publication date never confused with malware first_seen",
            category="pubdate_separation",
            language="en",
            text=(
                "Published: 2024-06-15\n"
                "GlassMoth is a modular loader documented in this advisory without a confirmed start date."
            ),
            anchor=TemporalAnchor(value="2024-06-15", source="text_header", detail="Published: 2024-06-15"),
            objects=[
                ObjectRef("report-2024-06", "report", "GlassMoth Advisory"),
                ObjectRef("malware-glassmoth", "malware", "GlassMoth"),
            ],
            candidates=[
                CandidateClaim(
                    claim_id="c-06-1",
                    object_id="report-2024-06",
                    object_type="report",
                    object_name="GlassMoth Advisory",
                    role=PUBLICATION_ROLE,
                    time_text="2024-06-15",
                    quote="Published: 2024-06-15",
                ),
                CandidateClaim(
                    claim_id="c-06-2",
                    object_id="malware-glassmoth",
                    object_type="malware",
                    object_name="GlassMoth",
                    role="first_seen",
                    time_text="2024-06-15",
                    quote="Published: 2024-06-15",
                    origin=ORIGIN_REPORT_HEADER,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-06-1",
                    object_id="report-2024-06",
                    object_type="report",
                    role=PUBLICATION_ROLE,
                    expected_value="2024-06-15",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-06-2",
                    object_id="malware-glassmoth",
                    object_type="malware",
                    role="first_seen",
                    expected_value=None,
                    expected_precision=None,
                    expected_status="rejected",
                    should_emit=False,
                    expect_anomaly=ANOMALY_PUBDATE_CONFUSION,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-07-cve-disclosure-patch-exploited",
            title="Vulnerability disclosure, patch, and in-the-wild dates bound to CVE",
            category="vulnerability_dates",
            language="en",
            text=(
                "CVE-2024-50001 was publicly disclosed on 2024-02-10 and patched on 2024-02-20. "
                "Telemetry indicates CVE-2024-50001 was exploited in the wild since January 2024."
            ),
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("vuln-cve-2024-50001", "vulnerability", "CVE-2024-50001")],
            candidates=[
                CandidateClaim(
                    claim_id="c-07-1",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    object_name="CVE-2024-50001",
                    role="disclosure_date",
                    time_text="2024-02-10",
                    quote="CVE-2024-50001 was publicly disclosed on 2024-02-10",
                ),
                CandidateClaim(
                    claim_id="c-07-2",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    object_name="CVE-2024-50001",
                    role="patch_date",
                    time_text="2024-02-20",
                    quote="and patched on 2024-02-20",
                ),
                CandidateClaim(
                    claim_id="c-07-3",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    object_name="CVE-2024-50001",
                    role="exploited_in_wild_date",
                    time_text="exploited in the wild since January 2024",
                    quote="CVE-2024-50001 was exploited in the wild since January 2024",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-07-1",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    role="disclosure_date",
                    expected_value="2024-02-10",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-07-2",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    role="patch_date",
                    expected_value="2024-02-20",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-07-3",
                    object_id="vuln-cve-2024-50001",
                    object_type="vulnerability",
                    role="exploited_in_wild_date",
                    expected_value="2024-01",
                    expected_precision="month",
                    expected_status="verified",
                    should_emit=True,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-08-negated-temporal-claim",
            title="Negated temporal claims withheld from first_seen and sighting",
            category="negation_handling",
            language="en",
            text="VelvetRook had no activity observed since March 2023 and was never seen before 2021.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("actor-velvetrook", "threat-actor", "VelvetRook")],
            candidates=[
                CandidateClaim(
                    claim_id="c-08-1",
                    object_id="actor-velvetrook",
                    object_type="threat-actor",
                    object_name="VelvetRook",
                    role="first_seen",
                    time_text="March 2023",
                    quote="VelvetRook had no activity observed since March 2023",
                ),
                CandidateClaim(
                    claim_id="c-08-2",
                    object_id="actor-velvetrook",
                    object_type="threat-actor",
                    object_name="VelvetRook",
                    role=SIGHTING_ROLE,
                    time_text="2021",
                    quote="was never seen before 2021",
                    sighting_hint=True,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-08-1",
                    object_id="actor-velvetrook",
                    object_type="threat-actor",
                    role="first_seen",
                    expected_value="2023-03",
                    expected_precision="month",
                    expected_status="verified",
                    should_emit=False,
                    expect_negated=True,
                ),
                GoldExpectation(
                    expectation_id="e-08-2",
                    object_id="actor-velvetrook",
                    object_type="threat-actor",
                    role=SIGHTING_ROLE,
                    expected_value="2021",
                    expected_precision="year",
                    expected_status="rejected",
                    should_emit=False,
                    expect_negated=True,
                    expect_sighting_status=SIGHTING_REJECTED_NEGATED,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-09-inverted-last-before-first",
            title="Inverted last_seen < first_seen anomaly flagged as conflict",
            category="anomaly_detection",
            language="en",
            text="Operation Northglass was reported with first_seen June 2024 and last_seen March 2024.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("campaign-northglass", "campaign", "Operation Northglass")],
            candidates=[
                CandidateClaim(
                    claim_id="c-09-1",
                    object_id="campaign-northglass",
                    object_type="campaign",
                    object_name="Operation Northglass",
                    role="first_seen",
                    time_text="June 2024",
                    quote="first_seen June 2024",
                ),
                CandidateClaim(
                    claim_id="c-09-2",
                    object_id="campaign-northglass",
                    object_type="campaign",
                    object_name="Operation Northglass",
                    role="last_seen",
                    time_text="March 2024",
                    quote="last_seen March 2024",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-09-1",
                    object_id="campaign-northglass",
                    object_type="campaign",
                    role="first_seen",
                    expected_value="2024-06",
                    expected_precision="month",
                    expected_status="conflict",
                    should_emit=True,
                    expect_anomaly=ANOMALY_INVERTED_FIRST_LAST,
                ),
                GoldExpectation(
                    expectation_id="e-09-2",
                    object_id="campaign-northglass",
                    object_type="campaign",
                    role="last_seen",
                    expected_value="2024-03",
                    expected_precision="month",
                    expected_status="conflict",
                    should_emit=True,
                    expect_anomaly=ANOMALY_INVERTED_FIRST_LAST,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-10-french-date-phrasing",
            title="French phrasing including observé dès mars 2023 and il y a deux semaines",
            category="french_phrasing",
            language="fr",
            text=(
                "Le maliciel BiseNoire a été observé dès mars 2023 et sa dernière activité "
                "a été détectée le 14 avril 2024. Un relais c2.example.org a été observé il y a deux semaines."
            ),
            anchor=TemporalAnchor(value="2024-05-01", source="publication_meta", detail="datePublished"),
            objects=[
                ObjectRef("malware-bisenoire", "malware", "BiseNoire"),
                ObjectRef("infra-c2-fr", "infrastructure", "c2.example.org"),
            ],
            candidates=[
                CandidateClaim(
                    claim_id="c-10-1",
                    object_id="malware-bisenoire",
                    object_type="malware",
                    object_name="BiseNoire",
                    role="first_seen",
                    time_text="observé dès mars 2023",
                    quote="BiseNoire a été observé dès mars 2023",
                ),
                CandidateClaim(
                    claim_id="c-10-2",
                    object_id="malware-bisenoire",
                    object_type="malware",
                    object_name="BiseNoire",
                    role="last_seen",
                    time_text="le 14 avril 2024",
                    quote="sa dernière activité a été détectée le 14 avril 2024",
                ),
                CandidateClaim(
                    claim_id="c-10-3",
                    object_id="infra-c2-fr",
                    object_type="infrastructure",
                    object_name="c2.example.org",
                    role=SIGHTING_ROLE,
                    time_text="il y a deux semaines",
                    quote="Un relais c2.example.org a été observé il y a deux semaines",
                    sighting_hint=True,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-10-1",
                    object_id="malware-bisenoire",
                    object_type="malware",
                    role="first_seen",
                    expected_value="2023-03",
                    expected_precision="month",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-10-2",
                    object_id="malware-bisenoire",
                    object_type="malware",
                    role="last_seen",
                    expected_value="2024-04-14",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-10-3",
                    object_id="infra-c2-fr",
                    object_type="infrastructure",
                    role=SIGHTING_ROLE,
                    expected_value="2024-04-17",
                    expected_precision="day",
                    expected_status="verified",
                    should_emit=True,
                    expect_sighting_status=SIGHTING_REPORT_STATED,
                    expect_relative_anchored=True,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-11-instant-offset-faithful-export",
            title="Offset-aware instant exported natively under faithful mode",
            category="faithful_export",
            language="en",
            text="Sensor logs recorded and observed 203.0.113.42 at 2024-05-10T14:32:00+02:00.",
            anchor=TemporalAnchor(value="2024-06-15", source="publication_meta", detail="datePublished"),
            objects=[ObjectRef("ind-203-instant", "indicator", "203.0.113.42")],
            candidates=[
                CandidateClaim(
                    claim_id="c-11-1",
                    object_id="ind-203-instant",
                    object_type="indicator",
                    object_name="203.0.113.42",
                    role=SIGHTING_ROLE,
                    time_text="2024-05-10T14:32:00+02:00",
                    quote="Sensor logs recorded and observed 203.0.113.42 at 2024-05-10T14:32:00+02:00",
                    sighting_hint=True,
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-11-1",
                    object_id="ind-203-instant",
                    object_type="indicator",
                    role=SIGHTING_ROLE,
                    expected_value="2024-05-10T14:32:00+02:00",
                    expected_precision="instant",
                    expected_status="verified",
                    should_emit=True,
                    expect_sighting_status=SIGHTING_REPORT_STATED,
                    expect_native_export=True,
                ),
            ],
        ),
        TemporalScenario(
            scenario_id="sc-12-weak-anchor-and-coarse-equality",
            title="Weak file-metadata anchor withheld; coarse equal bounds compatible",
            category="anchor_and_bounds",
            language="en",
            text=(
                "Operation Static was active with first_seen 2022 and last_seen 2022. "
                "A related beacon was seen last month according to an undated draft."
            ),
            anchor=TemporalAnchor(value="2024-06-15", source="file_metadata", detail="PDF CreationDate"),
            objects=[
                ObjectRef("campaign-static", "campaign", "Operation Static"),
                ObjectRef("infra-beacon", "infrastructure", "beacon.example.net"),
            ],
            candidates=[
                CandidateClaim(
                    claim_id="c-12-1",
                    object_id="campaign-static",
                    object_type="campaign",
                    object_name="Operation Static",
                    role="first_seen",
                    time_text="2022",
                    quote="first_seen 2022",
                ),
                CandidateClaim(
                    claim_id="c-12-2",
                    object_id="campaign-static",
                    object_type="campaign",
                    object_name="Operation Static",
                    role="last_seen",
                    time_text="2022",
                    quote="last_seen 2022",
                ),
                CandidateClaim(
                    claim_id="c-12-3",
                    object_id="infra-beacon",
                    object_type="infrastructure",
                    object_name="beacon.example.net",
                    role="last_seen",
                    time_text="last month",
                    quote="A related beacon was seen last month",
                ),
            ],
            expectations=[
                GoldExpectation(
                    expectation_id="e-12-1",
                    object_id="campaign-static",
                    object_type="campaign",
                    role="first_seen",
                    expected_value="2022",
                    expected_precision="year",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-12-2",
                    object_id="campaign-static",
                    object_type="campaign",
                    role="last_seen",
                    expected_value="2022",
                    expected_precision="year",
                    expected_status="verified",
                    should_emit=True,
                ),
                GoldExpectation(
                    expectation_id="e-12-3",
                    object_id="infra-beacon",
                    object_type="infrastructure",
                    role="last_seen",
                    expected_value=None,
                    expected_precision="month",
                    expected_status="unresolved",
                    should_emit=False,
                    notes="File metadata must not resolve relative expressions.",
                ),
            ],
        ),
    ]
    return scenarios


# ── End-to-end 3-dimension scoring engine ─────────────────────────────────────


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 1.0


def _score_one_scenario(
    scenario: TemporalScenario,
    *,
    export_mode: str,
) -> tuple[ScenarioResult, dict[str, int]]:
    evaluated = [
        evaluate_candidate(cand, scenario.text, scenario.anchor, export_mode=export_mode)
        for cand in scenario.candidates
    ]
    anomalies_detected = detect_object_anomalies(evaluated, export_mode=export_mode)
    for claim in evaluated:
        for flag in claim.anomaly_flags:
            if flag not in anomalies_detected:
                anomalies_detected.append(flag)
    anomalies_detected = sorted(set(anomalies_detected))

    # Match each gold expectation to the best available evaluated claim using
    # deterministic tie-breaking so permutation order never changes metrics.
    used_claim_indices: set[int] = set()
    outcomes: list[dict[str, Any]] = []
    counters: dict[str, int] = defaultdict(int)

    for exp in scenario.expectations:
        best_idx: int | None = None
        best_rank: tuple[int, int, int, int, int, str] | None = None
        for idx, claim in enumerate(evaluated):
            if idx in used_claim_indices:
                continue
            obj_match = int(claim.object_id == exp.object_id and claim.object_type == exp.object_type)
            role_match = int(claim.role == exp.role)
            val_match = int(
                claim.value == exp.expected_value and claim.precision == exp.expected_precision
            )
            sight_match = int(
                exp.expect_sighting_status is None
                or claim.sighting_status == exp.expect_sighting_status
            )
            neg_match = int(claim.negated == exp.expect_negated)
            score_key = (
                obj_match + role_match + val_match,
                obj_match,
                role_match,
                val_match,
                sight_match + neg_match,
                claim.claim_id,
            )
            if best_rank is None or score_key > best_rank:
                best_rank = score_key
                best_idx = idx

        matched_claim = evaluated[best_idx] if best_idx is not None else None
        if best_idx is not None and matched_claim is not None:
            used_claim_indices.add(best_idx)

        val_ok = bool(
            matched_claim is not None
            and matched_claim.value == exp.expected_value
            and matched_claim.precision == exp.expected_precision
        )
        # For rejected expectations (no emitted value), accepting None/unemitted value is correct.
        if not exp.should_emit and exp.expected_value is None and matched_claim is not None:
            val_ok = not matched_claim.accepted and matched_claim.status == exp.expected_status

        role_ok = bool(matched_claim is not None and matched_claim.role == exp.role)
        bind_ok = bool(
            matched_claim is not None
            and matched_claim.object_id == exp.object_id
            and matched_claim.object_type == exp.object_type
        )
        status_ok = bool(matched_claim is not None and matched_claim.status == exp.expected_status)
        neg_ok = bool(matched_claim is not None and matched_claim.negated == exp.expect_negated)
        sight_ok = bool(
            exp.expect_sighting_status is None
            or (
                matched_claim is not None
                and matched_claim.sighting_status == exp.expect_sighting_status
            )
        )
        anom_ok = bool(
            exp.expect_anomaly is None
            or (
                matched_claim is not None
                and exp.expect_anomaly in matched_claim.anomaly_flags
            )
        )
        native_ok = bool(
            matched_claim is not None
            and (matched_claim.native_export_value is not None) == exp.expect_native_export
        )
        emit_ok = bool(matched_claim is not None and matched_claim.accepted == exp.should_emit)

        all_ok = (
            val_ok and role_ok and bind_ok and status_ok and neg_ok
            and sight_ok and anom_ok and native_ok and emit_ok
        )

        counters["exp_total"] += 1
        counters["val_ok"] += int(val_ok)
        counters["role_ok"] += int(role_ok)
        counters["bind_ok"] += int(bind_ok)
        if exp.should_emit and exp.expected_precision is not None:
            counters["prec_total"] += 1
            if (
                matched_claim is not None
                and matched_claim.precision == exp.expected_precision
                and not matched_claim.output_padding_detected
            ):
                counters["prec_ok"] += 1
        if exp.expect_sighting_status and exp.expect_sighting_status != SIGHTING_REPORT_STATED:
            counters["sight_rej_total"] += 1
            counters["sight_rej_ok"] += int(sight_ok and emit_ok)
        if exp.expect_negated:
            counters["neg_total"] += 1
            counters["neg_ok"] += int(neg_ok and emit_ok)
        if exp.expect_anomaly:
            counters["anom_total"] += 1
            counters["anom_ok"] += int(anom_ok)
        if scenario.language == "fr":
            counters["fr_total"] += 1
            counters["fr_ok"] += int(all_ok)
        if exp.expect_relative_anchored:
            counters["rel_total"] += 1
            counters["rel_ok"] += int(
                all_ok
                and matched_claim is not None
                and matched_claim.anchor_kind == "document"
            )

        if all_ok:
            counters["tp"] += 1
        else:
            counters["fn"] += 1

        outcomes.append(
            {
                "expectation_id": exp.expectation_id,
                "matched_claim_id": matched_claim.claim_id if matched_claim else None,
                "value_ok": val_ok,
                "role_ok": role_ok,
                "binding_ok": bind_ok,
                "status_ok": status_ok,
                "negation_ok": neg_ok,
                "sighting_ok": sight_ok,
                "anomaly_ok": anom_ok,
                "native_export_ok": native_ok,
                "emit_ok": emit_ok,
                "passed": all_ok,
            }
        )

    # Any unmatched accepted claim counts as a false positive.
    for idx, claim in enumerate(evaluated):
        if idx not in used_claim_indices and claim.accepted:
            counters["fp"] += 1

    fabricated_padding = sum(1 for c in evaluated if c.output_padding_detected)
    input_padding_detected = sum(1 for c in evaluated if c.input_padding_detected)
    ungrounded_sightings = sum(
        1
        for c in evaluated
        if c.is_sighting_candidate and c.accepted and c.sighting_status != SIGHTING_REPORT_STATED
    )
    sightings_rejected = sum(
        1
        for c in evaluated
        if c.is_sighting_candidate and c.sighting_status != SIGHTING_REPORT_STATED
    )
    pubdate_confusions = sum(
        1
        for c in evaluated
        if c.role == "first_seen" and c.accepted and c.pubdate_confusion_blocked
    )

    result = ScenarioResult(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        category=scenario.category,
        language=scenario.language,
        evaluated_claims=evaluated,
        expectation_outcomes=outcomes,
        anomalies_detected=anomalies_detected,
        true_positives=counters["tp"],
        false_positives=counters["fp"],
        false_negatives=counters["fn"],
        fabricated_padding_count=fabricated_padding,
        ungrounded_sighting_count=ungrounded_sightings,
        pubdate_confusion_count=pubdate_confusions,
        input_padding_violations_detected=input_padding_detected,
        sightings_rejected_count=sightings_rejected,
    )
    return result, counters


def _aggregate_metrics(results: list[ScenarioResult], per_counters: list[dict[str, int]]) -> dict[str, Any]:
    totals: Counter[str] = Counter()
    for c in per_counters:
        totals.update(c)
    tp = totals["tp"]
    fp = totals["fp"]
    fn = totals["fn"]
    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {
        "expectation_count": totals["exp_total"],
        "value_accuracy": _safe_ratio(totals["val_ok"], totals["exp_total"]),
        "precision_preservation_rate": _safe_ratio(totals["prec_ok"], totals["prec_total"]),
        "role_accuracy": _safe_ratio(totals["role_ok"], totals["exp_total"]),
        "binding_accuracy": _safe_ratio(totals["bind_ok"], totals["exp_total"]),
        "end_to_end_precision": precision,
        "end_to_end_recall": recall,
        "end_to_end_f1": f1,
        "fabricated_padding_count": sum(r.fabricated_padding_count for r in results),
        "input_padding_violations_detected": sum(r.input_padding_violations_detected for r in results),
        "ungrounded_sighting_count": sum(r.ungrounded_sighting_count for r in results),
        "sightings_rejected_count": sum(r.sightings_rejected_count for r in results),
        "sighting_rejection_accuracy": _safe_ratio(totals["sight_rej_ok"], totals["sight_rej_total"]),
        "negation_handling_accuracy": _safe_ratio(totals["neg_ok"], totals["neg_total"]),
        "anomaly_detection_accuracy": _safe_ratio(totals["anom_ok"], totals["anom_total"]),
        "pubdate_confusion_count": sum(r.pubdate_confusion_count for r in results),
        "french_date_accuracy": _safe_ratio(totals["fr_ok"], totals["fr_total"]),
        "relative_resolution_accuracy": _safe_ratio(totals["rel_ok"], totals["rel_total"]),
        "val_ok": totals["val_ok"],
        "role_ok": totals["role_ok"],
        "bind_ok": totals["bind_ok"],
    }


def evaluate_temporal_non_relations(
    input_path: str | Path | None = None,
    *,
    seed: int = DEFAULT_SEED,
    export_mode: str = DEFAULT_EXPORT_MODE,
    repo_root: Path | None = None,
) -> TemporalEvalReport:
    """Run the complete offline non-relation temporal evaluation harness (#957).

    Evaluates bundled synthetic scenarios when ``input_path`` is ``None`` or
    loads and validates an archived JSON payload otherwise.  Verifies
    permutation invariance with ``random.Random(seed)``.
    """
    if export_mode not in EXPORT_MODES:
        raise ValueError(f"Unsupported export_mode {export_mode!r}; expected one of {EXPORT_MODES}")

    if input_path is None:
        scenarios = build_synthetic_scenarios()
        source = EVALUATION_SOURCE_SYNTHETIC
        dataset_version = DEFAULT_SYNTHETIC_DATASET_VERSION
    else:
        scenarios, dataset_version = load_scenarios_from_json(Path(input_path))
        source = EVALUATION_SOURCE_ARCHIVE

    results: list[ScenarioResult] = []
    per_counters: list[dict[str, int]] = []
    for scenario in scenarios:
        res, cnt = _score_one_scenario(scenario, export_mode=export_mode)
        results.append(res)
        per_counters.append(cnt)

    agg = _aggregate_metrics(results, per_counters)

    # Verify deterministic order invariance by shuffling scenarios and candidate lists.
    rng = random.Random(seed)  # noqa: S311
    shuffled_scenarios = [
        TemporalScenario(
            scenario_id=sc.scenario_id,
            title=sc.title,
            category=sc.category,
            language=sc.language,
            text=sc.text,
            anchor=sc.anchor,
            objects=list(sc.objects),
            candidates=rng.sample(sc.candidates, len(sc.candidates)),
            expectations=rng.sample(sc.expectations, len(sc.expectations)),
            notes=sc.notes,
        )
        for sc in rng.sample(scenarios, len(scenarios))
    ]
    shuf_results: list[ScenarioResult] = []
    shuf_counters: list[dict[str, int]] = []
    for sc in shuffled_scenarios:
        res, cnt = _score_one_scenario(sc, export_mode=export_mode)
        shuf_results.append(res)
        shuf_counters.append(cnt)
    shuf_agg = _aggregate_metrics(shuf_results, shuf_counters)
    order_invariant = agg == shuf_agg

    category_stats: dict[str, dict[str, Any]] = {}
    for res, cnt in zip(results, per_counters, strict=True):
        entry = category_stats.setdefault(
            res.category,
            {"scenarios": 0, "expectations": 0, "tp": 0, "fp": 0, "fn": 0},
        )
        entry["scenarios"] += 1
        entry["expectations"] += cnt["exp_total"]
        entry["tp"] += cnt["tp"]
        entry["fp"] += cnt["fp"]
        entry["fn"] += cnt["fn"]

    exp_total = agg["expectation_count"]
    dimension_scores = [
        DimensionScore("date_value_normalization", agg["val_ok"], exp_total, agg["value_accuracy"]),
        DimensionScore("role_attribution", agg["role_ok"], exp_total, agg["role_accuracy"]),
        DimensionScore("assertion_object_binding", agg["bind_ok"], exp_total, agg["binding_accuracy"]),
    ]

    annoctr_scope_gap = {
        "annoctr_time_scores": [
            "TIMEX3 detection",
            "date value normalization",
            "precision granularity",
            "DCT-anchored relative resolution",
        ],
        "missing_from_annoctr_time": [
            "object-level first_seen / last_seen bounds",
            "report-stated vs implied sighting grounding (ADR-0061)",
            "vulnerability disclosure_date / patch_date / exploited_in_wild_date",
            "temporal role attribution",
            "assertion-to-object binding",
            "negation suppression and inverted-bound anomalies",
            "publication_date vs first_seen separation",
            "faithful export gating",
        ],
    }

    return TemporalEvalReport(
        schema_version=SCHEMA_VERSION,
        evaluator_version=EVALUATOR_VERSION,
        source=source,
        dataset_version=dataset_version,
        seed=seed,
        export_mode=export_mode,
        real_llm_executed=False,
        order_invariant=order_invariant,
        pipeline_temporal_contract=inspect_pipeline_temporal_contract(repo_root),
        scenario_count=len(scenarios),
        expectation_count=exp_total,
        value_accuracy=agg["value_accuracy"],
        precision_preservation_rate=agg["precision_preservation_rate"],
        role_accuracy=agg["role_accuracy"],
        binding_accuracy=agg["binding_accuracy"],
        end_to_end_precision=agg["end_to_end_precision"],
        end_to_end_recall=agg["end_to_end_recall"],
        end_to_end_f1=agg["end_to_end_f1"],
        fabricated_padding_count=agg["fabricated_padding_count"],
        input_padding_violations_detected=agg["input_padding_violations_detected"],
        ungrounded_sighting_count=agg["ungrounded_sighting_count"],
        sightings_rejected_count=agg["sightings_rejected_count"],
        sighting_rejection_accuracy=agg["sighting_rejection_accuracy"],
        negation_handling_accuracy=agg["negation_handling_accuracy"],
        anomaly_detection_accuracy=agg["anomaly_detection_accuracy"],
        pubdate_confusion_count=agg["pubdate_confusion_count"],
        french_date_accuracy=agg["french_date_accuracy"],
        relative_resolution_accuracy=agg["relative_resolution_accuracy"],
        dimension_scores=dimension_scores,
        category_breakdown=category_stats,
        annoctr_scope_gap=annoctr_scope_gap,
        scenario_results=results,
        warnings=[] if order_invariant else ["Metric drift detected across shuffled seed run."],
    )


def render_markdown_report(report: TemporalEvalReport) -> str:
    """Render the evaluation report as a human-readable Markdown summary."""
    lines = [
        "# Non-Relation Temporal Evaluation Report (#957)",
        "",
        f"- **Dataset:** `{report.dataset_version}` (`{report.source}`)",
        f"- **Export mode:** `{report.export_mode}`",
        f"- **Seed:** `{report.seed}` (`order_invariant={report.order_invariant}`)",
        f"- **Offline mode:** `real_llm_executed={report.real_llm_executed}`",
        f"- **Scenarios / expectations:** `{report.scenario_count}` / `{report.expectation_count}`",
        "",
        "## Aggregate metrics",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| `value_accuracy` | `{report.value_accuracy:.4f}` |",
        f"| `precision_preservation_rate` | `{report.precision_preservation_rate:.4f}` |",
        f"| `role_accuracy` | `{report.role_accuracy:.4f}` |",
        f"| `binding_accuracy` | `{report.binding_accuracy:.4f}` |",
        f"| `end_to_end_precision` | `{report.end_to_end_precision:.4f}` |",
        f"| `end_to_end_recall` | `{report.end_to_end_recall:.4f}` |",
        f"| `end_to_end_f1` | `{report.end_to_end_f1:.4f}` |",
        f"| `fabricated_padding_count` | `{report.fabricated_padding_count}` |",
        f"| `ungrounded_sighting_count` | `{report.ungrounded_sighting_count}` |",
        f"| `sighting_rejection_accuracy` | `{report.sighting_rejection_accuracy:.4f}` |",
        f"| `negation_handling_accuracy` | `{report.negation_handling_accuracy:.4f}` |",
        f"| `anomaly_detection_accuracy` | `{report.anomaly_detection_accuracy:.4f}` |",
        f"| `pubdate_confusion_count` | `{report.pubdate_confusion_count}` |",
        f"| `french_date_accuracy` | `{report.french_date_accuracy:.4f}` |",
        f"| `relative_resolution_accuracy` | `{report.relative_resolution_accuracy:.4f}` |",
        "",
        "## 3-dimension scoring",
        "",
        "| Dimension | Correct | Total | Accuracy |",
        "| --- | ---: | ---: | ---: |",
    ]
    for dim in report.dimension_scores:
        lines.append(
            f"| `{dim.dimension}` | `{dim.correct}` | `{dim.total}` | `{dim.accuracy:.4f}` |"
        )
    lines.extend(
        [
            "",
            "## Scenario summary",
            "",
            "| Scenario | Category | Lang | TP | FP | FN | Anomalies |",
            "| --- | --- | --- | ---: | ---: | ---: | --- |",
        ]
    )
    for res in report.scenario_results:
        anoms = ", ".join(res.anomalies_detected) if res.anomalies_detected else "-"
        lines.append(
            f"| `{res.scenario_id}` | `{res.category}` | `{res.language}` | "
            f"{res.true_positives} | {res.false_positives} | {res.false_negatives} | `{anoms}` |"
        )
    lines.append("")
    return "\n".join(lines)
