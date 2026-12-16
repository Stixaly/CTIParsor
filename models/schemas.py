"""Entity, relationship and evidence schemas shared by the API and the pipeline.

EntityType is the list of entity types the pipeline emits, in three groups:
STIX cyber-observables, CVE and ATT&CK entities, and named STIX objects.
STIX_RELATIONSHIP_TYPES is the set of relationship verbs accepted for an edge;
the pipeline's STIX builder and the relationship routes of the API both read
it. EvidenceLabel grades how well a source supports a claim. RawEntity is what
the extraction stages return for one entity, with its evidence quote kept
apart from its context (ADR-0028).
"""
import json
import logging
from enum import Enum

from pydantic import BaseModel, field_validator

logger = logging.getLogger(__name__)


class EntityType(str, Enum):
    # ── STIX SCOs — cyber-observables ────────────────────────────────────────
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    MAC_ADDR = "mac_addr"          # mac-addr SCO
    ASN = "asn"                    # autonomous-system SCO
    FILE = "file"                  # file SCO (path / filename)
    REGISTRY_KEY = "registry_key"  # windows-registry-key SCO
    MUTEX = "mutex"                # mutex SCO
    COMMAND_LINE = "command_line"  # process SCO
    NETWORK_TRAFFIC = "network_traffic"  # network-traffic SCO
    USER_ACCOUNT = "user_account"  # user-account SCO
    # ── CVE / Vulnerability ───────────────────────────────────────────────────
    CVE = "cve"                    # vulnerability SDO (CVE id)
    # ── ATT&CK TTPs ───────────────────────────────────────────────────────────
    # TTP is the single category for all ATT&CK entities — it maps to the STIX 2.1
    # `attack-pattern` SDO (the only spec object for this concept).  The extractors
    # no longer emit TECHNIQUE/TACTIC/PROCEDURE; those are kept only for backward
    # compatibility with entities already stored in existing databases (Stage 4
    # still maps them to attack-pattern).  The tactic/technique distinction lives
    # in the entity's mitre_id (TA#### vs T####).
    TTP = "ttp"
    TECHNIQUE = "technique"        # deprecated — legacy rows only; → attack-pattern
    TACTIC = "tactic"             # deprecated — legacy rows only; → attack-pattern
    PROCEDURE = "procedure"        # deprecated — legacy rows only; → attack-pattern
    # ── Named SDOs ────────────────────────────────────────────────────────────
    MALWARE = "malware"
    THREAT_ACTOR = "threat_actor"  # threat-actor SDO
    INTRUSION_SET = "intrusion_set"  # intrusion-set SDO
    TOOL = "tool"
    CAMPAIGN = "campaign"
    INFRASTRUCTURE = "infrastructure"  # infrastructure SDO
    IDENTITY = "identity"          # identity SDO (org / individual)
    LOCATION = "location"          # location SDO
    INCIDENT = "incident"          # incident SDO (STIX 2.1)


# Canonical set of valid STIX 2.1 relationship (SRO) types.
#
# Single source of truth shared by the STIX builder (pipeline/stage4) and the
# manual relationship-editing API (api/routes/relationships).  Keeping these in
# one place prevents the two from drifting: a reviewer must be able to add any
# verb the pipeline itself can emit, otherwise valid edges like
# "communicates-with" or "beacons-to" get rejected with a 400.
STIX_RELATIONSHIP_TYPES: frozenset[str] = frozenset({
    # Delivery & execution
    "delivers", "drops", "downloads", "exploits",
    # Targeting & attribution
    "targets", "attributed-to", "originates-from", "authored-by", "impersonates",
    # Usages
    "uses", "controls", "has", "hosts", "owns",
    # Infrastructure / C2
    "compromises", "beacons-to", "communicates-with", "exfiltrates-to",
    # Detection & analysis
    "indicates", "based-on", "consists-of",
    "analysis-of", "static-analysis-of", "dynamic-analysis-of",
    "characterizes", "investigates",
    # Mitigation
    "mitigates", "remediates",
    # Location
    "located-at",
    # SCO-specific
    "resolves-to", "belongs-to",
    # Malware variants
    "variant-of",
    # Generic
    "duplicate-of", "derived-from", "related-to",
})


class EvidenceLabel(str, Enum):
    """How well a source supports a claim (NATO/Admiralty-style evidence grading).

    Applied to relationships (and, later, entities) so an analyst can tell a
    directly-observed fact from an LLM inference at the same confidence number.
    """
    OBSERVED = "observed"   # directly shown in telemetry/sample/log/screenshot — strongest
    REPORTED = "reported"   # the source states it (assertion-level)
    ASSESSED = "assessed"   # the source's analytical judgment
    INFERRED = "inferred"   # analyst/LLM conclusion combining multiple facts — weakest
    GAP      = "gap"        # unknown / not proven in the text


# ── Assertion status of a relationship (ADR-0119, issue #954) ────────────────
# EvidenceLabel above grades HOW WELL the source supports a claim.  The four
# enums below grade WHAT KIND of claim it is — polarity, modality, epoch,
# source — and are kept apart from EvidenceLabel on purpose: mixing them
# would break every reader of evidence_label (DB column, API, STIX custom
# property, frontend).

class AssertionPolarity(str, Enum):
    AFFIRMED = "affirmed"   # the text states the relationship
    DENIED   = "denied"     # the text denies it ("no evidence that X used Y")


class AssertionModality(str, Enum):
    CERTAIN      = "certain"       # stated as fact
    PROBABLE     = "probable"      # "likely", "probably", "appears to"
    HYPOTHETICAL = "hypothetical"  # "may", "might", "could", "possibly"


class AssertionEpoch(str, Enum):
    CURRENT = "current"
    PAST    = "past"        # "in 2019, X used Y" — the date itself stays in `times`


class AssertionSource(str, Enum):
    REPORT            = "report"             # the report itself says it
    NAMED_THIRD_PARTY = "named_third_party"  # "Vendor Z attributes Y to X"


# Cap of the two free-text qualifiers: they come from the report text
# (untrusted), so they are bounded before they reach the DB, the bundle or
# the frontend.
ASSERTION_TEXT_CAP = 200


class AssertionStatus(BaseModel):
    """The status of a relationship claim, as the text states it (ADR-0119).

    Every field defaults to the explicit neutral value, so an LLM answer that
    omits the whole object still validates: the default is affirmed / certain
    / current / report, and the caller counts it (llm_stats
    `rel_assertion_defaulted`) instead of guessing.
    """
    polarity: AssertionPolarity = AssertionPolarity.AFFIRMED
    modality: AssertionModality = AssertionModality.CERTAIN
    # The exact word of the text that carries the modality ("may", "likely").
    # Required to appear in evidence_text when modality is not certain.
    modality_word: str | None = None
    epoch: AssertionEpoch = AssertionEpoch.CURRENT
    source: AssertionSource = AssertionSource.REPORT
    # The named party when source is named_third_party ("Vendor Z").
    source_name: str | None = None

    @field_validator("modality_word", "source_name")
    @classmethod
    def _cap_text(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = v.strip()
        if not v:
            return None
        return v[:ASSERTION_TEXT_CAP]


def coerce_assertion(value: object) -> AssertionStatus:
    """An LLM/JSON value as an AssertionStatus.  Anything unreadable falls back
    to the explicit default, field by field — a malformed status must never
    discard an otherwise-valid relationship (the same rule as
    evidence_label).  A bare string is read as a polarity ("denied")."""
    if isinstance(value, AssertionStatus):
        return value
    if isinstance(value, str):
        try:
            return AssertionStatus(polarity=AssertionPolarity(value.strip().lower()))
        except ValueError:
            return AssertionStatus()
    if not isinstance(value, dict):
        return AssertionStatus()
    kwargs: dict = {}
    for key, enum_cls in (("polarity", AssertionPolarity), ("modality", AssertionModality),
                          ("epoch", AssertionEpoch), ("source", AssertionSource)):
        raw = value.get(key)
        if isinstance(raw, str):
            try:
                kwargs[key] = enum_cls(raw.strip().lower())
            except ValueError:
                pass
    for key in ("modality_word", "source_name"):
        raw = value.get(key)
        if isinstance(raw, str) and raw.strip():
            kwargs[key] = raw
    try:
        return AssertionStatus(**kwargs)
    except ValueError:
        return AssertionStatus()


def assertion_to_json(assertion: AssertionStatus | None) -> str | None:
    """The status as a JSON object for storage.  None when there is none."""
    if assertion is None:
        return None
    return json.dumps(assertion.model_dump(mode="json", exclude_none=True))


def assertion_from_json(raw: str | None) -> AssertionStatus:
    """Read a stored status.  Missing, invalid JSON or an invalid value gives
    the explicit default (a row written before v0028, or an LLM answer that
    carried no status) — never an error, and logged when the stored value was
    present but unreadable."""
    if not raw:
        return AssertionStatus()
    try:
        parsed = json.loads(raw)
    except ValueError:
        logger.warning("assertion_json is not valid JSON; the default status is used")
        return AssertionStatus()
    return coerce_assertion(parsed)


class Mention(BaseModel):
    """One occurrence of an entity in the report's ORIGINAL text (#966).

    `start`/`end` are character offsets into the report text as ingested
    (inclusive/exclusive), so `report_text[start:end]` is the mention as
    written.  They are None for a mention whose chunk→document mapping
    failed: `mapped` False says so, and `sentence` keeps the chunk-local
    wording — a position is never invented.  `sentence` is the whole
    sentence the span sits in, for display as evidence.
    """
    start: int | None = None
    end: int | None = None
    sentence: str = ""
    mapped: bool = True


class RawEntity(BaseModel):
    value: str
    entity_type: EntityType
    context: str = ""
    confidence: float = 1.0
    mitre_id: str | None = None
    # Origin of this entity — used as the 'source' column in the DB
    # "ioc"       = regex/spaCy pattern match (Stage 2)
    # "gazetteer" = MITRE name dictionary match (Stage 2b)
    # "llm"       = LLM extraction (Stage 3)
    source: str = "ioc"
    # ADR-0028 — evidence, kept separate from `context`.  `context` is a summary
    # the extractor writes and is NOT locatable in the report (36.8% measured);
    # `evidence_text` is a verbatim quote and `evidence_start` its resolved
    # offset into the report, or None when the quote could not be located.
    # An unlocatable quote demotes the grade, it never drops the entity: 99.4%
    # of unlocatable contexts were paraphrases of real content, not inventions.
    evidence_text: str | None = None
    evidence_label: EvidenceLabel | None = None
    evidence_start: int | None = None
    # The form the report wrote the value in, when it differs from `value`
    # ("evil-c2[.]com/gate.php" for the value "evil-c2.com/gate.php"): Stage 4
    # keeps it on the STIX Indicator as x_ctiparsor_written (#1006).  None when
    # the value is the written form.  Not a DB column: finalize re-derives it
    # from the report text.
    written: str | None = None
    # #966 — every mention of the entity in the report's ORIGINAL text, as
    # spans (see Mention).  Filled by the extractor that found the entity when
    # it knows exact offsets (gazetteer, CyNER, GLiNER), else by one document-
    # level pass over the report (regex IoCs, LLM names).  Empty when the
    # value does not appear in the text at all (an LLM name without a
    # citation): "no proof" stays visible, a position is never invented.
    mentions: list[Mention] = []
