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
import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, field_validator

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


def assertion_doubt(modality: object, source: object) -> int:
    """How far a claim is from a plain statement of the report (ADR-0156): 0 for "X uses Y".  The certainty
    counts first, then who says it.  Takes the enum members or their values."""
    modalities = [m.value for m in AssertionModality]      # from certain to hypothetical
    value = str(getattr(modality, "value", modality))
    third_party = str(getattr(source, "value", source)) == AssertionSource.NAMED_THIRD_PARTY.value
    return 2 * (modalities.index(value) if value in modalities else 0) + third_party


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


#: What places a claim in time.  The past tense alone does not: reports are written in it.  The year of a CVE id is
#: no date.  The words are English and French; a year is read in any language.
_TIME_CUE = re.compile(r"(?<![0-9A-Za-z_])(?:(?:19|20)\d\ds?|previously|formerly|historically|in the past|no longer"
                       r"|used to be|until|earlier|former|years ago|once used|stopped using|ceased|discontinued"
                       r"|abandoned|since (?:been )?replaced"
                       r"|auparavant|autrefois|jadis|naguère|précédemment|antérieurement|anciennement|historiquement"
                       r"|par le passé|dans le passé|antérieure?s?|ancien(?:ne)?s?|abandonnée?s?|depuis remplacée?s?"
                       r"|cess(?:é|a)|arrêté(?= d(?:e |['’]))"
                       r"|jusqu['’](?:en|aux?|à (?:la|sa|son|leur|cette|ce que|l(?=['’])))"
                       r"|n(?:e |['’])(?:[slmt]['’]|(?:en|y|se|le|la|les) )?\w+ plus)"
                       r"(?![0-9A-Za-zÀ-ÿ_])", re.IGNORECASE)
_CVE_ID = re.compile(r"CVE\W{1,3}\d{4}\W\d{4,}", re.IGNORECASE)


def epoch_backed_by(assertion: AssertionStatus, sentence: str) -> AssertionStatus:
    """The status with `past` kept only when the quoted sentence places the claim in time (#954); `current`, the
    default, otherwise.  The claim itself is never held for this: only a wrong mark is removed."""
    if assertion.epoch != AssertionEpoch.PAST or _TIME_CUE.search(_CVE_ID.sub(" ", sentence)):
        return assertion
    return assertion.model_copy(update={"epoch": AssertionEpoch.CURRENT})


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


# ── STIX 2.1 open vocabularies for the governed object properties (ADR-0139, #975) ──
#
# The allowed values are the STIX 2.1 open vocabularies exactly as the stix2
# library ships them (`stix2.v21.vocab`), plus the producer extensions in
# STIX_OV_EXTENSIONS that the open-vocabulary rule allows and CTI text needs
# ("financially motivated" is the most common actor description, and STIX 2.1's
# motivation-ov has no financial value; "written in Rust" is among the most
# common language descriptions, and STIX 2.1's implementation-language-ov
# omits rust).  tests/test_issue_975.py pins these lists to
# stix2.v21.vocab ∪ STIX_OV_EXTENSIONS, so a stix2 upgrade that moves a
# vocabulary fails the test instead of silently widening the LLM schema.
#
# The vocabularies are OPEN: a producer may add values.  The pipeline never
# does beyond the extensions below — the deterministic lexicon and the closed
# LLM question both constrain to these lists.

_MALWARE_TYPE_OV = frozenset({
    "adware", "backdoor", "bot", "bootkit", "ddos", "downloader", "dropper",
    "exploit-kit", "keylogger", "ransomware", "remote-access-trojan",
    "resource-exploitation", "rogue-security-software", "rootkit",
    "screen-capture", "spyware", "trojan", "unknown", "virus", "webshell",
    "wiper", "worm",
})
_MALWARE_CAPABILITY_OV = frozenset({
    "accesses-remote-machines", "anti-debugging", "anti-disassembly",
    "anti-emulation", "anti-memory-forensics", "anti-sandbox", "anti-vm",
    "captures-input-peripherals", "captures-output-peripherals",
    "captures-system-state-data", "cleans-traces-of-infection", "commits-fraud",
    "communicates-with-c2", "compromises-data-availability",
    "compromises-data-integrity", "compromises-system-availability",
    "controls-local-machine", "degrades-security-software",
    "degrades-system-updates", "determines-c2-server", "emails-spam",
    "escalates-privileges", "evades-av", "exfiltrates-data", "fingerprints-host",
    "hides-artifacts", "hides-executing-code", "infects-files",
    "infects-remote-machines", "installs-other-components",
    "persists-after-system-reboot", "prevents-artifact-access",
    "prevents-artifact-deletion", "probes-network-environment", "self-modifies",
    "steals-authentication-credentials", "violates-system-operational-integrity",
})
_IMPLEMENTATION_LANGUAGE_OV = frozenset({
    "applescript", "bash", "c", "c++", "c#", "go", "java", "javascript", "lua",
    "objective-c", "perl", "php", "powershell", "python", "ruby", "scala",
    "swift", "typescript", "visual-basic", "x86-32", "x86-64",
})
_PROCESSOR_ARCHITECTURE_OV = frozenset({
    "alpha", "arm", "ia-64", "mips", "powerpc", "sparc", "x86", "x86-64",
})
_THREAT_ACTOR_TYPE_OV = frozenset({
    "activist", "competitor", "crime-syndicate", "criminal", "hacker",
    "insider-accidental", "insider-disgruntled", "nation-state",
    "sensationalist", "spy", "terrorist", "unknown",
})
_MOTIVATION_OV = frozenset({
    "accidental", "coercion", "dominance", "ideology", "notoriety",
    "organizational-gain", "personal-gain", "personal-satisfaction", "revenge",
    "unpredictable",
})
_SOPHISTICATION_OV = frozenset({
    "none", "minimal", "intermediate", "advanced", "expert", "innovator",
    "strategic",
})
_RESOURCE_LEVEL_OV = frozenset({
    "individual", "club", "contest", "team", "organization", "government",
})
_THREAT_ACTOR_ROLE_OV = frozenset({
    "agent", "director", "independent", "infrastructure-architect",
    "infrastructure-operator", "malware-author", "sponsor",
})
_TOOL_TYPE_OV = frozenset({
    "denial-of-service", "exploitation", "information-gathering",
    "network-capture", "credential-exploitation", "remote-access",
    "vulnerability-scanning", "unknown",
})
_INDICATOR_TYPE_OV = frozenset({
    "anomalous-activity", "anonymization", "benign", "compromised",
    "malicious-activity", "attribution", "unknown",
})
# The mitre-attack kill chain phases an indicator can be situated in; a value
# is written as "mitre-attack/<phase>" and expanded to a KillChainPhase.
_KILL_CHAIN_PHASE_OV = frozenset({
    "initial-access", "execution", "persistence", "privilege-escalation",
    "defense-evasion", "credential-access", "discovery", "lateral-movement",
    "collection", "command-and-control", "exfiltration", "impact",
})

#: Producer extensions to the STIX 2.1 open vocabularies (ADR-0139 point 6):
#: the only values the pipeline may write outside `stix2.v21.vocab`.
STIX_OV_EXTENSIONS: dict[str, frozenset[str]] = {
    "primary_motivation": frozenset({"financial-gain", "espionage"}),
    "secondary_motivations": frozenset({"financial-gain", "espionage"}),
    "implementation_languages": frozenset({"rust"}),
}

#: STIX property -> the values it may carry (open vocabulary ∪ extensions).
#: `goals` is free text (STIX has no vocabulary for it): any non-empty value
#: with a located citation is accepted.  `is_family` is boolean, answered as
#: the strings "true"/"false".
PROPERTY_VOCAB: dict[str, frozenset[str]] = {
    "malware_types": _MALWARE_TYPE_OV,
    "capabilities": _MALWARE_CAPABILITY_OV,
    "implementation_languages": _IMPLEMENTATION_LANGUAGE_OV | STIX_OV_EXTENSIONS["implementation_languages"],
    "architecture_execution_envs": _PROCESSOR_ARCHITECTURE_OV,
    "is_family": frozenset({"true", "false"}),
    "threat_actor_types": _THREAT_ACTOR_TYPE_OV,
    "primary_motivation": _MOTIVATION_OV | STIX_OV_EXTENSIONS["primary_motivation"],
    "secondary_motivations": _MOTIVATION_OV | STIX_OV_EXTENSIONS["secondary_motivations"],
    "sophistication": _SOPHISTICATION_OV,
    "resource_level": _RESOURCE_LEVEL_OV,
    "roles": _THREAT_ACTOR_ROLE_OV,
    "tool_types": _TOOL_TYPE_OV,
    "indicator_types": _INDICATOR_TYPE_OV,
    "kill_chain_phases": frozenset(f"mitre-attack/{p}" for p in _KILL_CHAIN_PHASE_OV),
}

#: The properties each STIX type may carry (ADR-0139 point 2).  `aliases` is
#: deliberately absent: it stays governed by ADR-0132 alone.  Each entry lists
#: only properties the STIX 2.1 schema of that type actually has — #1255: an
#: intrusion-set has no `threat_actor_types`/`sophistication`/`roles` (those
#: belong to threat-actor alone), and a guard test asserts every entry against
#: the target stix2.v21 class's `_properties` and the vendored JSON schema.
PROPERTIES_BY_STIX_TYPE: dict[str, tuple[str, ...]] = {
    "malware": ("malware_types", "capabilities", "implementation_languages",
                "architecture_execution_envs", "is_family"),
    "threat-actor": ("threat_actor_types", "primary_motivation", "secondary_motivations",
                     "sophistication", "resource_level", "roles", "goals"),
    "intrusion-set": ("primary_motivation", "secondary_motivations",
                      "resource_level", "goals"),
    "tool": ("tool_types",),
    "indicator": ("indicator_types", "kill_chain_phases"),
}

#: Every governed property, whatever the object type.
GOVERNED_PROPERTIES: frozenset[str] = frozenset(
    {p for props in PROPERTIES_BY_STIX_TYPE.values() for p in props}
)


class CitedValue(BaseModel):
    """One property value as the closed question answers it (ADR-0139):
    the value in the property's open vocabulary, and the report's sentence
    that states it — `citation` is required, never empty.  Extra keys are
    kept (`extra="allow"`) so the caller can count them instead of dropping
    them silently (point 7)."""
    model_config = ConfigDict(extra="allow")

    value: str
    citation: str

    @field_validator("value", "citation")
    @classmethod
    def _strip_non_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("value and citation must not be empty")
        return v


class ObjectPropertiesAnswer(BaseModel):
    """The closed question's answer for ONE named object (ADR-0139, #955):
    each governed property as a list of cited values (a scalar STIX property
    answers with at most one).  A property the report does not state is simply
    absent/empty — "non précisé" writes nothing.  `extra="allow"`: every field
    the model adds and this schema does not read is counted by
    `ignored_fields()` and bumped into llm_stats, never thrown away uncounted.
    """
    model_config = ConfigDict(extra="allow")

    # Every field is a list (a scalar STIX property answers with at most one
    # value): one uniform schema shape, one uniform enum patch per property.
    malware_types: list[CitedValue] = []
    capabilities: list[CitedValue] = []
    implementation_languages: list[CitedValue] = []
    architecture_execution_envs: list[CitedValue] = []
    is_family: list[CitedValue] = []
    threat_actor_types: list[CitedValue] = []
    primary_motivation: list[CitedValue] = []
    secondary_motivations: list[CitedValue] = []
    sophistication: list[CitedValue] = []
    resource_level: list[CitedValue] = []
    roles: list[CitedValue] = []
    goals: list[CitedValue] = []
    tool_types: list[CitedValue] = []
    indicator_types: list[CitedValue] = []
    kill_chain_phases: list[CitedValue] = []


def ignored_fields(answer: BaseModel) -> dict[str, int]:
    """{extra field name: occurrences} over a model parsed with extra="allow",
    recursing into nested models and lists.  ADR-0139 point 7: what the model
    rendered and the schema does not read is counted here, so the pipeline can
    bump llm_stats with it instead of dropping it silently."""
    counts: dict[str, int] = {}

    def _walk(node: object) -> None:
        if isinstance(node, BaseModel):
            for key in (node.model_extra or {}):
                counts[key] = counts.get(key, 0) + 1
            for value in node.__dict__.values():
                _walk(value)
            _walk(node.model_extra)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            for item in node.values():
                _walk(item)

    _walk(answer)
    return counts
