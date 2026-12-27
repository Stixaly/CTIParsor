"""Governed STIX object properties, each value with its citation (ADR-0139, #975 lot 2).

A malware, threat actor, tool or indicator ships with the properties the REPORT
states — `malware_types`, `is_family`, `primary_motivation`, `threat_actor_types`,
`tool_types`, `indicator_types`, `kill_chain_phases`, … — never with a value the
report does not give.  The common rule (ADR-0139 decision 1): a value is written
only with the sentence that says it, in the STIX 2.1 open vocabulary, and the
citation travels with the value in `x_ctiparsor_citations` on the object and in
the mapping ledger.  "Non précisé" writes nothing.

Two sources, in confidence order:

1. a deterministic lexicon (`_LEXICON`) matched on the object's mention
   sentences only, so "the backdoor" in a sentence that names Nightbell sets
   Nightbell's `malware_types` and nobody else's; the citation is the mention
   sentence itself, always in the report;
2. one closed question per entity (`object_property_infer`, injected into
   `build_stix_bundle` exactly like Stage 4c's inferer — `None` by default, so
   the mapping stays network-free unless a caller opts in and the TLP egress
   gate allows it, ADR-0097).  The answer schema is the pydantic model of
   `models/schemas.py` with each property's vocabulary patched in as an enum
   (#955); every value must cite a sentence that locates in the report or it
   is dropped and counted (`object_property_citation_unlocatable`), every
   out-of-vocabulary value is dropped and counted
   (`object_property_value_out_of_vocab`), and every extra field the model
   returns is counted (`object_property_ignored_field.<name>`), never thrown
   away silently.

`is_family` is required by STIX 2.1 on every Malware, so it defaults to True
(the family); it becomes False only on a cited "sample"/"variant" sentence.
`indicator_types` is no longer hardcoded: `malicious` role (#958) maps to
`malicious-activity` with the role's sentence, the lexicon and the question may
add values, each cited.

Per-property switch (ADR-0139 point 9): a property is on by default only when its
published precision on the annotated sample (#933) reaches PRECISION_MIN, and
none has one yet.  `OBJECT_PROPERTY_<NAME>=true` writes it anyway;
`OBJECT_PROPERTIES=false` disables the pass.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import Any

from api.logging_config import get_logger
from models.schemas import (
    GOVERNED_PROPERTIES,
    PROPERTIES_BY_STIX_TYPE,
    PROPERTY_VOCAB,
    CitedValue,
    ObjectPropertiesAnswer,
    ignored_fields,
)
from pipeline import llm_stats
from pipeline.env_flags import env_bool
from pipeline.evidence_span import stated_in, words
from pipeline.regex_safety import compile_pattern
from pipeline.stix_access import field

logger = get_logger(__name__)

#: The custom property carrying each value's citation on the STIX object.
CITATIONS_PROPERTY = "x_ctiparsor_citations"

#: Precision threshold fixed in advance (ADR-0139 point 9).
PRECISION_MIN = 0.80

#: The properties on by default: property -> its published precision, at least PRECISION_MIN.  Add one together with
#: the page of docs/eval/ that publishes the measure.
MEASURED_PRECISION: dict[str, float] = {}

#: A citation must be at least this many words to be verifiable in the report
#: (evidence_span refuses shorter quotes: a word or two matches anywhere).
_MIN_CITATION_WORDS = 3


def properties_enabled() -> bool:
    """Master switch of the pass: OBJECT_PROPERTIES=false disables it all."""
    return env_bool("OBJECT_PROPERTIES", default=True)


def property_enabled(prop: str) -> bool:
    """Per-property switch: OBJECT_PROPERTY_MALWARE_TYPES=true writes one property.  Without the variable, only a
    property measured at PRECISION_MIN or more is written (ADR-0139 point 9)."""
    measured = MEASURED_PRECISION.get(prop, 0.0) >= PRECISION_MIN
    return properties_enabled() and env_bool(f"OBJECT_PROPERTY_{prop.upper()}", default=measured)


# ── Deterministic lexicon ─────────────────────────────────────────────────────
#
# property -> ordered (pattern, value) rules, matched case-insensitively on the
# object's mention sentences.  RE2-safe (no lookaround); \b is a word boundary
# in both engines.  Only values of the property's vocabulary appear here.

def _rx(pattern: str):
    return compile_pattern(rf"(?i:{pattern})")


_LEXICON: dict[str, list[tuple[Any, str]]] = {
    "malware_types": [
        (_rx(r"ransomware"), "ransomware"),
        (_rx(r"remote[- ]access trojan|\brat\b"), "remote-access-trojan"),
        (_rx(r"backdoor"), "backdoor"),
        (_rx(r"\btrojan\b"), "trojan"),
        (_rx(r"\bworm\b"), "worm"),
        (_rx(r"\bbotnet\b|\bbot\b"), "bot"),
        (_rx(r"rootkit"), "rootkit"),
        (_rx(r"keylogg"), "keylogger"),
        (_rx(r"spyware"), "spyware"),
        (_rx(r"adware"), "adware"),
        (_rx(r"downloader"), "downloader"),
        (_rx(r"\bdropper\b"), "dropper"),
        (_rx(r"exploit[- ]kit"), "exploit-kit"),
        (_rx(r"\bddos\b"), "ddos"),
        (_rx(r"\bvirus\b"), "virus"),
        (_rx(r"webshell|web shell"), "webshell"),
        (_rx(r"\bwipe[rs]?\b|wiperware"), "wiper"),
        (_rx(r"bootkit"), "bootkit"),
        (_rx(r"screen[- ]capture"), "screen-capture"),
        (_rx(r"rogue security software"), "rogue-security-software"),
        (_rx(r"resource exploitation"), "resource-exploitation"),
    ],
    "is_family": [
        (_rx(r"\bsamples?\b|this variant|\bvariants?\b of|\bstrain\b|specific (sample|build|variant)"), "false"),
        (_rx(r"\bfamil(?:y|ies)\b"), "true"),
    ],
    "capabilities": [
        (_rx(r"communicates? with (a |an )?(c2|command and control)"), "communicates-with-c2"),
        (_rx(r"exfiltrat"), "exfiltrates-data"),
        (_rx(r"persist"), "persists-after-system-reboot"),
        (_rx(r"escalat\w* privileg"), "escalates-privileges"),
        (_rx(r"steal\w* (credentials|authentication)"
             r"|credential (theft|dumping|harvesting)"), "steals-authentication-credentials"),
        (_rx(r"evades? (av|antivirus)|bypasses? (av|antivirus)"), "evades-av"),
        (_rx(r"anti[- ]debug"), "anti-debugging"),
        (_rx(r"anti[- ]sandbox"), "anti-sandbox"),
        (_rx(r"anti[- ]vm|anti[- ]virtual"), "anti-vm"),
        (_rx(r"anti[- ]emul"), "anti-emulation"),
        (_rx(r"self[- ]modif"), "self-modifies"),
        (_rx(r"probes? (the )?network"), "probes-network-environment"),
        (_rx(r"fingerprint"), "fingerprints-host"),
        (_rx(r"infects? files"), "infects-files"),
        (_rx(r"installs? (other|additional) components"), "installs-other-components"),
        (_rx(r"hides? (its )?(executing code|artifacts)"), "hides-artifacts"),
        (_rx(r"keylog"), "captures-input-peripherals"),
        (_rx(r"captures? (input|keystrokes)"), "captures-input-peripherals"),
    ],
    "implementation_languages": [
        (_rx(r"\brust\b"), "rust"),
        (_rx(r"\bgolang\b|written in go\b|in go\b"), "go"),
        (_rx(r"\bpython\b"), "python"),
        (_rx(r"\bpowershell\b"), "powershell"),
        (_rx(r"\bjavascript\b"), "javascript"),
        (_rx(r"\btypescript\b"), "typescript"),
        (_rx(r"\bjava\b"), "java"),
        (_rx(r"\bc\+\+\b"), "c++"),
        (_rx(r"\bc#\b"), "c#"),
        (_rx(r"\bperl\b"), "perl"),
        (_rx(r"\bphp\b"), "php"),
        (_rx(r"\bruby\b"), "ruby"),
        (_rx(r"\bscala\b"), "scala"),
        (_rx(r"\bswift\b"), "swift"),
        (_rx(r"\bbash\b|shell script"), "bash"),
        (_rx(r"\blua\b"), "lua"),
        (_rx(r"applescript"), "applescript"),
        (_rx(r"objective-c"), "objective-c"),
        (_rx(r"visual basic|vb\.net"), "visual-basic"),
    ],
    "architecture_execution_envs": [
        (_rx(r"64[- ]bit|x86[- ]64|amd64"), "x86-64"),
        (_rx(r"\bx86\b|32[- ]bit"), "x86"),
        (_rx(r"\barm64\b|\barm\b"), "arm"),
        (_rx(r"\bmips\b"), "mips"),
        (_rx(r"powerpc"), "powerpc"),
        (_rx(r"\bsparc\b"), "sparc"),
        (_rx(r"ia-64|ia64"), "ia-64"),
        (_rx(r"\balpha\b"), "alpha"),
    ],
    "threat_actor_types": [
        (_rx(r"nation[- ]state|state[- ]sponsored|government[- ]backed"), "nation-state"),
        (_rx(r"crime syndicate|crime group"), "crime-syndicate"),
        (_rx(r"cybercriminals?|\bcriminal\b"), "criminal"),
        (_rx(r"hacktivis|activis"), "activist"),
        (_rx(r"terrorist"), "terrorist"),
        (_rx(r"disgruntled insider"), "insider-disgruntled"),
        (_rx(r"\binsider\b"), "insider-accidental"),
        (_rx(r"\bspy\b|espionage group"), "spy"),
        (_rx(r"competitor"), "competitor"),
        (_rx(r"\bhacker\b"), "hacker"),
        (_rx(r"sensationalist"), "sensationalist"),
    ],
    "primary_motivation": [
        (_rx(r"financially motivated|financial gain|for (financial )?profit"
             r"|monetary gain|lucrative"), "financial-gain"),
        (_rx(r"espionage|spying on behalf"), "espionage"),
        (_rx(r"hacktivism|ideological|ideology"), "ideology"),
        (_rx(r"notoriety|fame|publicity"), "notoriety"),
        (_rx(r"\brevenge\b"), "revenge"),
        (_rx(r"dominance"), "dominance"),
        (_rx(r"coercion|blackmail"), "coercion"),
        (_rx(r"personal gain"), "personal-gain"),
        (_rx(r"personal satisfaction"), "personal-satisfaction"),
        (_rx(r"organizational gain"), "organizational-gain"),
        (_rx(r"accidental"), "accidental"),
    ],
    "secondary_motivations": [
        (_rx(r"financially motivated|financial gain|for (financial )?profit"
             r"|monetary gain|lucrative"), "financial-gain"),
        (_rx(r"espionage|spying on behalf"), "espionage"),
        (_rx(r"hacktivism|ideological|ideology"), "ideology"),
        (_rx(r"notoriety|fame|publicity"), "notoriety"),
        (_rx(r"\brevenge\b"), "revenge"),
    ],
    "sophistication": [
        (_rx(r"\bexpert\b"), "expert"),
        (_rx(r"\binnovator\b|novel techniques"), "innovator"),
        (_rx(r"\badvanced\b|\belite\b|highly capable"), "advanced"),
        (_rx(r"\bstrategic\b"), "strategic"),
        (_rx(r"\bintermediate\b"), "intermediate"),
        (_rx(r"\bminimal\b|unsophisticated|low skill"), "minimal"),
    ],
    "resource_level": [
        (_rx(r"\bindividual\b"), "individual"),
        (_rx(r"\bclub\b"), "club"),
        (_rx(r"\bcontest\b"), "contest"),
        (_rx(r"\bteam\b"), "team"),
        (_rx(r"\borganization(?:al)?\b"), "organization"),
        (_rx(r"\bgovernment\b|\bstate[- ]backed\b"), "government"),
    ],
    "roles": [
        (_rx(r"malware author|develops? (the )?malware|writes? (the )?malware"), "malware-author"),
        (_rx(r"infrastructure architect"), "infrastructure-architect"),
        (_rx(r"infrastructure operator|operates (the )?infrastructure"), "infrastructure-operator"),
        (_rx(r"sponsor|funded by|financed by"), "sponsor"),
        (_rx(r"director|leader of the group"), "director"),
        (_rx(r"\bagent\b"), "agent"),
        (_rx(r"independent"), "independent"),
    ],
    "tool_types": [
        (_rx(r"remote access tool|\brat\b"), "remote-access"),
        (_rx(r"information gathering"), "information-gathering"),
        (_rx(r"network capture|sniff(?:er|ing)|packet capture"), "network-capture"),
        (_rx(r"vulnerability scanning|\bscanner\b"), "vulnerability-scanning"),
        (_rx(r"credential (exploitation|dumping|theft)"), "credential-exploitation"),
        (_rx(r"denial of service"), "denial-of-service"),
        (_rx(r"exploitation tool|\bexploit\b"), "exploitation"),
    ],
    "indicator_types": [
        (_rx(r"compromised"), "compromised"),
        (_rx(r"anonymization|anonymi[sz]ing (proxy|service)|\btor\b exit"), "anonymization"),
        (_rx(r"attribution"), "attribution"),
        (_rx(r"anomalous"), "anomalous-activity"),
    ],
    "kill_chain_phases": [
        (_rx(r"initial access"), "mitre-attack/initial-access"),
        (_rx(r"privilege escalation"), "mitre-attack/privilege-escalation"),
        (_rx(r"defense evasion"), "mitre-attack/defense-evasion"),
        (_rx(r"credential access"), "mitre-attack/credential-access"),
        (_rx(r"lateral movement"), "mitre-attack/lateral-movement"),
        (_rx(r"command and control|\bc2\b"), "mitre-attack/command-and-control"),
        (_rx(r"persistence|persist"), "mitre-attack/persistence"),
        (_rx(r"\bexecution\b"), "mitre-attack/execution"),
        (_rx(r"\bdiscovery\b"), "mitre-attack/discovery"),
        (_rx(r"\bcollection\b"), "mitre-attack/collection"),
        (_rx(r"exfiltration"), "mitre-attack/exfiltration"),
        (_rx(r"\bimpact\b"), "mitre-attack/impact"),
    ],
}


def citation_located(citation: str, report_text: str, text_words: str | None = None) -> bool:
    """Is `citation` a piece of the report, word for word (ADR-0139: a value
    without a locatable citation is not written)?  Fewer than 3 words is no
    quote: a word or two matches almost anywhere (evidence_span's rule)."""
    if not isinstance(citation, str) or not citation.strip():
        return False
    tw = text_words if text_words is not None else words(report_text)
    return stated_in(citation, tw, min_words=_MIN_CITATION_WORDS)


def _lexicon_values(stix_type: str, sentences: Sequence[str]) -> dict[str, dict[str, str]]:
    """{property: {value: first mention sentence that states it}} from the
    deterministic lexicon, restricted to `stix_type`'s governed properties."""
    out: dict[str, dict[str, str]] = {}
    for prop in PROPERTIES_BY_STIX_TYPE.get(stix_type, ()):
        if not property_enabled(prop):
            continue
        for pattern, value in _LEXICON.get(prop, ()):
            if value in out.get(prop, {}):
                continue
            for sentence in sentences:
                if pattern.search(sentence):
                    out.setdefault(prop, {})[value] = sentence
                    break
    return out


# ── The closed question (LLM tier) ────────────────────────────────────────────

_SYSTEM = """\
You are a strict CTI analyst.  You are given ONE named object of a threat report
and the report's own sentences that mention it.  For each property below, answer
ONLY with values the sentences state, each as {"value": ..., "citation": ...}
where citation is the EXACT sentence (copied character for character) that says
it.  A property the sentences do not state stays empty — "non précisé" writes
nothing, never invent.  Choose values only from the allowed list printed per
property.  Return ONLY valid JSON, no markdown fences.
"""


def property_question(name: str, stix_type: str, passages: Sequence[str]) -> tuple[str, str]:
    """(system, user) of the closed question for one entity (ADR-0139 point 3):
    the mention passages and the allowed values per governed property."""
    allowed = PROPERTIES_BY_STIX_TYPE.get(stix_type, ())
    lines = []
    for prop in allowed:
        vocab = PROPERTY_VOCAB.get(prop)
        values = "free text" if vocab is None else ", ".join(sorted(vocab))
        lines.append(f'  "{prop}": [{values}]')
    user = (
        f'Object: "{name}" (STIX type: {stix_type})\n\n'
        f"The report's sentences that mention it:\n"
        + "\n".join(f"- {p}" for p in passages)
        + "\n\nAnswer with a single JSON object, one key per property you can state:\n"
        + "\n".join(lines)
        + '\nExample: {"malware_types": [{"value": "ransomware", "citation": "…exact sentence…"}]}'
    )
    return _SYSTEM, user


def answer_schema() -> dict:
    """The per-call JSON schema of the closed question (#955): the pydantic
    model of models/schemas.py, each property's values patched in as an enum."""
    from pipeline.llm_parse import model_response_schema

    schema = model_response_schema(ObjectPropertiesAnswer, name="object_properties")
    for prop, prop_schema in schema["properties"].items():
        vocab = PROPERTY_VOCAB.get(prop)
        if vocab is None:            # goals: free text, no enum
            continue
        items = prop_schema.get("items", {})
        if "value" in items.get("properties", {}):
            items["properties"]["value"]["enum"] = sorted(vocab)
    return schema


def parse_property_answer(
    raw: str,
    stix_type: str,
    report_text: str,
) -> tuple[dict[str, dict[str, str]], dict[str, int]]:
    """Parse one closed-question answer into {property: {value: citation}}.

    Everything refused is counted, never dropped silently (ADR-0139 point 7):
    unparseable answer, out-of-vocabulary value, unlocatable citation, extra
    field.  Returns (props, counts); the caller bumps llm_stats with counts.
    Only `stix_type`'s governed properties are read.
    """
    counts: dict[str, int] = {}
    allowed = PROPERTIES_BY_STIX_TYPE.get(stix_type, ())
    if not raw or not raw.strip():
        return {}, {"answer_empty": 1}
    try:
        payload = json.loads(raw)
    except ValueError:
        return {}, {"answer_unparseable": 1}
    if not isinstance(payload, dict):
        return {}, {"answer_unparseable": 1}
    try:
        answer = ObjectPropertiesAnswer.model_validate(payload)
    except ValueError:
        return {}, {"answer_invalid": 1}
    for key, n in ignored_fields(answer).items():
        counts[f"ignored_field.{key}"] = counts.get(f"ignored_field.{key}", 0) + n

    text_words = words(report_text) if report_text else ""
    props: dict[str, dict[str, str]] = {}
    for prop in allowed:
        if not property_enabled(prop):
            continue
        raw_values: list[CitedValue] = []
        single = getattr(answer, prop, None)
        if isinstance(single, CitedValue):
            raw_values = [single]
        elif isinstance(single, list):
            raw_values = [v for v in single if isinstance(v, CitedValue)]
        vocab = PROPERTY_VOCAB.get(prop)
        for cv in raw_values:
            value = cv.value.strip()
            if vocab is not None and value not in vocab:
                counts["value_out_of_vocab"] = counts.get("value_out_of_vocab", 0) + 1
                continue
            if not citation_located(cv.citation, report_text, text_words):
                counts["citation_unlocatable"] = counts.get("citation_unlocatable", 0) + 1
                continue
            props.setdefault(prop, {}).setdefault(value, cv.citation.strip())
    return props, counts


def _bump(counts: Mapping[str, int]) -> None:
    for key, n in counts.items():
        llm_stats.bump(f"object_property_{key}", n)


# ── Collection over the bundle's objects ──────────────────────────────────────

def collect_object_properties(
    objects: list,
    report_text: str,
    ledger=None,
    *,
    mention_sentences: Mapping[str, Sequence[str]],
    skip_ids: Collection[str] = (),
    property_infer: Callable[[str, str, list[str]], str] | None = None,
    indicator_roles: Mapping[str, tuple[str, str | None]] | None = None,
) -> dict[str, dict[str, dict[str, str]]]:
    """{stix_id: {property: {value: citation}}} for the governed properties.

    `mention_sentences` maps each object's id to the report sentences that name
    it (object_mentions.find_mentions).  `indicator_roles` maps an Indicator's
    id to (role, role sentence) from #958, giving `indicator_types` its base
    value and citation.  `property_infer`, when injected, is called as
    `property_infer(name, stix_type, passages) -> raw JSON` (one closed question
    per entity); None keeps the pass deterministic.  Every emitted value has a
    citation located in `report_text`; the ledger gets one `properties` entry
    per enriched object (the decision journal covers each value).
    """
    if not properties_enabled() or not report_text:
        return {}
    text_words = words(report_text)
    result: dict[str, dict[str, dict[str, str]]] = {}
    for obj in objects:
        oid = field(obj, "id")
        stix_type = field(obj, "type")
        if not isinstance(oid, str) or not isinstance(stix_type, str):
            continue
        if oid in skip_ids or stix_type not in PROPERTIES_BY_STIX_TYPE:
            continue
        sentences = [s for s in mention_sentences.get(oid, ()) if isinstance(s, str) and s.strip()]
        props = _lexicon_values(stix_type, sentences)
        # ADR-0139 decision 1 binds the deterministic source too: a value ships
        # only with a citation located in the report, and a one-or-two-word
        # sentence is no verifiable quote (evidence_span's min_words), so a
        # lexicon hit on such a sentence is dropped and counted, not written.
        dropped = 0
        for prop in list(props):
            kept = {v: c for v, c in props[prop].items()
                    if citation_located(c, report_text, text_words)}
            dropped += len(props[prop]) - len(kept)
            if kept:
                props[prop] = kept
            else:
                del props[prop]
        if dropped:
            _bump({"lexicon_citation_unlocatable": dropped})

        if stix_type == "indicator":
            # #958: the role decides the base type; the role's sentence (or the
            # first locatable mention sentence) is its citation.  No citable
            # base, no base value — but the lexicon's own cited values stay.
            base: dict[str, str] = {}
            role, role_sentence = (indicator_roles or {}).get(oid, (None, None))
            if role == "malicious" and property_enabled("indicator_types"):
                citation = None
                if role_sentence and citation_located(role_sentence, report_text, text_words):
                    citation = role_sentence
                elif sentences:
                    citation = next((s for s in sentences
                                     if citation_located(s, report_text, text_words)), None)
                if citation:
                    base["malicious-activity"] = citation
            if base:
                merged = dict(props.get("indicator_types", {}))
                for v, c in base.items():
                    merged.setdefault(v, c)
                props["indicator_types"] = merged
            else:
                props.setdefault("indicator_types", {})   # no citable base: none ships

        if property_infer is not None and sentences:
            name = field(obj, "name") or ""
            if isinstance(name, str) and name:
                try:
                    raw = property_infer(name, stix_type, list(sentences))
                except Exception as exc:
                    logger.warning(f"[object_properties] question failed for {name!r}: "
                                   f"{type(exc).__name__}: {exc}")
                    llm_stats.bump("object_property_question_failed")
                    raw = ""
                llm_props, counts = parse_property_answer(raw, stix_type, report_text)
                _bump(counts)
                for prop, values in llm_props.items():
                    merged = dict(props.get(prop, {}))
                    for v, c in values.items():
                        merged.setdefault(v, c)      # deterministic source wins
                    props[prop] = merged

        # a motivation already primary is not repeated as secondary — only the
        # WINNING primary value (the first, the one apply_to_object writes) is
        # excluded (#1274): the other primary candidates stay as secondaries,
        # with their citations.
        primary = props.get("primary_motivation")
        if primary and props.get("secondary_motivations"):
            winning_primary = next(iter(primary))
            props["secondary_motivations"] = {
                v: c for v, c in props["secondary_motivations"].items() if v != winning_primary
            }
            if not props["secondary_motivations"]:
                del props["secondary_motivations"]

        props = {p: v for p, v in props.items() if v or p == "indicator_types"}
        if props:
            result[oid] = props
            if ledger is not None:
                try:
                    ledger.annotate(oid, properties={
                        p: {v: c[:300] for v, c in values.items()} for p, values in props.items()
                    })
                except Exception as exc:
                    logger.warning(f"[object_properties] ledger annotate failed for {oid}: {exc}")
    return result


# ── Applying to the STIX objects (Stage 4 stamps through this) ────────────────

def apply_to_object(d: dict, props: Mapping[str, Mapping[str, str]]) -> None:
    """Write `props` on one object's dict (already JSON-round-tripped by Stage
    4's stamp): the standard STIX property plus `x_ctiparsor_citations` mapping
    each value to its sentence.  Only governed properties are written."""
    citations: dict[str, dict[str, str]] = {}
    for prop, values in props.items():
        if prop not in GOVERNED_PROPERTIES or not isinstance(values, Mapping):
            continue
        # ADR-0139 point 6, last line of defense: a value outside the property's
        # vocabulary never reaches the STIX object, whatever the source (`goals`
        # is free text: it has no vocabulary).
        vocab = PROPERTY_VOCAB.get(prop)
        if vocab is not None and values:
            kept = {v: c for v, c in values.items() if v in vocab}
            refused = len(values) - len(kept)
            if refused:
                logger.warning("[object_properties] refused %d out-of-vocabulary value(s) "
                               "for %s on %s", refused, prop, d.get("id"))
                _bump({"value_out_of_vocab": refused})
            values = kept
        if prop == "is_family":
            if not values:
                continue
            value = next(iter(values))
            d["is_family"] = value == "true"
            citations[prop] = {str(d["is_family"]).lower(): values[value]}
        elif prop == "kill_chain_phases":
            phases = []
            for value, citation in values.items():
                kill_chain, _, phase = value.partition("/")
                if kill_chain and phase:
                    phases.append({"kill_chain_name": kill_chain, "phase_name": phase})
                    citations.setdefault(prop, {})[value] = citation
            if phases:
                d["kill_chain_phases"] = phases
        elif prop in ("primary_motivation", "sophistication", "resource_level"):
            if not values:
                continue
            value, citation = next(iter(values.items()))
            d[prop] = value
            citations.setdefault(prop, {})[value] = citation
        else:
            if not values:
                if prop == "indicator_types":
                    d.pop("indicator_types", None)   # no citable value: none ships
                continue
            d[prop] = list(values.keys())
            citations[prop] = dict(values)
    if citations:
        d[CITATIONS_PROPERTY] = citations


# ── Measurement (ADR-0139 point 9, needs-eval) ───────────────────────────────

def precision_report(
    extracted: Mapping[str, Mapping[str, Mapping[str, str]]],
    gold: Mapping[str, Mapping[str, Mapping[str, str]]],
) -> dict[str, dict[str, float | int | None]]:
    """Per property, over {object key: {property: {value: _}}}: justes (in both),
    fausses (extracted, not in gold), absentes (in gold, not extracted) and
    precision = justes / (justes + fausses).  A property with precision <
    PRECISION_MIN is disabled (OBJECT_PROPERTY_<NAME>=false).  `None` precision
    means the property was never extracted on the sample."""
    stats: dict[str, dict[str, int]] = {}
    for props in list(extracted.values()) + list(gold.values()):
        for prop in props:
            stats.setdefault(prop, {"justes": 0, "fausses": 0, "absentes": 0})
    for key, props in extracted.items():
        gold_props = gold.get(key, {})
        for prop, values in props.items():
            entry = stats.setdefault(prop, {"justes": 0, "fausses": 0, "absentes": 0})
            gold_values = gold_props.get(prop, {})
            for value in values:
                if value in gold_values:
                    entry["justes"] += 1
                else:
                    entry["fausses"] += 1
    for key, props in gold.items():
        extracted_props = extracted.get(key, {})
        for prop, values in props.items():
            entry = stats.setdefault(prop, {"justes": 0, "fausses": 0, "absentes": 0})
            extracted_values = extracted_props.get(prop, {})
            for value in values:
                if value not in extracted_values:
                    entry["absentes"] += 1
    report: dict[str, dict[str, float | int | None]] = {}
    for prop, entry in sorted(stats.items()):
        tp, fp = entry["justes"], entry["fausses"]
        precision = (tp / (tp + fp)) if (tp + fp) else None
        report[prop] = {
            "justes": tp,
            "fausses": fp,
            "absentes": entry["absentes"],
            "precision": precision,
            "enabled": property_enabled(prop) and (precision is None or precision >= PRECISION_MIN),
        }
    return report
