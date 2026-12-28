"""
Stage 3b — Post-LLM hallucination filter.

Problem: the LLM sometimes returns entity names (malware families, threat actors,
tool names, campaign names) that do not appear in the source text at all.  This
stage verifies each returned name against the chunk that produced it using a fast
sliding-window fuzzy match (rapidfuzz).

Why fuzzy (not exact)?
  - OCR errors: "APT29" → "APT2 9"
  - Hyphenation: "CobaltStrike" → "Cobalt Strike"
  - Minor spelling variants across aliases

What is intentionally NOT filtered:
  - TTPs — technique names are frequently paraphrased; a valid TTP may not share
    exact tokens with the source text.  Validation is done later via MITRE ATT&CK
    normalization (stage3c).
  - Relationships — validated transitively (both endpoints are already filtered).
  - Sectors / countries — short generic words match too many things; keep as-is.
  - IoC associations — IoC values are already validated by regex extraction;
    malware names in ioc_associations are checked via the malware_families pass.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

# Initialize logging
from api.logging_config import get_logger
from pipeline import decisions
from pipeline.evidence_span import stated_in, words
from pipeline.llm_parse import JsonScan, ScanExhausted, fit_report, parse_numbered_claims, quoted_name
from pipeline.stage3_llm import (
    ENTITY_TYPE_CHOICES,
    TYPE_NONE,
    EntityTypeCheck,
    EntityTypeReview,
    LLMEnrichmentResult,
)

logger = get_logger(__name__)

try:
    from rapidfuzz import fuzz
    _RAPIDFUZZ_AVAILABLE = True
except ImportError:
    _RAPIDFUZZ_AVAILABLE = False
    logger.warning("rapidfuzz not installed — hallucination filter disabled. Run: pip install rapidfuzz")


# What this stage removed, for the stage report's `dropped_by_3b` (#967): one
# entry per removed item, each with its reason — a removal without one is what
# pipeline.funnel.audit_removals fails on.  Process-wide with a lock, like
# llm_stats: Stage 3's chunks validate in worker threads.  reset_trace() starts
# one document.
_trace: list[dict] = []
_trace_overflow = 0
_trace_lock = threading.Lock()
_TRACE_LIMIT = 500          # entries kept in full; beyond, counted in one synthetic entry


def reset_trace() -> None:
    """Start one document's trace (called when Stage 3 begins)."""
    global _trace_overflow
    with _trace_lock:
        _trace.clear()
        _trace_overflow = 0


def _record(kind: str, reason: str, **info) -> None:
    global _trace_overflow
    with _trace_lock:
        if len(_trace) < _TRACE_LIMIT:
            _trace.append({"kind": kind, "reason": reason, **info})
        else:
            _trace_overflow += 1     # counted, so nothing is dropped silently


def trace_mark() -> tuple[int, int]:
    """Where the trace stands now: (entries kept, overflow so far).  A later pass
    hands it to dropped_trace(since=...) to get only its own removals."""
    with _trace_lock:
        return len(_trace), _trace_overflow


def dropped_trace(since: tuple[int, int] | None = None) -> list[dict]:
    """The removals recorded since the last reset_trace(), in order.  When the
    limit was reached, one final synthetic entry carries the overflow count.
    With `since` (a trace_mark()), only what was recorded after the mark: the
    entries kept, and one synthetic entry for the overflow that grew since."""
    kept, overflow = since or (0, 0)
    with _trace_lock:
        out = list(_trace[kept:])
        if _trace_overflow - overflow > 0:
            out.append({"kind": "trace_truncated", "reason": "trace_limit_reached",
                        "count": _trace_overflow - overflow})
        return out


# Similarity thresholds by name length.
# Short names (≤5 chars) get a high bar because they false-positive easily
# ("FIN7" → "fina" in "financial").  Longer names can tolerate more fuzz.
_THRESHOLD_SHORT  = 92   # names 3–5 chars (e.g. FIN7, APT, UNC)
_THRESHOLD_MEDIUM = 80   # names 6–9 chars (e.g. LummaC2, APT29, Lazarus)
_THRESHOLD_LONG   = 75   # names ≥10 chars (e.g. Cobalt Strike, SilverFish)

# Names shorter than this are never fuzzy-matched (exact only).
_MIN_NAME_LENGTH = 3

# Fuzzy matching is for what it was written for — a multi-word name that OCR
# or a line break split or hyphenated ("Cobalt- Strike", "CobaltStrike") —
# and for nothing else.  A fuzzy window of the name's own width accepts the
# *neighbouring* identifier: UNC4763 or UNC4737 for UNC4736, APT2 for APT28,
# BlackBasta for BlackCat (ratio 80 against the 75 threshold) — measured by
# the October 2026 audit — and a wrong attribution is the costliest error a
# CTI extractor can make.  So a name with a digit, a name under 8 characters
# and a single-token name are matched exactly, on word boundaries, or not at
# all; a long name's digits (none, by construction) must equal the window's.
_FUZZY_MIN_LENGTH = 8
_DIGITS = re.compile(r"\d+")
_TOKEN_SPLIT = re.compile(r"[\s\-_/]+")


def _fuzzy_allowed(name_lower: str) -> bool:
    """True for a long, multi-token name without digits."""
    if len(name_lower) < _FUZZY_MIN_LENGTH or _DIGITS.search(name_lower):
        return False
    return len([t for t in _TOKEN_SPLIT.split(name_lower) if t]) >= 2


def _threshold_for(name: str) -> int:
    """Returns the appropriate fuzzy similarity threshold based on name length."""
    n = len(name)
    if n <= 5:
        return _THRESHOLD_SHORT    # e.g. FIN7, APT1 — exact only since the audit
    if n <= 9:
        return _THRESHOLD_MEDIUM   # e.g. Cobalt-S (hyphenated 8–9 char names)
    return _THRESHOLD_LONG         # e.g. Cobalt Strike, Mustang Panda


def _name_in_text(name: str, text: str, threshold: int | None = None) -> bool:
    """
    Returns True if `name` can be found in `text` with sufficient similarity.

    Strategy:
    1. Exact match on word boundaries, whatever the length: "APT29" is not
       in "APT290", "FIN" is not in "financial".
    2. For a multi-word name without digits only: a sliding-window fuzzy
       match of the same character width (OCR artefacts, hyphenation, line
       breaks), with the threshold scaled by length and the window's digits
       required to equal the name's.  Identifiers (UNC4736, APT28, TA505,
       Storm-0558), short names and single tokens never get this step.

    Args:
        name:      entity name to search for
        text:      source chunk text
        threshold: override similarity threshold (0–100); auto-selected if None
    """
    name_lower = (name or "").lower().strip()
    if not name_lower:
        return False  # an empty name matches nowhere, not everywhere
    text_lower = text.lower()

    # Exact match on word boundaries, whatever the length.
    pattern = r'(?<![a-z0-9])' + re.escape(name_lower) + r'(?![a-z0-9])'
    if re.search(pattern, text_lower):
        return True

    # Too short for the fuzzy pass: exact-only, already checked above.
    if len(name_lower) < _MIN_NAME_LENGTH:
        return False

    if not _RAPIDFUZZ_AVAILABLE or not _fuzzy_allowed(name_lower):
        return False

    effective_threshold = threshold if threshold is not None else _threshold_for(name_lower)

    # Sliding window fuzzy match, the name's width, aligned on words: the
    # window starts where a word starts and runs to the end of the word it
    # would otherwise cut.  A window free to start mid-word slid past a
    # digit ("o Mustang Pan" for "Mustang Pand4") and defeated the digit check.
    w = len(name_lower)
    n = len(text_lower)
    if w > n:
        return False

    name_digits = _DIGITS.findall(name_lower)
    for i in range(n - w + 1):
        if i > 0 and text_lower[i - 1].isalnum():
            continue                       # not the start of a word
        j = i + w
        while j < n and text_lower[j].isalnum():
            j += 1                         # finish the word the window cut
        window = text_lower[i:j]
        if _DIGITS.findall(window) != name_digits:
            continue
        if fuzz.ratio(name_lower, window) >= effective_threshold:
            return True

    return False


def validate_llm_result(
    result: LLMEnrichmentResult,
    chunk_text: str,
    doc_context: str = "",
    ner_allow_list: set[str] | None = None,
    mention_spans: Mapping[str, Sequence[tuple[int, int]]] | None = None,
) -> LLMEnrichmentResult:
    """
    Removes entity names from an LLM result that cannot be located in the
    source text.  Returns a new LLMEnrichmentResult with only verified entries.

    Two-tier search:
      1. chunk_text — the raw 3 000-char chunk the LLM enriched.
      2. doc_context — the document-level entity summary injected as a preamble
         into every LLM call (built from gazetteer + CyNER + GLiNER, covers the
         full document).  Entities present there are real by construction:
         the LLM was explicitly told about them and correctly recalled the name.

    Without tier-2, multi-chunk reports drop real entities whose names only
    appear in other chunks (e.g. a threat-actor named in the intro that is only
    referenced obliquely in the IoC appendix chunk being processed).

    Args:
        result:        raw output from enrich_chunk()
        chunk_text:    the source chunk that produced this result
        doc_context:   document-level entity summary (pass-through from enrich_chunk)
        mention_spans: #966 — lower-cased name → the mention spans an extractor
            already recorded for it in the report; a name with a span is in
            the text by construction (span-exact validation).

    Returns:
        Filtered LLMEnrichmentResult
    """
    def _keep(name: str) -> bool:
        # Tier 0 — O(1) set lookup: confirmed by high-precision NER (gazetteer /
        # CyNER / GLiNER / semantic TTP) across the full document.  If it's in
        # the allow-list it is definitely real — skip the expensive fuzzy scan.
        if ner_allow_list and name.lower() in ner_allow_list:
            return True
        # Tier 0b — #966: a name with a recorded mention span is in the text by
        # construction; the exact span check comes before, the fuzzy pass after.
        if mention_spans and mention_spans.get(name.lower()):
            return True
        # Tier 1 — fuzzy match against this chunk's text
        if _name_in_text(name, chunk_text):
            return True
        # Tier 2 — present in the document-level context the LLM received?
        # Entities in the context were found by high-precision NER across the
        # whole document, so they are definitely real even if not in this chunk.
        if doc_context and _name_in_text(name, doc_context):
            return True
        logger.debug(f"Dropped hallucinated entity: '{name}'")
        return False

    def _filter_names(names: list[str], name_type: str) -> list[str]:
        kept = []
        for n in names:
            if _keep(n):
                kept.append(n)
            else:
                _record("name", "not_in_text", value=n, name_type=name_type)
        return kept

    filtered_actors  = _filter_names(result.threat_actors, "threat_actor")
    filtered_malware = _filter_names(result.malware_families, "malware")
    filtered_tools   = _filter_names(result.tools, "tool")

    # Campaign names need special treatment: the LLM often *expands* a short
    # name found in the text into a longer compound descriptor.
    # Example: source has "GREYVIBE", LLM outputs "GREYVIBE Ukraine Targeting Campaign".
    # The full expanded string never appears verbatim in any chunk, so _keep()
    # would always drop it — but it's a real name constructed from real context.
    #
    # Fallback: if _keep() fails on the full name, accept the campaign if ANY
    # significant word (≥ 5 chars, not a generic noun) from the name appears
    # in the chunk text or doc_context.  This preserves real names while still
    # blocking pure inventions that share no vocabulary with the source.
    _CAMPAIGN_STOPWORDS = frozenset({
        "campaign", "attack", "operation", "activity", "threat", "targeting",
        "based", "using", "group", "actor", "cluster", "intrusion",
    })

    def _keep_campaign(name: str) -> bool:
        if _keep(name):
            return True
        # Word-level fallback — at least one significant keyword must appear in text
        keywords = [
            w for w in name.split()
            if len(w) >= 5 and w.lower().rstrip(".,;:") not in _CAMPAIGN_STOPWORDS
        ]
        search_corpus = chunk_text + " " + (doc_context or "")
        if keywords and any(_name_in_text(kw, search_corpus) for kw in keywords):
            # Counted: one shared word can carry an invented name through, and the
            # run's stats should show how often it happened (#1610).
            from pipeline import llm_stats
            llm_stats.bump("campaign_keyword_fallback")
            return True
        logger.debug(f"Dropped campaign (no keyword match): '{name}'")
        return False

    campaign = result.campaign_name
    if campaign and not _keep_campaign(campaign):
        _record("name", "not_in_text", value=campaign, name_type="campaign")
        campaign = None

    # Build the set of names that were confirmed hallucinations (present in the
    # original LLM output but not found in the source text).  Remove any
    # relationship whose source or target is a confirmed hallucination —
    # keeping them would produce dangling edges in the STIX bundle.
    hallucinated: set[str] = set()
    for name in result.threat_actors:
        if name not in filtered_actors:
            hallucinated.add(name.lower())
    for name in result.malware_families:
        if name not in filtered_malware:
            hallucinated.add(name.lower())
    for name in result.tools:
        if name not in filtered_tools:
            hallucinated.add(name.lower())
    if result.campaign_name and campaign is None:
        hallucinated.add(result.campaign_name.lower())

    # Validate the named endpoints directly: when the entity lists are empty
    # (the document-level relations pass), `hallucinated` is empty and a
    # relationship to an invented entity would otherwise survive.
    kept_names = {n.lower() for n in (*filtered_actors, *filtered_malware, *filtered_tools)}
    if campaign:
        kept_names.add(campaign.lower())

    # Endpoints may be IoCs the text only carries defanged (evil[.]com): look
    # for them verbatim in the refanged text too.  Computed once.
    from pipeline.stage2_extraction import refang
    refanged_text = refang(chunk_text).lower()
    refanged_context = refang(doc_context).lower() if doc_context else ""

    def _endpoint_ok(value: str) -> bool:
        v = value.lower()
        if v in hallucinated:
            return False
        if v in kept_names:
            return True
        if _keep(value):
            return True
        if not v:
            return False
        # Whole-token match only: a bare substring would let a short invented
        # name ("ab") through on any word that contains it ("about").
        token = re.compile(r"(?<!\w)" + re.escape(v) + r"(?!\w)")
        return bool(token.search(refanged_text) or token.search(refanged_context))

    filtered_rels = []
    for r in result.relationships:
        if _endpoint_ok(r.source_value) and _endpoint_ok(r.target_value):
            filtered_rels.append(r)
        else:
            halluc = (r.source_value.lower() in hallucinated
                      or r.target_value.lower() in hallucinated)
            _record("relationship", "hallucinated_endpoint" if halluc else "endpoint_not_in_text",
                    triple=[r.source_value, r.relationship_type, r.target_value])

    def _assoc_ok(a) -> bool:
        # No malware name to check: the IoC value itself is regex-validated.
        if not a.malware_name:
            return True
        return a.malware_name.lower() not in hallucinated and _keep(a.malware_name)

    filtered_ioc_assoc = []
    for a in result.ioc_associations:
        if _assoc_ok(a):
            filtered_ioc_assoc.append(a)
        else:
            _record("ioc_association", "malware_name_not_in_text", value=a.ioc_value,
                    malware_name=a.malware_name)

    # model_copy(update=...) keeps every field not listed here (ttps,
    # sectors, countries, course_of_action, ttp_review, rel_review, ...).
    return result.model_copy(update={
        "threat_actors": filtered_actors,
        "malware_families": filtered_malware,
        "tools": filtered_tools,
        "relationships": filtered_rels,
        "ioc_associations": filtered_ioc_assoc,
        "campaign_name": campaign,
    })


# ---------------------------------------------------------------------------
# Stage 3t — verify the TYPE of named-entity candidates with a citation (#949)
# ---------------------------------------------------------------------------
# On the model of Stage 3d (pipeline/stage3d_verify.py): for every named-entity
# candidate (malware, tool, threat actor, campaign — gazetteer, CyNER, GLiNER
# and LLM alike), the LLM answers with a type of a CLOSED list, or "aucun",
# and quotes the sentence of the report that establishes it.  The code checks
# the citation exactly as 3d checks its quotes: located in the report text,
# word for word (stated_in — never a substring match), and containing the
# entity's name as a whole word.  No valid citation → the candidate is HELD
# for review with its reason (ADR-0082), never dropped silently.
#
# A valid citation that establishes a DIFFERENT type than the claimed one
# retypes the candidate (recorded in the MappingLedger by the orchestrator).

#: Cap on the quote kept on a held candidate (as 3d's quote cap, document pass).
_TYPE_QUOTE_CAP = 1_000


@dataclass(frozen=True)
class TypeCandidate:
    """One named-entity candidate the pass must type: `name` as the source
    wrote it, `entity_type` the claimed type (an EntityType value), `source`
    the extractor that claimed it, `mitre_id` when it has one (gazetteer)."""
    name: str
    entity_type: str
    source: str = "llm"
    mitre_id: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        """(name stripped and lowercased, claimed type) — the gazetteer exemption key."""
        return (self.name.strip().lower(), self.entity_type)


@dataclass
class TypeVerification:
    """What the pass decided: `kept` the candidates whose type is established
    by a citation in the text (retyped ones carry the verified type in
    `entity_type`, `retyped` counts them), `held` the ones it could not decide
    (ADR-0082), `exempt` how many were spared the pass (unambiguous gazetteer
    ATT&CK entries, #949 point 4).  `verified` maps the key of every kept
    candidate, as CLAIMED, to the type it ships under: a name claimed under two
    types may have one kept and the other held, which the name alone cannot tell."""
    kept: list[TypeCandidate] = field(default_factory=list)
    held: list[EntityTypeReview] = field(default_factory=list)
    retyped: int = 0
    exempt: int = 0
    verified: dict[tuple[str, str], str] = field(default_factory=dict)
    #: One entry per candidate kept on a citation, with that citation.
    checks: list[EntityTypeCheck] = field(default_factory=list)

    def keep(self, claimed: TypeCandidate, verified_type: str | None = None, quote: str | None = None) -> None:
        """Keep `claimed`, under `verified_type` when the citation established another; `quote` is
        that citation, absent for a candidate that was not asked about."""
        vtype = verified_type or claimed.entity_type
        self.verified[claimed.key] = vtype
        if quote:
            self.checks.append(EntityTypeCheck(name=claimed.name, claimed_type=claimed.entity_type, entity_type=vtype,
                                               source=claimed.source, quote=_cut_type_quote(quote)))
        self.kept.append(TypeCandidate(name=claimed.name, entity_type=vtype,
                                       source=claimed.source, mitre_id=claimed.mitre_id))


def unambiguous_gazetteer_keys() -> frozenset[tuple[str, str]]:
    """The (canonical_lower, entity_type) the ATT&CK gazetteer recognizes
    without ambiguity: exactly ONE index entry for the canonical — one MITRE
    id, one type (#949 point 4).  Computed from the gazetteer index, read-only.
    A gazetteer that cannot be read gives NO exemption: the pass then asks the
    LLM, it never spares a candidate silently."""
    try:
        from pipeline.stage2b_gazetteer import _read_index
        entries = _read_index()
    except Exception as exc:      # unreadable index → no exemption, said
        logger.warning(f"gazetteer index unreadable, no 3t exemption: {exc}")
        return frozenset()
    by_canonical: dict[str, set[tuple[str, str | None]]] = {}
    for e in entries:
        try:
            by_canonical.setdefault(e["canonical"].lower(), set()).add(
                (e["entity_type"], e.get("mitre_id")))
        except (KeyError, TypeError):
            continue
    out: set[tuple[str, str]] = set()
    for canonical, pairs in by_canonical.items():
        if len(pairs) == 1:
            (etype, mitre_id), = pairs
            if mitre_id:          # one MITRE id AND one type, else not exempt
                out.add((canonical, etype))
    return frozenset(out)


def _cut_type_quote(quote: str, cap: int = _TYPE_QUOTE_CAP) -> str:
    """`quote` kept to `cap` characters, cut at the last space before the cap
    with an ellipsis, as stage3d_verify._cut_quote does."""
    if len(quote) <= cap:
        return quote
    head = quote[:cap - 1]
    cut = head.rfind(" ")
    if cut > 0:
        head = head[:cut]
    return head.rstrip() + "…"


def _name_whole_word_in(name: str, quote: str) -> bool:
    """True when `quote` contains `name` as a whole word (never a substring:
    "APT28" is not in "APT280", "FIN" is not in "financial").  Same boundary
    rule as `_name_in_text`'s exact pass."""
    n = (name or "").lower().strip()
    if not n:
        return False
    pattern = r'(?<![a-z0-9])' + re.escape(n) + r'(?![a-z0-9])'
    return re.search(pattern, quote.lower()) is not None


def verify_entity_types(
    text: str,
    candidates: Sequence[TypeCandidate],
    llm_fn,                        # stage3_llm._entity_type_call — injected, no import cycle
    *,
    enabled: bool | None = None,
    max_prompt_chars: int | None = None,
    exempt: frozenset[tuple[str, str]] | None = None,
) -> TypeVerification:
    """Verify the type of every named-entity candidate against the report text.

    Args:
        text:      the whole report text (the pass is document-level: an
                   entity's establishing sentence may sit in any chunk).
        candidates: the (name, claimed type, source) candidates, deduplicated
                   by (name_lower, type) by the caller.
        llm_fn:    the callable that reaches _call_llm (stage3_llm._entity_type_call).
        enabled:   the orchestrator's 3t switch; None follows
                   ENABLE_ENTITY_TYPE_VERIFICATION.
        max_prompt_chars: the prompt limit `llm_fn` applies; past it the TEXT
                   is cut here, so the entity list after it always reaches the
                   model (fit_report, as 3d does).
        exempt:    (name_lower, type) keys spared the pass — the unambiguous
                   gazetteer ATT&CK entries (#949 point 4).  A key is exempt
                   only for a gazetteer candidate carrying a MITRE id.

    Returns:
        A TypeVerification: `kept` (verified with a citation located in the
        text and naming the entity whole-word; a different type established by
        the citation retypes the candidate, counted in `retyped`), `held` for
        every other candidate, with its reason (ADR-0082) and the quote it
        gave.  A failed call, an unparseable answer, a silent answer, a missing
        or out-of-list type, a missing quote, a quote not in the text or not
        naming the entity, and "aucun" all HOLD — nothing is dropped silently.
        Candidates are sent in batches of ENTITY_TYPE_VERIFY_BATCH_SIZE (one
        call per batch, bounding the cost); counters in llm_stats:
        type_verification_ok / _unparsed / _failed / _held / _retyped / _exempt.
    """
    from pipeline import llm_stats, stage3_llm

    if enabled is None:
        enabled = stage3_llm.entity_type_verification_enabled()
    out = TypeVerification()
    if not enabled or not candidates:
        for c in candidates:
            out.keep(c)
        return out

    min_entities = max(1, stage3_llm._TYPE_VERIFY_MIN)
    if len(candidates) < min_entities:
        for c in candidates:
            out.keep(c)
        return out

    exempt = exempt or frozenset()
    todo: list[TypeCandidate] = []
    for c in candidates:
        if (c.source == "gazetteer" and c.mitre_id and c.key in exempt):
            out.keep(c)
            out.exempt += 1
            llm_stats.bump("type_verification_exempt")
        else:
            todo.append(c)
    if not todo:
        return out

    batch_size = max(1, stage3_llm._TYPE_VERIFY_BATCH)
    text_words = words(text)
    system = stage3_llm._TYPE_VERIFY_SYSTEM
    template = stage3_llm._TYPE_VERIFY_USER_TEMPLATE
    for start in range(0, len(todo), batch_size):
        batch = todo[start:start + batch_size]
        _verify_type_batch(text, text_words, batch, llm_fn, system, template,
                           max_prompt_chars, out)
    if out.held:
        llm_stats.bump("type_verification_held", len(out.held))
    logger.info(
        f"Type verification (3t): {len(out.kept) - out.exempt}/{len(todo)} candidates verified, "
        f"{out.retyped} retyped, {out.exempt} exempt, {len(out.held)} held for review"
    )
    return out


def _parse_type_answers(raw: str, batch: list[TypeCandidate]) -> dict[int, list[dict]] | None:
    """The batch's answers as {1-based n -> the distinct objects given for it, in order}.
    Primary key is the number `{"n": 1, ...}` (parse_numbered_claims, as 3d reads its
    answers).  Measured on the LAN vLLM 2026-12-14: the model also echoes the entity's
    NAME (`{"name": "APT44", ...}`), sometimes mixing both forms in one array — so the
    scan merges them, those by number first.  A name matches within THIS batch only
    (whole, case-insensitive), never across batches, so an echoed name cannot answer
    another candidate.  Every answer for a candidate is kept (#1588): the caller decides
    what several of them mean."""
    import math

    answers: dict[int, list[dict]] = {}
    named: list[tuple[int, dict]] = []

    def add(n: int, item: dict) -> None:
        given = answers.setdefault(n, [])
        if item not in given:        # an identical repeat is one answer
            given.append(item)

    for claim, item in (parse_numbered_claims(raw, len(batch)) or {}).items():
        add(claim, item)
    by_name = {c.name.strip().lower(): i for i, c in enumerate(batch)}
    scan = JsonScan(raw)
    for i, ch in enumerate(raw):
        if ch != "[":
            continue
        try:
            arr, _ = scan.decode(i)
        except json.JSONDecodeError:
            continue
        except ScanExhausted:
            break               # too deep, or too costly, to read (#617)
        if not isinstance(arr, list):
            continue
        for item in arr:
            if not isinstance(item, dict):
                continue
            n = item.get("n")
            if (isinstance(n, (int, float)) and not isinstance(n, bool)
                    and math.isfinite(n) and n == int(n) and 1 <= int(n) <= len(batch)):
                add(int(n), item)
                continue
            nm = item.get("name")
            if isinstance(nm, str):
                idx = by_name.get(nm.strip().lower())
                if idx is not None:
                    named.append((idx + 1, item))
    for claim, item in named:
        add(claim, item)
    return answers or None


def _answer_type(item: dict) -> str | None:
    raw_type = item.get("type")
    return raw_type.strip().lower() if isinstance(raw_type, str) and raw_type.strip() else None


def _judge_type_answer(c: TypeCandidate, v: dict, text_words: str) -> tuple[str | None, str | None, str | None]:
    """The checks one answer must pass: (held reason or None, the type, the quote to show)."""
    vtype = _answer_type(v)
    if vtype is None:
        return "type verification gave no type", None, None
    quote = v.get("quote")
    quote = quote.strip() if isinstance(quote, str) else ""
    if vtype == TYPE_NONE:
        # The report establishes no type of the closed list for this name:
        # held, never silently removed.
        return "no type established for this name", None, quote or None
    if vtype not in ENTITY_TYPE_CHOICES:
        return "type outside the closed list", None, None
    if not quote:
        return "type given without a quote", None, None
    if not stated_in(quote, text_words):
        return "quote not found in the text", None, quote
    if not _name_whole_word_in(c.name, quote):
        return "quote does not name the entity", None, quote
    return None, vtype, quote


def _verify_type_batch(text: str, text_words: str, batch: list[TypeCandidate], llm_fn,
                       system: str, template: str, max_prompt_chars: int | None,
                       out: TypeVerification) -> None:
    """One batch of candidates, one LLM call.  Mutates `out`."""
    from pipeline import llm_stats

    def hold(c: TypeCandidate, reason: str, quote: str | None = None) -> None:
        if reason not in decisions.TYPE_HELD_REASONS:
            raise ValueError(f"unknown held reason {reason!r}")
        out.held.append(EntityTypeReview(
            name=c.name, entity_type=c.entity_type, source=c.source, reason=reason,
            quote=_cut_type_quote(quote) if quote else None))

    entities_str = "\n".join(
        f'{i + 1}. "{quoted_name(c.name)}" (claimed: {c.entity_type})' for i, c in enumerate(batch)
    )
    prompt, spotlight = fit_report(template, text, max_prompt_chars, entities=entities_str)
    raw = llm_fn(f"{system}\n\n{spotlight}", prompt)
    if not raw:
        logger.warning(f"Type verification call failed — {len(batch)} candidates held for review")
        llm_stats.bump("type_verification_failed")
        for c in batch:
            hold(c, "type verification call failed")
        return

    answers = _parse_type_answers(raw, batch)
    if answers is None:
        logger.warning(f"Could not parse type-verification answer — {len(batch)} candidates held")
        llm_stats.bump("type_verification_unparsed")
        for c in batch:
            hold(c, "type verification answer unparseable")
        return
    llm_stats.bump("type_verification_ok")

    for i, c in enumerate(batch):
        options = answers.get(i + 1)
        if not options:
            hold(c, "type verification answer silent on this entity")
            continue
        if len({_answer_type(v) for v in options}) > 1:
            # Two answers give two types: neither is trusted, the entity is kept for review (#1588).
            hold(c, "type verification answers conflict")
            continue
        # One type, possibly several citations: the first one the code can verify decides.
        checked = [_judge_type_answer(c, v, text_words) for v in options]
        ok = next((r for r in checked if r[0] is None), None)
        if ok is None:
            held_reason, _, quote = checked[0]
            hold(c, held_reason or "", quote)     # every option failed: a reason is set
            continue
        _, vtype, quote = ok
        if vtype != c.entity_type:
            out.retyped += 1
            llm_stats.bump("type_verification_retyped")
        out.keep(c, vtype, quote)
