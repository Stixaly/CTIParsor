"""
Stage 4b — STIX graph completion (edge enrichment).

Motivation
----------
Stages 3/3d/3f only emit a relationship when the LLM finds an *explicit*
statement AND can quote a supporting sentence.  That gate is what keeps precision
high — and it is also why the graph is sparse: two objects that clearly belong
together but were never described in one sentence get no edge, and aliasing
("APT29" vs "Cozy Bear") fragments the graph into disconnected islands.

This stage adds edges *after* the precision-gated extraction, without touching
it, through three append-only / non-speculative mechanisms (design: ADR-0013,
inspired by CTINexus, arXiv:2410.21060):

1. Alias merge          — FALLBACK, default OFF.  ``pipeline/aliases.py`` (ADR-0012)
   (default off)          already canonicalises MITRE-known aliases at SDO-creation
                          time in Stage 4, so "APT34"/"OilRig" never become two
                          nodes in the first place — the better fix, since it
                          prevents the split rather than repairing it.  This pass
                          only helps for aliases *absent from the gazetteer*
                          (novel or report-specific names), and for the opt-in
                          ``fuzzy_alias`` / ``semantic_alias`` matchers.  It is the
                          only destructive step, so it is off unless asked for;
                          IOC-bearing SCOs are never merged (deterministic value
                          identity already dedups them, and near-identical IOCs
                          are *distinct*).
2. Transitive inference — compose two verified edges along a fixed, spec-safe
                          rule table (A--v1-->B, B--v2-->C  ⟹  A--v3-->C).  Every
                          candidate is guarded by ``rel_is_suggested`` and dropped
                          if the composed verb is not a *suggested* STIX 2.1
                          relationship for the (src-type → tgt-type) pair, so no
                          invalid or speculative edge ever ships.
3. Long-distance         — connect leftover disconnected sub-graphs by asking an
   (opt-in)              injected LLM inferer for the relation between each
                          sub-graph's central node and the report's topic node
                          (CTINexus Phase 3).  Off unless a callable is supplied.

Accuracy guarantee
------------------
Every inferred edge is tagged ``x_evidence_label="inferred"`` (weakest grade),
carries ``x_inference_rule`` and ``x_inferred_from`` (the premise edge ids) for
provenance, and — for the deterministic step — is *only* emitted when it is a
suggested relationship.  Nothing here loosens the extraction gate.

Policy — "user specifies vs. tool decides"
-----------------------------------------
Controlled by an optional ``completion`` block on the relationship policy::

    "completion": {
        "transitive":    true,     # step 2 (default on)
        "reference":     false,    # ATT&CK curated-edge grounding — opt-in for
                                   # the exported bundle (default off, #666 /
                                   # ADR-0106): the pass still runs and its
                                   # candidates go to the ledger for Review,
                                   # but the edges ship only when this is on
        "alias":         false,    # step 1 fallback — aliases.py handles the
                                   #   MITRE-known case at SDO-creation time
        "long_distance": false,    # step 3 (default off; needs an LLM inferer)
        "fuzzy_alias":   false,    # allow rapidfuzz name matching, not just norm-eq
        "semantic_alias": false,   # embedding cosine >= 0.6 matching (needs model)
        "comention_identify": false,  # ADR-0135 (#667): stamp the actor × target
                                      # product's edges as co-mention inferences
        "max_new_edges": 200       # safety cap on added-edge output
    }

A pinned rule ("mode":"pin") always wins: an inferred verb is overridden by the
analyst's pinned verb for that type-pair, so the tool never contradicts an
explicit human decision.

A rejected relationship stays rejected (ADR-0013, amendment 2026-10-26): the
triples of the rows that do not ship — rejected, or held for review and not yet
decided (ADR-0082) — reach ``complete_graph`` as ``forbidden``, and no engine
adds one back.  Each refusal is kept in ``CompletionStats.refused`` for the
mapping ledger.
"""
from __future__ import annotations

import datetime
import functools
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import stix2

from api.logging_config import get_logger
from models.schemas import STIX_RELATIONSHIP_TYPES, assertion_doubt
from pipeline import attack_data
from pipeline.aliases import mitre_id_for
from pipeline.calibration import cap_confidence
from pipeline.comention_provenance import COMENTION_RULE_PREFIX, identify_comention_edges
from pipeline.generic_relations import GENERIC_VERB
from pipeline.regex_safety import compile_pattern
from pipeline.stix_access import field as stix_field
from pipeline.stix_rel_spec import SDO_TYPES, rel_is_suggested

logger = get_logger(__name__)

VALID_REL_TYPES = STIX_RELATIONSHIP_TYPES

# ── Defaults for the policy "completion" block ────────────────────────────────
_DEFAULTS = {
    "transitive": True,
    # Off by default: pipeline/aliases.py (ADR-0012) canonicalises MITRE-known
    # aliases at SDO-creation time, so this post-hoc merge is only a fallback for
    # names absent from the gazetteer.  It is also the only destructive engine.
    "alias": False,
    # Off by default for the exported bundle (#666, ADR-0106): MITRE's curated
    # edges are facts MITRE states, not the report — 15.5 % of the relation
    # false positives of the in-house eval (docs/eval).  The pass still runs
    # and records its candidates in the ledger, where Review shows them as
    # candidates an analyst accepts by turning this on (or adding the row);
    # the edges ship in the bundle only when it is on.
    "reference": False,
    "long_distance": False,
    "fuzzy_alias": False,
    "semantic_alias": False,  # embedding-based alias matching (needs the model)
    # Off by default (ADR-0135, #667): this ticket alone adopts no change of
    # default.  When on, the actor × target product's edges — a co-mention
    # inference the lists do not prove per pair — are stamped
    # x_inference_rule="co-mention:..." and x_evidence_label="inferred" instead
    # of shipping as bare "reported" edges.
    "comention_identify": False,
    "max_new_edges": 200,
}

# Fuzzy alias threshold (rapidfuzz ratio, 0-100) when fuzzy_alias is on.
_FUZZY_THRESHOLD = 93

# Cosine threshold for embedding-based alias matching (semantic_alias) — the
# value CTINexus found optimal (tested 0.4/0.5/0.6/0.7; arXiv:2410.21060 §5.4.1).
_SEMANTIC_THRESHOLD = 0.6

# SDO types that carry an ``aliases`` list and denote a single actor/thing, so
# collapsing same-real-world duplicates is meaningful.  SCOs are excluded on
# purpose — their identity is their value, and look-alikes are distinct.
_ALIASABLE_TYPES: frozenset[str] = frozenset(
    {"threat-actor", "intrusion-set", "malware", "campaign", "tool"}
)

# Regexes for IOC-shaped names we must never merge even if they look similar
# (CTINexus' "IOC protection": CVE-2023-23397 vs CVE-2023-23392 are distinct).
# re.ASCII: `re` reads `\b` as RE2 does, so a name that glues an IoC to a
# letter of another script is guarded under both (ADR-0049, 2026-10-18).
_IOC_GUARD = compile_pattern(
    r"(?i)\b(?:CVE-[0-9]{4}-[0-9]+|[0-9a-f]{32,64}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})\b", re.ASCII
)

# ── Deterministic transitive composition table (ADR-0013) ─────────────────────
# (verb_ab, verb_bc) -> verb_ac.  Every emission is still guarded by
# rel_is_suggested(type_a, verb_ac, type_c); a composed verb that is not a
# suggested relationship for the actual type pair is skipped, never downgraded.
_TRANSITIVE_RULES: dict[tuple[str, str], str] = {
    ("uses", "uses"): "uses",                    # actor uses malware, malware uses TTP -> actor uses TTP
    ("attributed-to", "attributed-to"): "attributed-to",
    ("attributed-to", "uses"): "uses",           # campaign->intrusion-set->malware ⟹ campaign uses malware
    ("uses", "variant-of"): "uses",
    ("variant-of", "uses"): "uses",
    ("variant-of", "variant-of"): "variant-of",
    ("uses", "exploits"): "targets",             # actor uses malware, malware exploits vuln ⟹ actor targets vuln
    # No ("indicates", "uses") (ADR-0068): an Indicator detects the malware, not
    # each technique that malware uses.  A report or an analyst can still state
    # "IoC indicates technique" as a row (ADR-0065).
    ("indicates", "variant-of"): "indicates",
}


#: Why a relationship row does not ship, and graph completion may not add its
#: triple back: an analyst rejected it, Stage 3d held it for review
#: (ADR-0082) and nobody has decided it yet, or — in a `reviewed_only` export
#: (ADR-0111) — nobody has read it yet.
REJECTED_BY_ANALYST = "rejected_by_analyst"
HELD_FOR_REVIEW = "held_for_review"
NOT_REVIEWED = "not_reviewed"

#: Why a reference-grounding edge is recorded but not shipped: the export
#: policy keeps ATT&CK's edges out of the bundle unless ``reference`` is on
#: (#666, ADR-0106).  A withheld candidate, not a refused triple: no analyst
#: ruled it out.
REFERENCE_POLICY_OFF = "reference_policy_off"

# Verbs that name no direction (STIX 2.1 §3.7): ruling out "A related-to B"
# rules out "B related-to A" too, which the long-distance inferer may answer.
_UNDIRECTED_VERBS = frozenset({"related-to", "duplicate-of"})


def both_directions(forbidden: dict[tuple[str, str, str], str]) -> dict[tuple[str, str, str], str]:
    """`forbidden` plus the reverse of each triple whose verb names no
    direction, a rejection outranking a hold on the same triple.  Stage 4's
    builders and ``complete_graph`` refuse the same triples."""
    out = dict(forbidden)
    for (s, v, t), why in forbidden.items():
        if v in _UNDIRECTED_VERBS and out.get((t, v, s)) != REJECTED_BY_ANALYST:
            out[(t, v, s)] = why
    return out


@dataclass(frozen=True)
class RefusedRelationship:
    """A relationship row that does not ship, by its values as the job store
    holds them.  Stage 4 resolves it to STIX ids as it resolves a row that
    ships, and hands the triple to ``complete_graph`` as forbidden."""

    source_value: str
    relationship_type: str
    target_value: str
    reason: str   # REJECTED_BY_ANALYST or HELD_FOR_REVIEW


@dataclass
class InferredEdge:
    """Return type for a long-distance LLM inferer (step 3)."""

    source_id: str
    verb: str
    target_id: str
    confidence: float = 0.5
    evidence_text: str = ""   # supporting sentence quoted from the report


@dataclass
class CompletionStats:
    aliases_merged: int = 0
    reference_added: int = 0
    transitive_added: int = 0
    long_distance_added: int = 0
    skipped_not_suggested: int = 0
    capped: bool = False
    notes: list[str] = field(default_factory=list)
    # What the alias merge destroyed, for the mapping ledger (ADR-0061):
    # absorbed object id -> canonical id; SROs dropped because the merge turned
    # them into self-loops or duplicates; SROs whose endpoints it rewrote.
    merged_ids: dict[str, str] = field(default_factory=dict)
    merged_names: dict[str, str] = field(default_factory=dict)   # absorbed id -> its name
    removed_relationships: list[dict] = field(default_factory=list)
    remapped_relationships: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Edges an engine would have added and did not, the triple being forbidden:
    # one entry per triple and rule, for the mapping ledger.
    refused: list[dict] = field(default_factory=list)
    # Reference-grounding edges the pass found and did not ship because the
    # export policy's `reference` is off (#666, ADR-0106): same shape as
    # `refused` entries, with reason REFERENCE_POLICY_OFF.  Candidates for the
    # ledger/Review, not forbidden triples.
    reference_withheld: list[dict] = field(default_factory=list)
    # Co-mention product edges the identification pass stamped as inferences
    # (ADR-0135, #667, policy `completion.comention_identify`): one entry per
    # edge, with the rule it now carries.
    comentions_identified: list[dict] = field(default_factory=list)

    @property
    def total_added(self) -> int:
        """The relationships added by the three completion passes: reference, transitive and long-distance."""
        return self.reference_added + self.transitive_added + self.long_distance_added


# ── small STIX-object helpers ─────────────────────────────────────────────────
def _otype(obj: object) -> str:
    return stix_field(obj, "type") or ""


def _is_rel(obj) -> bool:
    return _otype(obj) == "relationship"


def _has_id(obj) -> bool:
    """True when the object carries an id, whether it is a dict or a stix2 object (#625)."""
    return bool(stix_field(obj, "id"))


def _oid(obj) -> str:
    """The id of a dict or a stix2 object, "" when it has none (#625)."""
    return stix_field(obj, "id") or ""


def _rel_triple(rel) -> tuple[str, str, str]:
    return (rel.get("source_ref"), rel.get("relationship_type"), rel.get("target_ref"))


def _clone_with(obj, **overrides):
    """Return a copy of a stix2 object with some properties replaced.

    stix2 objects are immutable; we round-trip through JSON so custom (x_) props
    and the original id/timestamps are preserved.  A property set to ``None`` in
    ``overrides`` is removed.
    """
    if isinstance(obj, dict):
        # A dict SDO/SRO (#625) is copied as a dict, with its values formatted
        # the way serialize() would format them, so both kinds read the same.
        d = json.loads(json.dumps(obj, default=_stix_json_default))
    else:
        d = json.loads(obj.serialize())
    for k, v in overrides.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    if isinstance(obj, dict):
        return json.loads(json.dumps(d, default=_stix_json_default))
    return stix2.parse(d, allow_custom=True)


def _stix_json_default(value):
    """Format datetimes as stix2 does (what serialize() emits) for dict copies."""
    if isinstance(value, datetime.datetime):
        return stix2.utils.format_datetime(value)
    raise TypeError(f"not JSON serialisable: {type(value).__name__}")


def _norm_name(name: str) -> str:
    """Normalise a display name for alias equality: casefold, strip punctuation."""
    return re.sub(r"[^a-z0-9]+", "", (name or "").lower())


def _completion_cfg(policy: Optional[dict]) -> dict:
    cfg: dict[str, Any] = dict(_DEFAULTS)
    if policy and isinstance(policy.get("completion"), dict):
        cfg.update({k: v for k, v in policy["completion"].items() if k in _DEFAULTS})
    from pipeline.temporal import export_mode
    # Not a completion switch: how dates merged by the alias pass are exported.
    cfg["temporal_mode"] = export_mode(policy)
    return cfg


def _pol_index(policy: Optional[dict]) -> dict[str, dict]:
    """Index pinned rules by 'srcType>tgtType' (mirrors build_stix_bundle).

    Non-dict entries are skipped rather than trusted: this runs *before* the
    per-engine try/except below, so an unguarded `.get` here defeated the whole
    "completion must never break the bundle" contract — and a stored policy of
    `{"rules": ["oops"]}` failed every job until the policy was edited by hand.
    """
    idx: dict[str, dict] = {}
    if policy and policy.get("global") != "auto":
        for rule in policy.get("rules", []) or []:
            if not isinstance(rule, dict):
                continue
            s, t = rule.get("src", ""), rule.get("tgt", "")
            if s and t:
                idx[f"{s}>{t}"] = rule
    return idx


def _is_pinned(src_type: str, tgt_type: str, pol_index: dict) -> bool:
    """Does an enabled pinned rule set the verb of this type pair?"""
    rule = pol_index.get(f"{src_type}>{tgt_type}")
    return bool(rule and rule.get("enabled", True) and rule.get("mode") == "pin"
                and rule.get("verb") in VALID_REL_TYPES)


def _apply_pin(verb: str, src_type: str, tgt_type: str, pol_index: dict) -> str:
    """A pinned, enabled rule for this type-pair overrides the inferred verb."""
    rule = pol_index.get(f"{src_type}>{tgt_type}")
    if rule and rule.get("enabled", True) and rule.get("mode") == "pin":
        pinned = rule.get("verb", verb)
        if pinned in VALID_REL_TYPES:
            return pinned
    return verb


# ── Step 1 — alias merge ──────────────────────────────────────────────────────
def _merge_aliases(stix_objects: list, cfg: dict, stats: CompletionStats) -> None:
    """Collapse same-type SDOs that denote the same object onto one canonical
    node, rewiring every relationship endpoint and dropping the duplicates.

    Grouping key: normalised name, plus any value in the object's ``aliases``
    list.  With ``fuzzy_alias`` on, remaining singletons are additionally matched
    by rapidfuzz ratio >= threshold within the same type.  IOC-shaped names are
    never merged.
    """
    # Build alias groups per type via union-find over normalised names/aliases.
    sdos = [o for o in stix_objects if _otype(o) in _ALIASABLE_TYPES]
    if len(sdos) < 2:
        return

    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    # name/alias token -> list of (obj_id, type) that expose it
    token_owners: dict[tuple[str, str], list[str]] = {}
    for o in sdos:
        find(_oid(o))
        names = [o.get("name", "")] + list(o.get("aliases", []) or [])
        for nm in names:
            if not nm or _IOC_GUARD.search(nm):
                continue
            key = (_otype(o), _norm_name(nm))
            if not key[1]:
                continue
            token_owners.setdefault(key, []).append(_oid(o))

    for owners in token_owners.values():
        for other in owners[1:]:
            union(owners[0], other)

    # Optional fuzzy pass: match still-separate SDOs of the same type by name.
    if cfg.get("fuzzy_alias"):
        try:
            from rapidfuzz import fuzz

            by_type: dict[str, list] = {}
            for o in sdos:
                by_type.setdefault(_otype(o), []).append(o)
            for group in by_type.values():
                for i in range(len(group)):
                    ni = group[i].get("name", "")
                    if not ni or _IOC_GUARD.search(ni):
                        continue
                    for j in range(i + 1, len(group)):
                        nj = group[j].get("name", "")
                        if not nj or _IOC_GUARD.search(nj):
                            continue
                        if fuzz.ratio(ni.lower(), nj.lower()) >= _FUZZY_THRESHOLD:
                            union(_oid(group[i]), _oid(group[j]))
        except ImportError:
            stats.notes.append("fuzzy_alias requested but rapidfuzz missing")

    # Optional embedding pass (CTINexus fine-grained merging): match same-type
    # SDOs whose *names* are semantically equivalent even with no character
    # overlap ("the Dukes" ↔ "APT29").  Reuses the Stage 2c sentence-embedding
    # model; silently skipped when the model is unavailable (SKIP_HEAVY_MODELS).
    if cfg.get("semantic_alias"):
        try:
            _semantic_alias_pass(sdos, union, stats)
        except Exception as exc:
            stats.notes.append(f"semantic_alias failed: {exc}")

    # Resolve clusters → canonical node (highest degree, then longest name).
    degree: dict[str, int] = {}
    for o in stix_objects:
        if _is_rel(o):
            degree[o.get("source_ref")] = degree.get(o.get("source_ref"), 0) + 1
            degree[o.get("target_ref")] = degree.get(o.get("target_ref"), 0) + 1

    clusters: dict[str, list] = {}
    for o in sdos:
        clusters.setdefault(find(_oid(o)), []).append(o)

    remap: dict[str, str] = {}   # dup id -> canonical id
    canonical_ids: set[str] = set()
    for members in clusters.values():
        if len(members) < 2:
            continue
        canonical = max(
            members, key=lambda m: (degree.get(_oid(m), 0), len(m.get("name", "")))
        )
        canonical_ids.add(_oid(canonical))
        merged_aliases = set(canonical.get("aliases", []) or [])
        for m in members:
            if _oid(m) == _oid(canonical):
                continue
            remap[_oid(m)] = _oid(canonical)
            stats.merged_names[_oid(m)] = m.get("name", "")
            merged_aliases.add(m.get("name", ""))
            merged_aliases.update(m.get("aliases", []) or [])
            stats.aliases_merged += 1
        # Record the absorbed names as aliases on the canonical SDO.
        merged_aliases.discard(canonical.get("name", ""))
        if merged_aliases:
            new_can = _clone_with(canonical, aliases=sorted(a for a in merged_aliases if a))
            _replace_obj(stix_objects, _oid(canonical), new_can)

    if not remap:
        return

    # Drop merged duplicate SDOs and rewrite every relationship endpoint.
    _drop_ids(stix_objects, set(remap))
    stats.merged_ids.update(remap)
    _rewrite_refs(stix_objects, remap, stats, cfg.get("temporal_mode", "faithful"))


def _semantic_alias_pass(sdos: list, union: Callable[[str, str], None],
                         stats: CompletionStats) -> None:
    """Union same-type SDOs whose name embeddings exceed _SEMANTIC_THRESHOLD.

    Uses the Stage 2c sentence-embedding model (lazy, cached there).  No-ops
    when the model or numpy is unavailable — the caller treats this pass as
    optional, and neither is a hard dependency of the STIX mapping path.
    """
    from pipeline.stage2c_ttp_semantic import _load_model

    model = _load_model()
    if model is None:
        stats.notes.append("semantic_alias requested but embedding model unavailable")
        return

    try:
        import numpy as np
    except ImportError:
        stats.notes.append("semantic_alias requested but numpy is not installed")
        return

    by_type: dict[str, list] = {}
    for o in sdos:
        nm = o.get("name", "")
        if nm and not _IOC_GUARD.search(nm):
            by_type.setdefault(_otype(o), []).append(o)

    for group in by_type.values():
        if len(group) < 2:
            continue
        names = [o.get("name", "") for o in group]
        emb = np.asarray(model.encode(names))
        norms = np.linalg.norm(emb, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        emb = emb / norms
        sims = emb @ emb.T
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                if sims[i, j] >= _SEMANTIC_THRESHOLD:
                    union(_oid(group[i]), _oid(group[j]))


def _replace_obj(stix_objects: list, obj_id: str, new_obj) -> None:
    for i, o in enumerate(stix_objects):
        if _oid(o) == obj_id:
            stix_objects[i] = new_obj
            return


def _drop_ids(stix_objects: list, ids: set[str]) -> None:
    stix_objects[:] = [o for o in stix_objects if _oid(o) not in ids]


def _times_of(rel) -> list:
    """The TemporalAssertions an SRO carries in `x_temporal_assertions`."""
    from pipeline.temporal import TemporalAssertion
    out = []
    for item in rel.get("x_temporal_assertions") or []:
        if not isinstance(item, dict):
            continue
        data = {k: v for k, v in item.items() if k not in ("native", "projection")}
        try:
            out.append(TemporalAssertion.model_validate(data))
        except ValueError:
            continue
    return out


def _with_merged_times(kept, dup, mode: str):
    """`kept` with `dup`'s dates merged in (the same rules as Stage 4's own
    duplicates: `merge_times`, then `export_plan`), or None when `dup` adds none."""
    from pipeline.temporal import export_plan, merge_times, temporal_identity
    extra = _times_of(dup)
    if not extra:
        return None
    own = _times_of(kept)
    known = {temporal_identity(a) for a in own}
    if all(temporal_identity(a) in known for a in extra):
        return None
    plan = export_plan(merge_times(own, extra), mode)
    try:
        return _clone_with(kept, start_time=plan.start_time, stop_time=plan.stop_time,
                           x_temporal_assertions=plan.assertions or None)
    except Exception as exc:          # a date must never cost the edge
        logger.warning(f"[Stage 4b] dates of a merged duplicate not applied: {exc}")
        return None


#: The ledger's reason for a denial that is not shipped because the bundle states
#: the same relationship (ADR-0156).
OPPOSITE_POLARITY = "opposite_polarity"
#: The same, for a claim that the bundle carries with more certainty.
WEAKER_ASSERTION = "weaker_assertion"


def denies(rel) -> bool:
    """Whether a relationship object says that the relationship does not hold (ADR-0119)."""
    return rel.get("x_assertion_polarity") == "denied"


def doubt(rel) -> int | None:
    """How far a relationship object is from a plain statement, None when it carries no status: an edge
    CTIParsor or the analyst built outside the report's claims is neither surer nor weaker than one."""
    if rel.get("x_assertion_modality") is None:
        return None
    return assertion_doubt(rel.get("x_assertion_modality"), rel.get("x_assertion_source"))


def _rewrite_refs(stix_objects: list, remap: dict[str, str],
                  stats: Optional[CompletionStats] = None, mode: str = "faithful") -> None:
    """Point every relationship's source/target at the canonical id; drop the
    resulting self-loops and exact duplicates.  A denial of a relationship that
    another edge states goes too, with its dates (ADR-0156), and so does a claim
    that another edge makes with more certainty.  With `stats`, record each drop
    and rewrite (the mapping ledger reports them, ADR-0061)."""
    seen: dict[tuple[str, str, str], str] = {}
    kept_at: dict[tuple[str, str, str], int] = {}      # key -> index in `out`
    out: list = []

    def ends(o) -> tuple[str, str]:
        return remap.get(o.get("source_ref"), o.get("source_ref")), remap.get(o.get("target_ref"), o.get("target_ref"))

    stated = {(ends(o)[0], o.get("relationship_type"), ends(o)[1])
              for o in stix_objects if _is_rel(o) and not denies(o)}
    surest: dict[tuple, int] = {}                      # (key, denied) -> the least doubt
    for o in stix_objects:
        if _is_rel(o) and (level := doubt(o)) is not None:
            claim = (ends(o)[0], o.get("relationship_type"), ends(o)[1], denies(o))
            surest[claim] = min(level, surest.get(claim, level))
    for o in stix_objects:
        if not _is_rel(o):
            out.append(o)
            continue
        src, tgt = ends(o)
        if src == tgt:
            # self-loop created by the merge
            if stats is not None:
                stats.removed_relationships.append(
                    {"id": _oid(o), "reason": "self_loop_after_alias_merge"})
            continue
        key = (src, o.get("relationship_type"), tgt)
        if key in stated and denies(o):
            if stats is not None:
                stats.removed_relationships.append({"id": _oid(o), "reason": OPPOSITE_POLARITY})
            continue
        if (doubt(o) or 0) > surest.get((*key, denies(o)), 0):
            if stats is not None:
                stats.removed_relationships.append({"id": _oid(o), "reason": WEAKER_ASSERTION})
            continue
        if key in seen:
            # The duplicate's dates are the kept edge's too: "Alpha uses X in
            # 2021" and "Beta uses X in 2024" are one edge with both (#305).
            merged = _with_merged_times(out[kept_at[key]], o, mode)
            if merged is not None:
                out[kept_at[key]] = merged
            if stats is not None:
                stats.removed_relationships.append(
                    {"id": _oid(o), "reason": "duplicate_after_alias_merge", "kept": seen[key]})
            continue
        seen[key] = _oid(o)
        if src != o.get("source_ref") or tgt != o.get("target_ref"):
            o = _clone_with(o, source_ref=src, target_ref=tgt)
            if stats is not None:
                stats.remapped_relationships[_oid(o)] = (src, tgt)
        kept_at[key] = len(out)
        out.append(o)
    stix_objects[:] = out


# ── Step 1b — ATT&CK reference grounding ──────────────────────────────────────
# Adds MITRE-curated edges (built by scripts/build_indexes.py from the ATT&CK
# STIX bundles) between report objects that both resolve to ATT&CK IDs.  These
# are expert-maintained facts, not inferences, but MITRE states them, not the
# report: labelled "external-reference" (they were "reported", the grade for
# what the source says, audit B 8.4.2), with the ATT&CK pair recorded in
# x_inference_rule for provenance.  Stage 4 leaves them out of the Report.
# Since #666/ADR-0106 they ship in the exported bundle only when the policy's
# completion.reference is on (default off); otherwise the pass records them as
# withheld candidates in the ledger, where Review shows them.

_ATTACK_REL_PATH = Path(__file__).parent / "data" / "attack_relationships.json"

#: The grade of an edge MITRE's ATT&CK states between two of the report's
#: objects.  Outside the EvidenceLabel scale, which grades what the report says.
EXTERNAL_REFERENCE = "external-reference"

#: The x_inference_rule prefixes of the edges the report does not state:
#: MITRE's (reference grounding), the ones deduced by composing two edges, and
#: the co-mention actor × target product (ADR-0135, #667): its lists name the
#: actor and the target separately, no sentence states the pair.
#: Stage 4 keeps them in the bundle and out of the Report's object_refs.
#: Long-distance edges are read from the report's own text and stay in it.
NOT_STATED_BY_THE_REPORT = ("attack-reference:", "transitive:", COMENTION_RULE_PREFIX)


def stated_by_the_report(obj) -> bool:
    """False for an edge graph completion added from outside the report's
    words (MITRE's, or composed from two others); True for everything else."""
    rule = obj.get("x_inference_rule") if hasattr(obj, "get") else None
    return not (isinstance(rule, str) and rule.startswith(NOT_STATED_BY_THE_REPORT))


class _Unreadable(Exception):
    """The ATT&CK reference pairs cannot be used; str(e) is the reason."""


@functools.lru_cache(maxsize=1)
def _read_attack_pairs() -> dict[tuple[str, str], str]:
    """
    The ATT&CK reference pairs, read once.  Raises _Unreadable for a missing,
    corrupt or malformed file (#995).  lru_cache keeps no exception, so a failed
    read is made again on the next call.
    """
    path = attack_data.resolve(_ATTACK_REL_PATH)     # outside the try: UnknownAttackRelease is a ValueError
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _Unreadable(f"{path.name} unreadable: {type(exc).__name__}: {exc}") from exc
    if not isinstance(data, dict):
        raise _Unreadable(f"{path.name} is not a JSON object")
    try:
        return {(s, t): v for s, v, t in data.get("pairs", [])}
    except (TypeError, ValueError) as exc:
        raise _Unreadable(f"{path.name} has a malformed pair: {type(exc).__name__}: {exc}") from exc


def _attack_pairs() -> dict[tuple[str, str], str]:
    """
    (src_attack_id, tgt_attack_id) → verb, or {} when the index is absent or
    cannot be read (logged here; attack_pairs_error() says why).  Nothing is
    cached on a failure.
    """
    try:
        return _read_attack_pairs()
    except _Unreadable as exc:
        logger.warning(f"[Stage 4b] {exc}, no ATT&CK reference edge is added")
        return {}


_attack_pairs.cache_clear = _read_attack_pairs.cache_clear  # type: ignore[attr-defined]


def attack_pairs_error() -> str | None:
    """Why the ATT&CK reference pairs cannot be read, or None when they can (#995)."""
    try:
        _read_attack_pairs()
    except _Unreadable as exc:
        return str(exc)
    return None


def _own_names(obj) -> list[str]:
    """The object's name followed by its aliases, skipping anything not a string.

    `aliases` is guarded rather than trusted: a STIX object carrying a bare
    string there would otherwise be spread into single characters by `list()`,
    and every one-letter fragment would be looked up as a name.
    """
    names = [obj.get("name", "")]
    aliases = obj.get("aliases")
    if isinstance(aliases, (list, tuple, set)):
        names.extend(aliases)
    elif isinstance(aliases, str):
        names.append(aliases)
    return [n for n in names if isinstance(n, str) and n.strip()]


def _attack_id_for(obj) -> Optional[str]:
    """Resolve a report SDO to its ATT&CK external ID, or None."""
    otype = _otype(obj)
    # Techniques carry their T-id directly in external_references (Stage 4).
    if otype == "attack-pattern":
        for ref in obj.get("external_references", []) or []:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                return ref["external_id"]
        return None
    if otype not in ("threat-actor", "intrusion-set", "malware", "tool", "campaign"):
        return None
    # Resolved through the shared, type-aware alias index (ADR-0021). The local
    # name→id map this replaced was built with last-write-wins, so a malware node
    # named "Sofacy" resolved to the APT28 *group* and inherited that group's
    # curated ATT&CK edges.
    for nm in _own_names(obj):
        aid = mitre_id_for(nm, otype)
        if aid:
            return aid
    return None


def _ground_reference(
    stix_objects: list, pol_index: dict, cfg: dict, stats: CompletionStats,
    forbidden: Optional[dict[tuple[str, str, str], str]] = None,
) -> None:
    pairs = _attack_pairs()
    if not pairs:
        return

    # `Any`, not `object`: these are stix2 SDOs, which this module duck-types
    # throughout (see _otype/_own_names). `object` has no `.id`, so annotating
    # them that way makes every downstream attribute access a type error.
    resolved: list[tuple[Any, str]] = []   # (sdo, attack_id)
    for o in stix_objects:
        if _is_rel(o) or not _has_id(o):
            continue
        aid = _attack_id_for(o)
        if aid:
            resolved.append((o, aid))
    if len(resolved) < 2:
        return

    existing = _existing_edges(stix_objects)
    for a, aid_a in resolved:
        for b, aid_b in resolved:
            if _oid(a) == _oid(b):
                continue
            verb = pairs.get((aid_a, aid_b))
            if not verb:
                continue
            a_type, b_type = _otype(a), _otype(b)
            verb = _apply_pin(verb, a_type, b_type, pol_index)
            if not rel_is_suggested(a_type, verb, b_type):
                stats.skipped_not_suggested += 1
                continue
            key = (_oid(a), verb, _oid(b))
            if key in existing:
                continue
            rule = f"attack-reference:{aid_a}>{aid_b}"
            if _refuse(key, rule, [], forbidden or {}, stats):
                continue
            if not cfg["reference"]:
                # Opt-in for the exported bundle (#666, ADR-0106): the edge is
                # recorded as a withheld candidate for the ledger/Review, not
                # appended, so no export path ships it — and transitive
                # inference cannot use it as a premise either.  `reference:
                # true` ships it below, with its provenance intact, as before.
                # Withheld candidates count toward the same max_new_edges
                # budget as added edges: the ledger never lists more.
                if stats.total_added + len(stats.reference_withheld) >= cfg["max_new_edges"]:
                    stats.capped = True
                    return
                stats.reference_withheld.append({
                    "source_ref": _oid(a), "relationship_type": verb,
                    "target_ref": _oid(b), "rule": rule, "reason": REFERENCE_POLICY_OFF,
                })
                continue
            if stats.total_added >= cfg["max_new_edges"]:
                stats.capped = True
                return
            stix_objects.append(
                _make_inferred_rel(
                    a, verb, b, 0.85, rule, [],
                    label=EXTERNAL_REFERENCE,
                )
            )
            existing.add(key)
            stats.reference_added += 1


# ── Step 2 — deterministic transitive inference ───────────────────────────────
def _existing_edges(stix_objects: list) -> set[tuple[str, str, str]]:
    return {_rel_triple(o) for o in stix_objects if _is_rel(o)}


def _refuse(key: tuple[str, str, str], rule: str, premises: list[str],
            forbidden: dict[tuple[str, str, str], str], stats: CompletionStats) -> bool:
    """True when `key` is a triple an analyst ruled out, which no engine adds.
    The refusal is recorded once per triple and rule; it costs no budget."""
    reason = forbidden.get(key)
    if reason is None:
        return False
    source_ref, verb, target_ref = key
    if not any(r["source_ref"] == source_ref and r["relationship_type"] == verb
               and r["target_ref"] == target_ref and r["rule"] == rule for r in stats.refused):
        entry: dict[str, Any] = {"source_ref": source_ref, "relationship_type": verb,
                                 "target_ref": target_ref, "rule": rule, "reason": reason}
        if premises:
            entry["inferred_from"] = list(premises)
        stats.refused.append(entry)
    return True


def _make_inferred_rel(src, verb, tgt, confidence, rule_label, premises,
                       evidence_text="", label="inferred"):
    kwargs = dict(
        relationship_type=verb,
        source_ref=_oid(src),
        target_ref=_oid(tgt),
        # ADR-0134 (#934): an inferred edge is not stated in the report, so its
        # confidence never reaches the auto-accept tier.
        confidence=max(0, min(100, int(cap_confidence(confidence, rule_label.split(":", 1)[0]) * 100))),
        allow_custom=True,
        x_evidence_label=label,
        x_inference_rule=rule_label,
        x_inferred_from=list(premises),
    )
    if evidence_text:
        kwargs["x_evidence_text"] = evidence_text[:500]
    return stix2.Relationship(**kwargs)


def _infer_transitive(
    stix_objects: list, pol_index: dict, cfg: dict, stats: CompletionStats,
    forbidden: Optional[dict[tuple[str, str, str], str]] = None,
) -> None:
    id_to_obj = {_oid(o): o for o in stix_objects if _has_id(o) and not _is_rel(o)}
    rels = [o for o in stix_objects if _is_rel(o)]

    # Adjacency: source_id -> list of (verb, target_id, rel_obj)
    # The third element is a stix2 Relationship, duck-typed like the SDOs above.
    out_edges: dict[str, list[tuple[str, str, Any]]] = {}
    for r in rels:
        # A relationship the report denies is never a premise (#1864, ADR-0119).
        # `existing` below still counts it, so it blocks the same triple.
        if denies(r):
            continue
        out_edges.setdefault(r.get("source_ref"), []).append(
            (r.get("relationship_type"), r.get("target_ref"), r)
        )

    existing = _existing_edges(stix_objects)
    new_objs: list = []

    for a_id, ab_list in out_edges.items():
        a = id_to_obj.get(a_id)
        if a is None:
            continue
        for v_ab, b_id, r_ab in ab_list:
            for v_bc, c_id, r_bc in out_edges.get(b_id, []):
                if c_id == a_id:
                    continue   # no 2-cycles back to source
                v_ac = _TRANSITIVE_RULES.get((v_ab, v_bc))
                if not v_ac:
                    continue
                c = id_to_obj.get(c_id)
                if c is None:
                    continue
                a_type, c_type = _otype(a), _otype(c)
                v_ac = _apply_pin(v_ac, a_type, c_type, pol_index)
                if not rel_is_suggested(a_type, v_ac, c_type):
                    stats.skipped_not_suggested += 1
                    continue
                key = (a_id, v_ac, c_id)
                if key in existing:
                    continue
                rule = f"transitive:{v_ab}+{v_bc}"
                if _refuse(key, rule, [_oid(r_ab), _oid(r_bc)], forbidden or {}, stats):
                    continue
                if stats.total_added >= cfg["max_new_edges"]:
                    stats.capped = True
                    stix_objects.extend(new_objs)
                    return
                conf = min(
                    r_ab.get("confidence", 50), r_bc.get("confidence", 50)
                ) / 100.0 * 0.9
                new_objs.append(
                    _make_inferred_rel(
                        a, v_ac, c, conf, rule,
                        [_oid(r_ab), _oid(r_bc)],
                    )
                )
                existing.add(key)
                stats.transitive_added += 1

    stix_objects.extend(new_objs)


# ── Step 3 — long-distance relation prediction (opt-in, injected LLM) ──────────
# Only these objects are central nodes or endpoints (issue #417): an Artifact,
# an observable or a marking is never linked by a long-distance edge, and an
# observable's Indicator stands in for it (ADR-0062).  A Report is built after
# completion, so it is not in the graph here.
LONG_DISTANCE_TYPES: frozenset[str] = SDO_TYPES - {"indicator", "report"}
_NOT_AN_SDO = "not_an_sdo"
# The reason of a `related-to` it proposed that no rule asks for (ADR-0146).
GENERIC_LINK = "generic_link"


def _connected_components(node_ids: set[str], rels: list) -> list[set[str]]:
    parent = {n: n for n in node_ids}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for r in rels:
        s, t = r.get("source_ref"), r.get("target_ref")
        if s in parent and t in parent:
            parent[find(s)] = find(t)
    comps: dict[str, set[str]] = {}
    for n in node_ids:
        comps.setdefault(find(n), set()).add(n)
    return list(comps.values())


def _degree_map(rels: list) -> dict[str, int]:
    deg: dict[str, int] = {}
    for r in rels:
        deg[r.get("source_ref")] = deg.get(r.get("source_ref"), 0) + 1
        deg[r.get("target_ref")] = deg.get(r.get("target_ref"), 0) + 1
    return deg


def _infer_long_distance(
    stix_objects: list,
    report_text: str,
    infer: Callable[[object, object, str], Optional[InferredEdge]],
    pol_index: dict,
    cfg: dict,
    stats: CompletionStats,
    forbidden: Optional[dict[tuple[str, str, str], str]] = None,
    generic_links: bool = True,
) -> None:
    """CTINexus Phase 3: pick a central node per disconnected sub-graph and ask
    ``infer`` for the relation to the report's topic node.

    Only SDOs (``LONG_DISTANCE_TYPES``) are candidates; an edge the model
    proposes to a non-SDO object is refused into ``stats.refused`` (issue #417)."""
    all_objs = {
        _oid(o): o for o in stix_objects if _has_id(o) and not _is_rel(o)
    }
    id_to_obj = {
        i: o for i, o in all_objs.items() if _otype(o) in LONG_DISTANCE_TYPES
    }
    # Only the SDO graph is split into connected components. With fewer than two components
    # there is nothing to bridge. Each component is represented by its most connected node
    # (ties broken by id, so the choice is deterministic). The most connected of those
    # representatives is the topic node, and every other one gets one inference toward it.
    rels = [o for o in stix_objects if _is_rel(o)]
    deg = _degree_map(rels)
    comps = _connected_components(set(id_to_obj), rels)
    if len(comps) < 2:
        return

    def central(comp: set[str]) -> str:
        return max(comp, key=lambda n: (deg.get(n, 0), n))

    centrals = [central(c) for c in comps]
    topic = max(centrals, key=lambda n: (deg.get(n, 0), n))
    existing = _existing_edges(stix_objects)

    # The cap on new edges is checked before each inference, so the loop stops at the cap
    # and records that it was reached (stats.capped). An inferer error skips only its own
    # component. An edge is kept only when its verb is valid, its endpoints are known and
    # distinct, the policy suggests it and no existing or forbidden edge has the same key.
    for cnode in centrals:
        if cnode == topic:
            continue
        if stats.total_added >= cfg["max_new_edges"]:
            stats.capped = True
            return
        src_obj, tgt_obj = id_to_obj[cnode], id_to_obj[topic]
        try:
            edge = infer(src_obj, tgt_obj, report_text)
        except Exception as exc:  # an inferer error must not break mapping
            stats.notes.append(f"long_distance inferer error: {exc}")
            continue
        if not edge or edge.verb not in VALID_REL_TYPES:
            continue
        s = all_objs.get(edge.source_id)
        t = all_objs.get(edge.target_id)
        if s is None or t is None or _oid(s) == _oid(t):
            continue
        verb = _apply_pin(edge.verb, _otype(s), _otype(t), pol_index)
        if not rel_is_suggested(_otype(s), verb, _otype(t)):
            stats.skipped_not_suggested += 1
            continue
        key = (_oid(s), verb, _oid(t))
        if key in existing:
            continue
        if _otype(s) not in LONG_DISTANCE_TYPES or _otype(t) not in LONG_DISTANCE_TYPES:
            _refuse(key, "long-distance", [], {key: _NOT_AN_SDO}, stats)
            continue
        if _refuse(key, "long-distance", [], forbidden or {}, stats):
            continue
        if not generic_links and verb == GENERIC_VERB and not _is_pinned(_otype(s), _otype(t), pol_index):
            _refuse(key, "long-distance", [], {key: GENERIC_LINK}, stats)
            continue
        stix_objects.append(
            _make_inferred_rel(
                s, verb, t, edge.confidence, "long-distance", [],
                evidence_text=edge.evidence_text,
            )
        )
        existing.add(key)
        stats.long_distance_added += 1


# ── orchestrator ──────────────────────────────────────────────────────────────
def complete_graph(
    stix_objects: list,
    *,
    policy: Optional[dict] = None,
    report_text: str = "",
    long_distance_infer: Optional[
        Callable[[object, object, str], Optional[InferredEdge]]
    ] = None,
    forbidden: Optional[dict[tuple[str, str, str], str]] = None,
    generic_links: bool = True,
) -> CompletionStats:
    """Enrich ``stix_objects`` in place with alias merges + inferred edges.

    Runs before the Report SDO is built so new edges are wrapped in object_refs
    and provenance-stamped like any other object.  Returns a CompletionStats.

    ``forbidden`` maps (source_ref, relationship_type, target_ref) to why it
    does not ship (REJECTED_BY_ANALYST, HELD_FOR_REVIEW): no engine adds such a
    triple, nor the reverse of one whose verb names no direction, and each
    refusal lands in ``stats.refused``.

    ``generic_links`` False refuses a `related-to` of the long-distance inferer that
    no pinned rule asks for (ADR-0146): a model's guess that names no relationship.
    """
    stats = CompletionStats()
    cfg = _completion_cfg(policy)
    pol_index = _pol_index(policy)
    forbidden = dict(forbidden or {})

    if cfg["alias"]:
        try:
            _merge_aliases(stix_objects, cfg, stats)
        except Exception as exc:   # completion must never break the bundle
            stats.notes.append(f"alias merge failed: {exc}")
        # A forbidden triple names the objects as Stage 4 built them: follow
        # each absorbed id to the node it was merged into.
        if stats.merged_ids:
            remap = stats.merged_ids
            moved: dict[tuple[str, str, str], str] = {}
            for (s, v, t), why in forbidden.items():
                key = (remap.get(s, s), v, remap.get(t, t))
                if moved.get(key) != REJECTED_BY_ANALYST:
                    moved[key] = why
            forbidden = moved
    forbidden = both_directions(forbidden)

    # Reference grounding runs BEFORE transitive inference so curated edges can
    # also serve as premises for compositions.  It always runs: with the policy
    # off (the default, #666/ADR-0106) its edges are withheld to the ledger as
    # candidates instead of being appended, so they are no premises either.
    try:
        _ground_reference(stix_objects, pol_index, cfg, stats, forbidden)
    except Exception as exc:
        stats.notes.append(f"reference grounding failed: {exc}")

    if cfg["transitive"]:
        try:
            _infer_transitive(stix_objects, pol_index, cfg, stats, forbidden)
        except Exception as exc:
            stats.notes.append(f"transitive inference failed: {exc}")

    if cfg["long_distance"] and long_distance_infer is not None:
        try:
            _infer_long_distance(
                stix_objects, report_text, long_distance_infer,
                pol_index, cfg, stats, forbidden, generic_links,
            )
        except Exception as exc:
            stats.notes.append(f"long-distance inference failed: {exc}")

    if cfg["comention_identify"]:
        # ADR-0135 (#667): the actor × target product is a co-mention inference,
        # not a link the report states per pair.  Edges are only stamped, never
        # created, so a refused or held triple cannot come back through here.
        try:
            stats.comentions_identified = identify_comention_edges(stix_objects)
        except Exception as exc:   # completion must never break the bundle
            stats.notes.append(f"co-mention identification failed: {exc}")

    logger.info(
        "[Stage 4b] graph completion: merged=%d, reference=+%d (withheld=%d), "
        "transitive=+%d, long_distance=+%d, comention_identified=%d, "
        "skipped_not_suggested=%d, refused=%d%s",
        stats.aliases_merged, stats.reference_added, len(stats.reference_withheld),
        stats.transitive_added, stats.long_distance_added, len(stats.comentions_identified),
        stats.skipped_not_suggested,
        len(stats.refused), " (capped)" if stats.capped else "",
    )
    return stats
