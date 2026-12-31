"""Rank detection rules by what a report actually contains (ADR-0014).

Coverage (ADR-0008) answers "does a rule exist for this technique?".  This
module answers a different question — *which rules should an analyst read
first?* — and answers it from the report's technical content: hashes, domains,
IPs, binaries, paths, registry keys, tool names, CVEs, plus the platform the
intrusion actually happened on.  The ATT&CK tag is kept as one term among
several, so behaviour-only reports still get proposals; it just no longer
*selects* on its own.

Deterministic and offline: no model, no network, no randomness — the same store
and the same accepted entities always produce the same ranking (ADR-0008's
constraint on the detection artifact).
"""
from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pipeline.decisions import SHIPS
from pipeline.detection.control import is_ubiquitous
from pipeline.detection.observables import Observable, observables_from_entities, report_platform
from pipeline.detection.store import (
    atom_document_frequency,
    atom_hits,
    atom_index_built,
    canonical_rule_count,
    rule_details,
    techniques_for_rules,
)

if TYPE_CHECKING:  # the job-store connection type (ADR-0045); annotation only
    from api.db_backend import DBConnection

# ── Tunables — every weight in the ranking lives here ────────────────────────

#: Which rule atom classes a report observable class may legitimately match.
#: An IP can show up in a rule's command line; a registry key only ever matches
#: a registry field.
#: `strlit` and `pipe` were indexed and referenced by nothing: 53,517 and 14,468
#: atoms reachable by no report class at all. All 16,314 canonical YARA rules
#: carry no ATT&CK tag, so an exact hash was their only way in. Measured after
#: widening, across seven real reports: YARA rules with evidence 32 → 73,
#: Suricata 71 → 117, Sigma 467 → 468 (ADR-0030).
MATCHABLE: dict[str, frozenset[str]] = {
    "hash":     frozenset({"hash", "strlit"}),
    "ip":       frozenset({"ip", "url", "cmdline", "strlit"}),
    "domain":   frozenset({"domain", "url", "cmdline", "strlit"}),
    "url":      frozenset({"url", "cmdline", "strlit"}),
    "file":     frozenset({"file", "image", "cmdline", "strlit"}),
    "image":    frozenset({"image", "file", "cmdline", "strlit"}),
    "registry": frozenset({"registry", "strlit"}),
    "user":     frozenset({"user"}),
    "port":     frozenset({"port"}),
    "name":     frozenset({"image", "file", "service", "cmdline", "strlit", "pipe"}),
}

#: How much a match of this observable class is worth before IDF. A hash match
#: is near-proof; a port match is near-noise.
CLASS_WEIGHT: dict[str, float] = {
    "hash": 1.00, "url": 0.90, "domain": 0.85, "ip": 0.80,
    "registry": 0.75, "image": 0.70, "cve": 0.80, "file": 0.60,
    "name": 0.50, "user": 0.40, "port": 0.25,
}

#: A substring hit ("meshagent" inside "meshagent64.exe") is real but weaker
#: than an exact value match.
PARTIAL_FACTOR = 0.55

#: Technique contribution — deliberately below the weight of a single strong
#: observable match, since it is what over-selected before.
#:
#: This is the *ceiling*, not the value (ADR-0018): the term is scaled by the
#: technique's IDF and by how many techniques the rule carries. As a flat constant
#: it gave ~1,400 rules per report an identical score, so past the handful of
#: evidence-backed hits the list was ordered alphabetically.
TECH_EXACT = 0.30
TECH_PARENT = 0.18

#: Parent-technique matches keep their ADR-0014 discount as a *ratio* now that the
#: term is weighted: TECH_PARENT / TECH_EXACT.
TECH_PARENT_RATIO = TECH_PARENT / TECH_EXACT

#: Floor under the technique IDF. Unlike an atom match — where a hit on `cmd.exe`
#: genuinely carries no information — a technique tag match always means the rule
#: addresses something the report describes, so IDF should modulate it, never
#: annihilate it. Without the floor the term collapses to exactly 0 whenever a
#: technique is carried by every canonical rule, which is unreachable on a real
#: store (the commonest, T1059 at 358 of 6,349 rules, scores 0.33) but routine on
#: a small or freshly-seeded one, where it would flatten the ranking to zero.
TECH_IDF_FLOOR = 0.15

#: A rule tagged with many techniques is diffuse; one tagged with a single
#: technique is *about* that technique. Damping is 1/sqrt(n): gentle enough that a
#: 2-technique rule keeps 71% of its weight, firm enough to separate an 8-technique
#: rule (35%). Measured: IDF alone still left a 200-rule tie, IDF x breadth 107.
def technique_breadth(n_techniques: int) -> float:
    """Damp a rule's technique term by how many techniques it carries."""
    return 1.0 / math.sqrt(max(1, n_techniques))

#: A rule written for another OS than the report is demoted, never dropped: a
#: mixed intrusion can legitimately involve both.
PLATFORM_MISMATCH_FACTOR = 0.40

#: Shortest string that may be substring-matched. Rule atoms include bare
#: extension fragments (".exe", ".dll", "http"); below this length containment
#: is meaningless — every Windows binary "matches" ".exe".
MIN_PARTIAL_LEN = 8

#: A substring match must also cover a real share of the longer string. Without
#: it, "meshagent64-v2.exe" would match a rule looking for any ".exe" download.
MIN_PARTIAL_RATIO = 0.5

#: No longer consulted by `rank_rules` since ADR-0030 replaced the noisy-OR with
#: `corroborate`. Kept because `combine` is still exported and tested, and because
#: the cap is what the new curve is measured against.
MAX_SCORING_MATCHES = 4

#: A tool or malware name in more than this many rule titles or descriptions is a
#: category label, not an identity: dropped from title matching.  An absolute count
#: (#897), not a share of the candidate set: every rule whose text names the report's
#: names joins that set (_text_rule_ids), so the share measured the name against
#: itself and dropped Remcos (64 rules of 271 candidates) from a Remcos report.
#: Measured on a 75,138-rule store (2026-11-23): medium 13,473, route 844 and
#: powershell 749 are dropped; sliver 489, cobalt strike 446, apt28 190, remcos 64
#: keep their evidence.  A spurious name under it ("tool set", 347) still passes:
#: frequency cannot tell it from an identity, which is Stage 2's to fix.  The same
#: bound as the artifact view (pipeline/detection/artifacts.py).
NAME_TITLE_MAX_RULES = 500


@dataclass(frozen=True, slots=True)
class Match:
    """One piece of evidence for why a rule was proposed."""

    obs_class: str      # report side ("domain")
    atom_class: str     # rule side ("cmdline"), or "title" for a text match
    value: str          # the normalized value that matched
    display: str        # the report's original spelling, for the UI
    exact: bool         # False = substring match
    weight: float       # contribution to the score
    discriminating: bool = True   # False = ubiquitous value, never corroborates


@dataclass(slots=True)
class Proposal:
    """A ranked rule proposal with its evidence."""

    rule_id: str
    corpus: str
    title: str
    severity: str
    license: str
    source_ref: str
    platform: str
    score: float
    tier: str                                     # direct | behavioural | weak
    techniques: list[str] = field(default_factory=list)   # report techniques covered
    matches: list[Match] = field(default_factory=list)
    format: str = "sigma"                         # source rule language — Sigma / Suricata / YARA
    evidence_count: int = 0   # distinct DISCRIMINATING observables matched
    support_count: int = 0    # distinct ubiquitous observables matched

    def as_dict(self) -> dict:
        """The proposal as a dict for the API: the score rounded to four places, and each match with
        its class, value and weight."""
        return {
            "id": self.rule_id, "corpus": self.corpus, "title": self.title,
            "severity": self.severity, "license": self.license,
            "source_ref": self.source_ref, "platform": self.platform,
            "format": self.format,
            "score": round(self.score, 4), "tier": self.tier,
            "techniques": self.techniques,
            "evidence_count": self.evidence_count,
            "support_count": self.support_count,
            "matches": [
                {"obs_class": m.obs_class, "field": m.atom_class, "value": m.value,
                 "display": m.display, "exact": m.exact, "weight": round(m.weight, 4),
                 "discriminating": m.discriminating}
                for m in self.matches
            ],
        }


# ── Scoring primitives ───────────────────────────────────────────────────────

def idf(df: int, total: int) -> float:
    """Inverse document frequency of an atom value, normalized to 0..1.

    This is what separates a meaningful match from a meaningless one without a
    hand-written stoplist: `cmd.exe` appears in thousands of rules and scores
    ~0, a campaign-specific binary appears in none and scores ~1.
    """
    if total <= 1:
        return 1.0
    return max(0.0, min(1.0, math.log(total / (1 + max(0, df))) / math.log(total)))


def combine(weights: Iterable[float]) -> float:
    """Noisy-OR of independent match weights — saturating, never above 1.

    Additive scoring would let ten weak matches outrank one hash match; this
    keeps a single strong piece of evidence decisive while still rewarding
    corroboration.
    """
    product = 1.0
    for w in weights:
        product *= (1.0 - max(0.0, min(1.0, w)))
    return 1.0 - product


def corroborate(weights: Iterable[float]) -> float:
    """Saturating sum of independent match weights — 0..1, never above 1.

    Replaces the noisy-OR over a hard cap of MAX_SCORING_MATCHES (ADR-0030).
    Noisy-OR saturated so fast that a third and a fourth genuine observable
    changed almost nothing (0.99 → 0.997); summing inside `1 - exp(-x)` keeps
    headroom while still bounding the result, so corroboration keeps paying.
    """
    total = sum(max(0.0, w) for w in weights)
    return 1.0 - math.exp(-total)


def platform_factor(rule_platform: str, report_plat: str) -> float:
    """1.0 when the rule's OS is compatible with the report's, else a demotion."""
    if not rule_platform or report_plat in ("", "multi"):
        return 1.0
    return 1.0 if rule_platform == report_plat else PLATFORM_MISMATCH_FACTOR


def tier_of(has_evidence: bool, has_technique: bool, compatible: bool) -> str:
    """direct = matched report content; behavioural = technique only; weak = off-platform."""
    if has_evidence:
        return "direct"
    if has_technique and compatible:
        return "behavioural"
    return "weak"


def _parent(technique_id: str) -> str | None:
    """"T1059.001" → "T1059"; a parent technique has no parent."""
    return technique_id.split(".", 1)[0] if "." in technique_id else None


# ── Matching ─────────────────────────────────────────────────────────────────

def _exact_matches(
    conn: DBConnection, observables: list[Observable]
) -> dict[str, list[tuple[Observable, str, str]]]:
    """Rules holding a report observable verbatim.

    Returns rule_id → [(observable, atom_class, matched atom value)].
    """
    by_value: dict[str, list[Observable]] = {}
    for obs in observables:
        if obs.obs_class in MATCHABLE:
            by_value.setdefault(obs.value, []).append(obs)
    if not by_value:
        return {}

    hits: dict[str, list[tuple[Observable, str, str]]] = {}
    for rule_id, atom_class, value in atom_hits(conn, by_value):
        for obs in by_value.get(value, ()):
            if atom_class in MATCHABLE[obs.obs_class]:
                hits.setdefault(rule_id, []).append((obs, atom_class, value))
    return hits


def _substring_ok(needle: str, hay: str) -> bool:
    """Is a containment between two atom values meaningful, in either direction?

    Rule atoms include bare fragments (".exe", "http", "/opera.exe"), so plain
    containment links a campaign binary to any rule that downloads *some* .exe.
    Requiring both a real length and a real share of the longer string keeps the
    legitimate case ("meshagent" inside "meshagent64.exe") and drops the rest.
    """
    if needle == hay:
        return False
    short, long = (needle, hay) if len(needle) <= len(hay) else (hay, needle)
    if len(short) < MIN_PARTIAL_LEN or short not in long:
        return False
    return len(short) / len(long) >= MIN_PARTIAL_RATIO


def _partial_matches(
    conn: DBConnection,
    observables: list[Observable],
    candidates: set[str],
) -> dict[str, list[tuple[Observable, str, str]]]:
    """Substring hits, restricted to rules already in the candidate set.

    Scoped on purpose: a report's tool name ("meshagent") legitimately matches a
    rule's binary ("meshagent64.exe"), but running containment over the whole
    242k-row atom index on every request would cost seconds. Rules reachable
    *only* by substring are therefore not surfaced — exact matching already
    reaches untagged rules, which is the recall gap that mattered.
    """
    needles = [
        o for o in observables
        if o.obs_class in MATCHABLE and len(o.value) >= MIN_PARTIAL_LEN
    ]
    if not needles or not candidates:
        return {}

    ids = sorted(candidates)
    hits: dict[str, list[tuple[Observable, str, str]]] = {}
    for i in range(0, len(ids), 400):
        batch = ids[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        for rule_id, atom_class, value in conn.execute(
            f"SELECT rule_id, atom_class, value FROM rule_atoms "
            f"WHERE rule_id IN ({placeholders})",
            batch,
        ).fetchall():
            for obs in needles:
                if atom_class in MATCHABLE[obs.obs_class] and _substring_ok(obs.value, value):
                    hits.setdefault(rule_id, []).append((obs, atom_class, value))
    return hits


#: What may join the words of a name as a rule author writes it: "Cobalt Strike",
#: "Cobalt_Strike", "Cobalt-Strike", "CobaltStrike" are one name.
_NAME_WORD_GLUE = r"[\s_\-./]*"


def _name_pattern(name: str) -> re.Pattern[str] | None:
    """The lowercased `name`, its words joined by anything _NAME_WORD_GLUE allows,
    or None when `name` holds only separators or whitespace (#1865)."""
    words = [w for w in re.split(r"[\s_\-./]+", name.lower()) if w]
    if not words:
        return None
    return re.compile(_NAME_WORD_GLUE.join(re.escape(w) for w in words))


def _names(pattern: re.Pattern[str] | None, text: str, raw: str) -> bool:
    """Does the lowercased `text` hold the name as a whole word (#1004)?

    A letter or digit glued before it, or a letter glued after it, makes it part
    of another word ("Molerats", "phishing") -- except a case change in `raw`,
    which is a word boundary in a rule name ("HKTL_MimikatzLoader", "ApolloRemcos").
    A digit after it is a version ("Remcos3"), not another word.  `raw` is `text`
    before lower(), used only when the two are the same length.
    """
    if pattern is None or not pattern.pattern:
        return False
    camel = len(raw) == len(text)
    for m in pattern.finditer(text):
        s, e = m.span()
        if s == e:
            continue
        before_ok = (s == 0 or not text[s - 1].isalnum()
                     or (camel and s > 0 and s < len(raw)
                         and raw[s].isupper() and not raw[s - 1].isupper()))
        after_ok = (e == len(text) or not text[e].isalpha()
                    or (camel and e > 0 and e < len(raw)
                        and raw[e].isupper() and raw[e - 1].islower()))
        if before_ok and after_ok:
            return True
    return False


def _text_matches(
    observables: list[Observable], details: dict[str, dict]
) -> dict[str, list[tuple[Observable, str, str]]]:
    """CVE ids and tool/malware names appearing in a rule's title or description.

    A rule *named* after the tool the report describes is a strong proposal even
    when no field value matches. A name in more than NAME_TITLE_MAX_RULES rule
    texts is dropped as non-discriminative.  The candidate set holds every rule
    whose text names a report name (_text_rule_ids), so counting the matches in
    it counts them in the whole store.
    """
    needles = [o for o in observables
               if o.obs_class == "cve"
               or (o.obs_class == "name" and len(o.value) >= 4
                   and _name_pattern(o.value) is not None)]
    if not needles or not details:
        return {}

    raw = {rid: f"{d.get('title') or ''} {d.get('description') or ''}" for rid, d in details.items()}
    texts = {rid: text.lower() for rid, text in raw.items()}
    limit = NAME_TITLE_MAX_RULES

    hits: dict[str, list[tuple[Observable, str, str]]] = {}
    for obs in needles:
        if obs.obs_class == "cve":
            # A CVE id must match as a WHOLE id: cve-2024-1234 is not evidence
            # for a rule about cve-2024-12345, which a plain substring test
            # would claim.  A following digit extends the id; a preceding
            # letter/digit/hyphen glues it to another token.  Its separators may
            # also be underscores, as a title writes it (#902).
            pat = re.compile(r"(?<![a-z0-9-])" + re.escape(obs.value).replace(r"\-", "[-_]")
                             + r"(?![0-9])")
            matched = [rid for rid, text in texts.items() if pat.search(text)]
        else:
            # A name as a WHOLE word (#1004): "rats" is not evidence for a
            # Molerats rule, nor "fish" for a phishing one.
            name_pat = _name_pattern(obs.value)
            if name_pat is None:
                continue
            matched = [rid for rid, text in texts.items() if _names(name_pat, text, raw[rid])]
        # Only names need the share guard; a CVE id is specific by construction.
        if obs.obs_class == "name" and len(matched) > limit:
            continue
        for rid in matched:
            hits.setdefault(rid, []).append((obs, "title", obs.value))
    return hits


def _text_rule_ids(conn: DBConnection, observables: list[Observable]) -> set[str]:
    """Canonical rule ids whose title or description names a cve/name observable.

    Rules dedicated to a CVE, or YARA/Suricata rules with no ATT&CK tag that
    only match by title, never reach `rank_rules`' candidate set through atoms
    or technique tags -- this query finds them so `_text_matches` can rank them.
    Over-inclusive on purpose (plain LIKE): the boundary-checked `_text_matches`
    makes the final call.
    """
    needles = [o for o in observables
               if o.obs_class == "cve"
               or (o.obs_class == "name" and len(o.value) >= 4
                   and _name_pattern(o.value) is not None)]
    if not needles:
        return set()
    out: set[str] = set()
    for i in range(0, len(needles), 100):
        batch = needles[i:i + 100]
        # A CVE id is also written with underscores in a title (#902): search both spellings.
        terms = [o.value for o in batch]
        terms += [o.value.replace("-", "_") for o in batch if o.obs_class == "cve"]
        # A name of several words is also written glued or with "_" / "-" in a rule
        # title ("CobaltStrike", "Cobalt_Strike"): _text_matches accepts all of them (#1004).
        for o in batch:
            if o.obs_class == "name" and re.search(r"[\s_\-./]", o.value):
                words = [w for w in re.split(r"[\s_\-./]+", o.value) if w]
                terms += sorted({sep.join(words) for sep in ("", "_", "-", " ")} - {o.value})
        clauses = " OR ".join(
            "(lower(title) LIKE ? ESCAPE '\\' OR lower(description) LIKE ? ESCAPE '\\')"
            for _ in terms
        )
        params: list[str] = []
        for term in terms:
            esc = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params += [f"%{esc}%", f"%{esc}%"]
        rows = conn.execute(
            f"SELECT id FROM detection_rules WHERE is_canonical=1 AND ({clauses})",
            params,
        ).fetchall()
        out.update(r[0] for r in rows)
    return out


# ── Entry point ──────────────────────────────────────────────────────────────

def rank_rules(
    conn: DBConnection,
    entity_rows: Iterable[dict],
    technique_ids: Iterable[str],
    *,
    limit: int = 200,
) -> dict:
    """Rank the store's rules against one report.

    Args:
        conn: open store connection.
        entity_rows: the report's entities (mappings with value + entity_type).
        technique_ids: the report's ATT&CK techniques.
        limit: how many proposals to return (the tail is counted, not returned).

    Returns a dict ready to serialize: the observable profile, the inferred
    platform, tier counts, and the ranked proposals with their evidence.
    """
    observables = observables_from_entities(entity_rows)
    plat = report_platform(observables)
    techniques = [t.upper() for t in technique_ids if t]

    # Rule technique tag → the report technique(s) it covers, with the ADR-0008
    # parent→sub roll-up (a rule on T1059 covers a report's T1059.004).
    covers: dict[str, set[str]] = {}
    is_parent_tag: dict[str, bool] = {}
    for t in techniques:
        covers.setdefault(t, set()).add(t)
        is_parent_tag[t] = False
        parent = _parent(t)
        if parent:
            covers.setdefault(parent, set()).add(t)
            is_parent_tag.setdefault(parent, True)

    tech_rules: dict[str, set[str]] = {}     # rule_id → report techniques covered
    tech_weight: dict[str, float] = {}       # rule_id → best technique weight
    if covers:
        from pipeline.detection.store import (
            canonical_rule_ids_for_techniques,
            technique_counts_for_rules,
            technique_document_frequency,
        )
        # IDF on the technique axis (ADR-0018), the same argument that makes atom
        # IDF work: "tagged T1059" is worth almost nothing when 358 rules carry
        # T1059, and a lot when the technique is carried by a handful.
        tech_df = technique_document_frequency(conn, covers.keys())
        tech_total = canonical_rule_count(conn) or 1
        weight_of_tag = {
            tag: TECH_EXACT
            * max(TECH_IDF_FLOOR, idf(tech_df.get(tag, 0), tech_total))
            * (TECH_PARENT_RATIO if is_parent_tag.get(tag) else 1.0)
            for tag in covers
        }

        for tag, rule_id in canonical_rule_ids_for_techniques(conn, covers):
            tag = tag.upper()
            tech_rules.setdefault(rule_id, set()).update(covers.get(tag, ()))
            w = weight_of_tag.get(tag, 0.0)
            if w > tech_weight.get(rule_id, 0.0):
                tech_weight[rule_id] = w

        # Breadth damping is per *rule*, so it applies once the best tag is known.
        breadth_of = technique_counts_for_rules(conn, tech_rules.keys())
        for rule_id, w in tech_weight.items():
            tech_weight[rule_id] = w * technique_breadth(breadth_of.get(rule_id, 1))

    exact = _exact_matches(conn, observables)
    candidates = set(tech_rules) | set(exact)
    # CVE-dedicated and title-only rules join the candidate set by their text.
    candidates |= _text_rule_ids(conn, observables)

    details = rule_details(conn, candidates)
    partial = _partial_matches(conn, observables, candidates)
    textual = _text_matches(observables, details)

    # IDF is keyed on the *matched atom value*, not on the observable. For a
    # substring match the observable itself is in no rule (df 0 → idf 1.0), so
    # weighting it that way would give a ".exe" fragment hit a perfect score.
    matched_values = {
        value
        for source in (exact, partial)
        for rows in source.values()
        for _obs, _cls, value in rows
    }
    df = atom_document_frequency(conn, matched_values)

    total_rules = canonical_rule_count(conn) or 1
    # Only rules reached purely by an observable need their tags looked up —
    # technique-matched rules already know which report techniques they cover.
    rule_techs = techniques_for_rules(conn, candidates - set(tech_rules))

    proposals: list[Proposal] = []
    for rule_id in candidates:
        meta = details.get(rule_id)
        if meta is None:
            continue   # demoted by the dedup pass between the two queries

        # One entry per source *entity*: a single file path is emitted as `file`,
        # `image` and can also hit a `cmdline` atom, and must not be counted
        # three times. Keep its strongest match.
        best: dict[str, Match] = {}
        for source, is_exact in ((exact, True), (partial, False), (textual, True)):
            for obs, atom_class, value in source.get(rule_id, ()):
                base = CLASS_WEIGHT.get(obs.obs_class, 0.3)
                w = base * idf(df.get(value, 0), total_rules)
                if not is_exact:
                    w *= PARTIAL_FACTOR
                disc = not is_ubiquitous(obs.obs_class, obs.value)
                current = best.get(obs.display)
                # A discriminating match outranks any ubiquitous one of the
                # same entity, whatever their raw weights: "/etc/x/hosts" must
                # not give way to its "hosts" basename, which scores nothing (#332).
                if current is None or (disc, w) > (current.discriminating, current.weight):
                    best[obs.display] = Match(obs.obs_class, atom_class, obs.value,
                                              obs.display, is_exact, w, disc)

        # A rule that only the LIKE pre-filter proposed, and that no boundary-checked
        # match backs, has no evidence at all: not a proposal.
        if not best and rule_id not in tech_rules:
            continue

        # Evidence that counts, first — a `cmd.exe` hit is still shown, never scored.
        matches = sorted(best.values(), key=lambda m: (not m.discriminating, -m.weight))
        disc_weights = [m.weight for m in matches if m.discriminating]
        tech_component = tech_weight.get(rule_id, 0.0)
        factor = platform_factor(meta["platform"], plat)
        # The technique term enters the SAME sum rather than being added after:
        # that is what caps a tag-only rule at 1 - exp(-0.30) = 0.26, below any
        # single discriminating match.
        score = corroborate(disc_weights + [tech_component]) * factor

        proposals.append(Proposal(
            rule_id=rule_id,
            corpus=meta["corpus"],
            title=meta["title"],
            severity=meta["severity"] or "unknown",
            license=meta["license"] or "unknown",
            source_ref=meta["source_ref"] or "",
            platform=meta["platform"],
            format=meta.get("format") or "sigma",
            score=score,
            # `disc_weights`, not `matches`: a rule reached only through `cmd.exe`
            # has not matched report content in any sense worth calling direct.
            tier=tier_of(bool(disc_weights), rule_id in tech_rules, factor == 1.0),
            techniques=sorted(tech_rules.get(rule_id, ())) or rule_techs.get(rule_id, []),
            matches=matches[:8],     # evidence is for reading, not exhaustiveness
            evidence_count=sum(1 for m in matches if m.discriminating),
            support_count=sum(1 for m in matches if not m.discriminating),
        ))

    proposals.sort(key=lambda p: (-p.evidence_count, -p.score, p.corpus, p.title))

    counts = {"direct": 0, "behavioural": 0, "weak": 0}
    for p in proposals:
        counts[p.tier] = counts.get(p.tier, 0) + 1

    return {
        "platform": plat,
        "atom_index_built": atom_index_built(conn),
        "observables": [
            {"class": o.obs_class, "value": o.value,
             "display": o.display, "entity_type": o.entity_type}
            for o in observables
        ],
        "observables_total": len(observables),
        "candidate_total": len(proposals),
        "counts": counts,
        "corroborated_total": sum(1 for p in proposals if p.evidence_count >= 2),
        "returned": min(limit, len(proposals)),
        "proposals": [p.as_dict() for p in proposals[:limit]],
    }


def job_observable_rows(conn: DBConnection, job_id: str) -> list[dict]:
    """A job's accepted (or still-pending) entities, as plain mappings.

    Mirrors `coverage.job_technique_ids`' accept filter so the proposal list and
    the coverage matrix always describe the same report.  `conn` is the JOB
    store (PostgreSQL or SQLite, ADR-0045), not the rule store.
    """
    rows = conn.execute(
        "SELECT value, entity_type FROM entities "
        "WHERE job_id=? AND " + SHIPS,
        (job_id,),
    ).fetchall()
    return [{"value": r[0], "entity_type": r[1]} for r in rows]


def propose_for_job(
    conn: DBConnection, job_id: str, *, limit: int = 200,
    jobs_conn: DBConnection | None = None,
) -> dict:
    """Ranked, evidence-backed rule proposals for one report (ADR-0014).

    `conn` is the rule store; `jobs_conn` the job store when the two differ
    (ADR-0045), None meaning "same connection"."""
    from pipeline.detection.coverage import job_technique_ids

    result = rank_rules(
        conn,
        job_observable_rows(jobs_conn or conn, job_id),
        job_technique_ids(jobs_conn or conn, job_id),
        limit=limit,
    )
    return {"job_id": job_id, **result}
