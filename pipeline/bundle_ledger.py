"""
The mapping ledger: what Stage 4 did with each thing it was given (ADR-0061).

The review graph shows the job store's rows; the bundle is built from those rows
and then differs from them — edges are added (IoC plumbing, policy pins, graph
completion), verbs are rewritten (a pinned rule, a verb STIX does not suggest
for the pair), observable endpoints are routed through their Indicator, and
some rows never make it at all (an endpoint that resolves to nothing, a
self-loop created by alias resolution, a country with no ISO code).  Every one
of those decisions used to be silent.

`build_stix_bundle` records them here as it makes them, so the graph can show
the analyst the bundle that actually ships *and* what happened to each row on
the way.  The ledger is stored beside the bundle (`jobs.bundle_ledger_json`),
never inside it: it describes the build, it is not STIX content.

Shape of `to_dict()` (version 1):

    objects        {stix_id: {"origin": str, ...}}   why each object/SRO exists
    entities       [{value, entity_type, outcome, stix_id?, reason?, merged_via?, ...}]
    relationships  [{source_value, relationship_type, target_value, outcome,
                     stix_id?, final_type?, source_ref?, target_ref?,
                     changes: [...], reason?, merged_via?, merged_with?}]
    removed        [{stix_id, kind, reason, replaced_by?, name?, ...}]
                     not shipped: absorbed by an alias merge, a baseline
                     object left out (kind "baseline"), or a detection
                     rule that does not compile
    refused        [{source_ref, relationship_type, target_ref, origin, reason,
                     rule?, inferred_from?, actor?, target?, ioc_value?,
                     malware_name?}]   only when not
                     empty: an edge Stage 4 would have built and did not,
                     because a row with that triple was rejected
                     ("rejected_by_analyst") or is held for review
                     ("held_for_review"); ADR-0013, amendment 2026-10-26.
                     Or, for "targeted_location", because the report names
                     several threat actors, counted after the alias merge of
                     Stage 4b, and the actor × target product is not built
                     ("ambiguous_actor").
                     `origin` is the one the edge would have had in
                     `objects` ("ioc_association", "targeted_location",
                     "policy_pin", "completion_*"); `rule` the x_policy_rule or
                     x_inference_rule it would have carried
    withheld       [{source_ref, relationship_type, target_ref, origin, rule,
                     reason}]   only when not
                     empty: a Stage 4b reference-grounding edge the pass found
                     and did not ship because the export policy keeps ATT&CK's
                     edges out of the bundle (completion.reference off, the
                     default; #666, ADR-0106).  A candidate for Review, not a
                     refusal: no analyst ruled the triple out.  Never built, so
                     it has no stix id; `reason` is "reference_policy_off".
                     An alias or baseline merge follows each endpoint onto the
                     object that replaced it, as it does for `refused`.
    type_checks    [{name, claimed_type, entity_type, source, quote}]
                      Only when nonempty: the named entities whose type Stage 3t
                      checked and kept (#949), with the sentence that says it.
    object_aliases [{stix_id, value, source, outcome, sentence?, reason?}]
                      Only when nonempty: ATT&CK spellings considered as aliases
                      of a generated named object. `source` is "attack_text": the
                      report writes the spelling, and `sentence` is the sentence
                      around its first valid occurrence (or its first refused one),
                      cut to 300 characters on each side and marked "..." where cut.
                      "attack_row": only a shipping row carries it; no sentence.
                      `reason` is set when outcome is "refused".

Outcomes: "emitted" (this input produced the object), "merged" (it resolved to
an object or edge that already existed — `stix_id` / `merged_with` names it),
"dropped" (not in the bundle — `reason` says why).

`reason` of a merged entity or relationship is its last merge (the alias merge,
then the baseline match).  `merged_via` lists the earlier merges it went
through, in order, only when there were some (issue #416).
"""
from __future__ import annotations

from typing import Any

from pipeline.stix_access import field as stix_field

LEDGER_VERSION = 1

# Relationship origins that do not come from a job-store row.  An SRO with no
# recorded origin is classified from its own provenance properties (ADR-0024).
ORIGIN_EXTRACTED = "extracted"          # a relationships row (LLM or analyst)


def _inference_origin(rule: Any) -> str | None:
    if isinstance(rule, str):
        if rule.startswith("attack-reference"):
            return "completion_reference"
        if rule.startswith("transitive"):
            return "completion_transitive"
        if rule == "long-distance":
            return "completion_long_distance"
    return None


def _rel_origin_from_props(rel: Any) -> str:
    origin = _inference_origin(stix_field(rel, "x_inference_rule"))
    if origin is not None:
        return origin
    if stix_field(rel, "x_policy_rule"):
        return "policy_pin"
    return "unknown"


class MappingLedger:
    """Collects Stage 4's per-input decisions.  Cheap: a few dicts per input."""

    def __init__(self) -> None:
        self.objects: dict[str, dict] = {}
        self.entities: list[dict] = []
        self.relationships: list[dict] = []
        self.removed: list[dict] = []
        self.refused: list[dict] = []
        self.withheld: list[dict] = []
        self.object_aliases: list[dict] = []
        #: The named entities whose type Stage 3t checked and kept (#949): `name`, `claimed_type`,
        #: `entity_type`, `source` and the `quote` that establishes it.  Not a rewrite.
        self.type_checks: list[dict] = []

    def object_alias(self, stix_id: str, value: str, source: str, sentence: str,
                     reason: str | None) -> None:
        """Record an alias emitted or refused, with its source and available evidence."""
        self.object_aliases.append(_clean({
            "stix_id": stix_id, "value": value, "source": source, "sentence": sentence or None,
            "outcome": "refused" if reason else "emitted", "reason": reason,
        }))

    # ── objects ──────────────────────────────────────────────────────────────
    def object(self, obj: Any, origin: str, **info: Any) -> None:
        """Record why `obj` exists.  First writer wins: an object is created
        once, and a later call for the same id is a reuse, not a new origin."""
        oid = stix_field(obj, "id")
        if oid and oid not in self.objects:
            self.objects[oid] = {"origin": origin, **_clean(info)}

    def annotate(self, stix_id: str | None, **info: Any) -> None:
        """Add facts to an already-recorded object (an IoC with no Indicator)."""
        if stix_id is not None and stix_id in self.objects:
            self.objects[stix_id].update(_clean(info))

    def left_out(self, stix_id: str, kind: str, reason: str, **info: Any) -> None:
        """Stage 4 had what it needed to build `stix_id` and did not ship it
        (a quoted detection rule that does not compile, ADR-0067)."""
        self.removed.append({"stix_id": stix_id, "kind": kind, "reason": reason, **_clean(info)})

    # ── entities ─────────────────────────────────────────────────────────────
    def entity(
        self, value: str, entity_type: str, outcome: str, *,
        obj: Any = None, reason: str | None = None, **info: Any,
    ) -> None:
        """Record what Stage 4 did with one extracted entity: its outcome, the STIX object it became
        when there is one, the reason, and extra fields. Fields that are None are not stored."""
        entry: dict = {"value": value, "entity_type": entity_type, "outcome": outcome}
        if obj is not None:
            entry["stix_id"] = stix_field(obj, "id")
            entry["stix_type"] = stix_field(obj, "type")
            name = stix_field(obj, "name")
            if name:
                entry["stix_name"] = name
        if reason:
            entry["reason"] = reason
        entry.update(_clean(info))
        self.entities.append(entry)

    # ── relationships (job-store rows) ───────────────────────────────────────
    def relationship(self, rel_in: Any, outcome: str, **info: Any) -> dict:
        """Record one input relationship.  Returns the entry so the caller can
        amend it (a later duplicate that replaces this edge, for instance)."""
        entry: dict = {
            "source_value": rel_in.source_value,
            "relationship_type": rel_in.relationship_type,
            "target_value": rel_in.target_value,
            "outcome": outcome,
            "changes": [],
        }
        entry.update(_clean(info))
        self.relationships.append(entry)
        return entry

    def relationship_refused(self, source: Any, relationship_type: str, target: Any,
                             reason: str, **info: Any) -> None:
        """A relationship Stage 4 built from something other than a job-store row
        (an embedded rule's edge, the targets product, a pinned edge) and stix2
        refused: it is not in the bundle (#997).  `changes` is empty: the Graph page
        reads a change as a rewrite, and nothing was rewritten."""
        entry: dict = {
            "source_value": _label(source),
            "relationship_type": relationship_type,
            "target_value": _label(target),
            "outcome": "dropped",
            "reason": reason,
            "source_ref": stix_field(source, "id"),
            "target_ref": stix_field(target, "id"),
            "changes": [],
        }
        entry.update(_clean(info))
        self.relationships.append(entry)

    def replace_relationship(self, old_id: str, new_rel: Any) -> None:
        """A later copy of the same edge replaced `old_id` in the bundle (it
        carried start/stop times the first did not).  Entries that pointed at
        the old SRO now point at the one that ships."""
        new_id = stix_field(new_rel, "id")
        for e in self.relationships:
            if e.get("stix_id") == old_id:
                e["outcome"] = "merged"
                e["merged_with"] = new_id
                e["stix_id"] = new_id
        origin = self.objects.pop(old_id, None)
        if origin is not None and new_id:
            self.objects[new_id] = origin

    # ── Stage 4b alias merge ─────────────────────────────────────────────────
    def apply_alias_merge(self, merged_ids: dict[str, str], removed_rels: list[dict],
                          remapped_rels: dict[str, tuple[str, str]],
                          merged_names: dict[str, str] | None = None) -> None:
        """Carry Stage 4b's destructive alias merge into the ledger: objects it
        absorbed, SROs it dropped (self-loops / duplicates it created) and the
        endpoints it rewrote."""
        for dup, canon in merged_ids.items():
            self.removed.append(_clean({"stix_id": dup, "kind": "object",
                                        "reason": "alias_merge", "replaced_by": canon,
                                        "name": (merged_names or {}).get(dup)}))
            self.objects.pop(dup, None)
            for e in self.entities:
                if e.get("stix_id") == dup:
                    _merged_as(e, "alias_merge")
                    e["stix_id"] = canon
        for r in removed_rels:
            self.removed.append({"stix_id": r["id"], "kind": "relationship",
                                 "reason": r["reason"], "replaced_by": r.get("kept")})
            self.objects.pop(r["id"], None)
            for e in self.relationships:
                if e.get("stix_id") != r["id"]:
                    continue
                if r.get("kept"):
                    _merged_as(e, r["reason"])
                    e["merged_with"] = r["kept"]
                    e["stix_id"] = r["kept"]
                else:
                    e["outcome"] = "dropped"
                    e["reason"] = r["reason"]
                    e.pop("stix_id", None)
        for rid, (src, tgt) in remapped_rels.items():
            for e in self.relationships:
                if e.get("stix_id") == rid:
                    e["source_ref"], e["target_ref"] = src, tgt
        # A relationship a merge removed keeps the ends it was written with: follow
        # each onto the node that absorbed it.
        self._follow_refs(merged_ids)
        # An edge the targets product or a pinned rule did not build names the
        # objects before the merge: follow each onto the node that absorbed it.
        self._follow_refused(merged_ids)
        # Same for a withheld reference candidate (#666): its ghost edge in
        # Review must hang from a node the bundle holds.
        self._follow_withheld(merged_ids)

    # ── Stage 4 baseline merge (ADR-0090) ────────────────────────────────────
    def apply_baseline_merge(self, result: Any) -> None:
        """Carry the baseline merge (baseline_stix.merge_baseline) into the ledger,
        as apply_alias_merge does for Stage 4b: the CTIParsor objects that became
        a baseline object, the SROs it dropped, the endpoints it rewrote, and the
        baseline objects it did not ship.  Never writes `changes`: the Graph page
        paints any `changes` entry as a rewritten verb."""
        for dup, canon in result.remap.items():
            # Recorded like an alias merge's absorbed object: not shipped, replaced
            # by the baseline object (I3: nothing leaves the bundle silently).
            self.removed.append({"stix_id": dup, "kind": "object", "reason": "baseline_match",
                                 "replaced_by": canon})
            for e in self.entities:
                if e.get("stix_id") == dup:
                    _merged_as(e, "baseline_match")
                    e["stix_id"] = canon
            for e in self.relationships:
                if e.get("stix_id") == dup:
                    _merged_as(e, "baseline_match")
                    e["stix_id"] = canon
            self.objects.pop(dup, None)
        for r in result.removed_relationships:
            self.removed.append({"stix_id": r["id"], "kind": "relationship",
                                 "reason": r["reason"], "replaced_by": r.get("kept")})
            self.objects.pop(r["id"], None)
            for e in self.relationships:
                if e.get("stix_id") != r["id"]:
                    continue
                if r.get("kept"):
                    _merged_as(e, "baseline_match")
                    e["merged_with"] = r["kept"]
                    e["stix_id"] = r["kept"]
                else:
                    e["outcome"] = "dropped"
                    e["reason"] = r["reason"]
                    e.pop("stix_id", None)
        for rid in sorted(getattr(result, "rejected", ())):
            # Not shipped: its id is a baseline object the analyst rejected, which is
            # already a `removed` entry when the baseline object is in scope (#414).
            if rid not in result.dropped:
                self.removed.append({"stix_id": rid, "kind": "object", "reason": "baseline_rejected"})
            self.objects.pop(rid, None)
            for e in self.entities:
                if e.get("stix_id") == rid:
                    e["outcome"] = "dropped"
                    e["reason"] = "baseline_rejected"
                    e.pop("stix_id", None)
        for rid, (src, tgt) in result.remapped_relationships.items():
            for e in self.relationships:
                if e.get("stix_id") == rid:
                    e["source_ref"], e["target_ref"] = src, tgt
        # A relationship the merge removed keeps the ends it had: follow each onto
        # the baseline object that replaced it.
        self._follow_refs(result.remap)
        # A refused edge names the objects Stage 4b saw: follow each onto the
        # baseline object that replaced it.
        self._follow_refused(result.remap)
        # A withheld reference candidate (#666) likewise: its Review ghost must
        # point at the baseline object that ships.
        self._follow_withheld(result.remap)
        for bid, reason in result.dropped.items():
            self.left_out(bid, "baseline", reason)

    def baseline_object(self, obj: Any, status: str) -> None:
        """A baseline object that ships as received (ADR-0090).  It replaces the
        origin Stage 4 gave the CTIParsor object of its id, which it stands for:
        the rows that produced that object are merged onto it."""
        oid = stix_field(obj, "id")
        if not oid:
            return
        # The annotations stay (an observable with no Indicator, and why); only the origin changes.
        self.objects[oid] = {**self.objects.get(oid, {}), "origin": "baseline", "status": status}
        for e in self.entities:
            if e.get("stix_id") == oid:
                _merged_as(e, "baseline_match")
        for r in self.relationships:
            if r.get("stix_id") == oid:
                _merged_as(r, "baseline_match")

    def baseline_upsert(self, oid: str, gained: tuple[str, ...]) -> None:
        """A baseline relationship re-issued under its id with what the report
        adds to it (#492): `gained` names the properties that changed.  The
        origin stays the baseline's; `changes` says the object was rewritten."""
        entry = self.objects.setdefault(oid, {"origin": "baseline"})
        entry["upsert"] = "baseline_relationship_upsert"
        entry["changes"] = list(gained)

    # ── Refusals: rejected or held triples not built back ────────────────────
    def refused_edge(self, source_ref: str, relationship_type: str, target_ref: str,
                     origin: str, reason: str, **info: Any) -> None:
        """An edge an IoC association, the targets product or a pinned rule did
        not build because an analyst rejected that relationship, or it waits
        for one (ADR-0013, amendment 2026-10-26).  Listed once per triple,
        origin and rule."""
        entry = _clean({"source_ref": source_ref, "relationship_type": relationship_type,
                        "target_ref": target_ref, "origin": origin, "reason": reason, **info})
        if all(_refused_key(e) != _refused_key(entry) for e in self.refused):
            self.refused.append(entry)

    def refused_inferences(self, refused: list[dict]) -> None:
        """Edges graph completion did not add, for the same reason.  Never
        built, so they have no id: the entry names the triple."""
        self.refused.extend(_clean({**r, "origin": _inference_origin(r.get("rule"))})
                            for r in refused)

    def withheld_reference_edges(self, withheld: list[dict]) -> None:
        """Reference-grounding edges the pass found and did not ship because the
        export policy keeps ATT&CK's edges out of the bundle (completion.reference
        off, the default; #666, ADR-0106).  Candidates for Review — an analyst
        accepts one by enabling the policy or adding the row — not refusals.
        Never built, so they have no id: the entry names the triple and rule."""
        self.withheld.extend(_clean({**w, "origin": _inference_origin(w.get("rule"))})
                             for w in withheld)

    def _follow_refs(self, remap: dict[str, str]) -> None:
        """Point every relationship entry's ends at the objects that replaced them
        (issue #416).  Shipped edges are already rewritten from the merge's
        remapped relationships; this also covers the edges a merge removed, which
        would otherwise keep their ends on the absorbed ids."""
        for e in self.relationships:
            for key in ("source_ref", "target_ref"):
                if e.get(key) in remap:
                    e[key] = remap[e[key]]

    def _follow_refused(self, remap: dict[str, str]) -> None:
        """Point each refused edge at the objects that replaced its ends; two
        that now name one triple, origin and rule keep the first entry."""
        self.refused = _remap_endpoints(self.refused, remap)

    def _follow_withheld(self, remap: dict[str, str]) -> None:
        """Same for the withheld reference candidates (#666): an endpoint a merge
        absorbed is followed onto the object that replaced it, so the ghost edge
        Review draws still hangs from a node the bundle holds."""
        self.withheld = _remap_endpoints(self.withheld, remap)

    # ── finish ───────────────────────────────────────────────────────────────
    def outside_report(self, obj: Any) -> None:
        """An SRO that ships in the bundle but not in the Report's object_refs:
        an edge the report does not state (MITRE's, or composed from two
        others; audit B 8.4.2).  Recorded now, with its origin."""
        oid = stix_field(obj, "id")
        if not oid:
            return
        entry = self.objects.setdefault(oid, {"origin": _rel_origin_from_props(obj)})
        entry["outside_report"] = True

    def finalize(self, stix_objects: list) -> None:
        """Classify every SRO nobody recorded (policy pins, graph completion)
        from its own provenance properties."""
        for o in stix_objects:
            if stix_field(o, "type") != "relationship":
                continue
            oid = stix_field(o, "id")
            if oid and oid not in self.objects:
                self.objects[oid] = {"origin": _rel_origin_from_props(o)}

    def to_dict(self) -> dict:
        """The ledger as a JSON-ready dict. The refused list is included only when something was refused."""
        out = {
            "version": LEDGER_VERSION,
            "objects": self.objects,
            "entities": self.entities,
            "relationships": self.relationships,
            "removed": self.removed,
        }
        if self.type_checks:
            out["type_checks"] = self.type_checks
        # Only when something was refused: a build without a rejection keeps
        # the ledger it always had.
        if self.refused:
            out["refused"] = self.refused
        # Same for withheld reference candidates (#666): a build that shipped
        # them all (or found none) keeps the ledger it always had.
        if self.withheld:
            out["withheld"] = self.withheld
        if self.object_aliases:
            out["object_aliases"] = self.object_aliases
        return out


def _refused_key(entry: dict) -> tuple:
    return (entry["source_ref"], entry["relationship_type"], entry["target_ref"],
            entry.get("origin"), entry.get("rule"))


def _remap_endpoints(entries: list[dict], remap: dict[str, str]) -> list[dict]:
    """`entries` with each endpoint followed onto the object that replaced it;
    two entries that now name one triple, origin and rule keep the first."""
    kept: dict[tuple, dict] = {}
    for e in entries:
        e["source_ref"] = remap.get(e["source_ref"], e["source_ref"])
        e["target_ref"] = remap.get(e["target_ref"], e["target_ref"])
        kept.setdefault(_refused_key(e), e)
    return list(kept.values())


def _clean(info: dict) -> dict:
    """Drop None values so the stored JSON only says what is known."""
    return {k: v for k, v in info.items() if v is not None}


def _label(obj: Any) -> str:
    """What a STIX object reads as in the review: its name, else its value, else its id."""
    return stix_field(obj, "name") or stix_field(obj, "value") or stix_field(obj, "id") or ""


def _merged_as(entry: dict, reason: str) -> None:
    """Mark `entry` merged for `reason`.  A merge it already went through, with
    another reason, is kept in `merged_via` (in order, once); `reason` is the
    last one.  An entry merged once has no `merged_via` (issue #416)."""
    previous = entry.get("reason")
    if entry.get("outcome") == "merged" and previous and previous != reason:
        via = entry.setdefault("merged_via", [])
        if previous not in via:
            via.append(previous)
    entry["outcome"] = "merged"
    entry["reason"] = reason
