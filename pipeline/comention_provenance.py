"""Provenance of the co-mention actor × target product (issue #667, ADR-0135).

The "targets" product Stage 4 builds links the report's one threat actor to
every entry of its targeted-country and targeted-sector lists.  The two
lists are separate: nothing in the report proves each pair, yet the edge used
to ship with ``x_evidence_label="reported"`` alone, which reads as the report's
own assertion — and that label is not a human validation.

ADR-0135 tranches: the product's edges are *inferences, explicitly
identified*.  With the policy's ``completion.comention_identify`` on, Stage 4b
stamps each of them (see `identify_comention_edges`):

* ``x_inference_rule="co-mention:actor-target-lists"`` — the prefix joins
  ``NOT_STATED_BY_THE_REPORT`` in Stage 4b, so the edge leaves the Report's
  ``object_refs`` like MITRE's and the composed edges;
* ``x_evidence_label="inferred"`` — the weakest grade, like every inference.

The stamp never creates an edge and never touches a confidence: the product
ships no score, and no threshold is invented here (ADR-0134 caps the
``co_mention_targets`` mode at 0.89 should one ever be set).  A row the report
states (it always carries its confidence, and its quote when the LLM copied
one), a policy pin (``x_policy_rule``), an IoC association (confidence 0.8)
and every edge an engine inferred (``x_inference_rule``) do not match the
predicate, so cited relations, explicit pins and engine edges are preserved;
baseline objects merge after Stage 4b and are never seen here.

The flag is off by default: this ticket alone adopts no change of contract or
default (triage 2026-11-12), and no gain is presumed before the TP/FP/FN
measurement published in ADR-0135 is read.
"""
from __future__ import annotations

import datetime
import json
from typing import Any, Callable, Optional

import stix2

from pipeline.stix_access import field as stix_field

#: The ``x_inference_rule`` of an identified co-mention product edge.
COMENTION_RULE = "co-mention:actor-target-lists"
#: Its prefix; Stage 4b's ``NOT_STATED_BY_THE_REPORT`` matches on it.
COMENTION_RULE_PREFIX = "co-mention:"
#: The evidence grade of an identified co-mention edge: the weakest, like every
#: inference Stage 4b emits.
COMENTION_LABEL = "inferred"

#: The product links the report's one actor to these target types: a country
#: becomes a location, a sector an identity.  ADR-0142: that actor may ship as
#: an `intrusion-set` (a gazetteer group, `G…` id), not only a `threat-actor`.
COMENTION_SOURCE_TYPES: frozenset[str] = frozenset({"threat-actor", "intrusion-set"})
COMENTION_TARGET_TYPES: frozenset[str] = frozenset({"location", "identity"})


def is_comention_product_edge(
    rel: Any, type_of: Optional[Callable[[str], str]] = None
) -> bool:
    """True when `rel` is a relationship the targets product built from the two
    lists: label ``reported``, but no quote, no confidence, no inference rule
    and no policy pin — the shape no cited row has (a row the report states
    always carries its confidence).  With `type_of` (ref -> STIX type), the
    endpoints are checked too: an actor (threat-actor or intrusion-set,
    ADR-0142) targeting a location or an identity, whatever verb a pinned
    rule gave the edge."""
    if stix_field(rel, "type") != "relationship":
        return False
    if stix_field(rel, "x_inference_rule") or stix_field(rel, "x_policy_rule"):
        return False
    quote = stix_field(rel, "x_evidence_text")
    if isinstance(quote, str) and quote.strip():
        return False
    if stix_field(rel, "confidence") is not None:
        return False
    if stix_field(rel, "x_evidence_label") != "reported":
        return False
    if type_of is None:
        return stix_field(rel, "relationship_type") == "targets"
    src = type_of(stix_field(rel, "source_ref") or "")
    tgt = type_of(stix_field(rel, "target_ref") or "")
    return src in COMENTION_SOURCE_TYPES and tgt in COMENTION_TARGET_TYPES


def _json_default(value: Any) -> str:
    if isinstance(value, datetime.datetime):
        return stix2.utils.format_datetime(value)
    raise TypeError(f"not JSON serialisable: {type(value).__name__}")


def stamp_comention_edge(rel: Any) -> Any:
    """A copy of `rel` carrying the co-mention provenance, of the same kind
    (dict stays a dict, stix2 object stays one) with its id and timestamps.
    The confidence is left exactly as it was."""
    if isinstance(rel, dict):
        d = json.loads(json.dumps(rel, default=_json_default))
        d["x_inference_rule"] = COMENTION_RULE
        d["x_evidence_label"] = COMENTION_LABEL
        return d
    d = json.loads(rel.serialize())
    d["x_inference_rule"] = COMENTION_RULE
    d["x_evidence_label"] = COMENTION_LABEL
    return stix2.parse(d, allow_custom=True)


def identify_comention_edges(stix_objects: list) -> list[dict]:
    """Stamp every co-mention product edge of `stix_objects`, in place.

    Returns one entry per stamped edge (source, verb, target, rule), for the
    completion stats.  Edges are only rewritten, never added: a triple an
    analyst rejected or that is held for review is not in the graph, and this
    pass cannot bring it back."""
    types = {
        stix_field(o, "id"): stix_field(o, "type")
        for o in stix_objects
        if stix_field(o, "id") and stix_field(o, "type") != "relationship"
    }

    def type_of(ref: str) -> str:
        t = types.get(ref or "", "")
        return t if isinstance(t, str) else ""

    stamped: list[dict] = []
    for i, o in enumerate(stix_objects):
        if is_comention_product_edge(o, type_of):
            stix_objects[i] = stamp_comention_edge(o)
            stamped.append({
                "source_ref": stix_field(o, "source_ref"),
                "relationship_type": stix_field(o, "relationship_type"),
                "target_ref": stix_field(o, "target_ref"),
                "rule": COMENTION_RULE,
            })
    return stamped
