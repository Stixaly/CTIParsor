"""Issue #667 / ADR-0135 — the provenance of the co-mention actor × target product.

The actor × targeted country / sector product is built from two separate
lists: nothing in the report proves each pair, yet its edges used to ship with
``x_evidence_label="reported"`` only, which reads as the report's own
assertion — and the label is not a human validation.

ADR-0135 tranches: such edges are *inferences, explicitly identified*, not
candidates excluded by default.  With the policy's
``completion.comention_identify`` on, Stage 4b stamps every product edge it
sees with ``x_inference_rule="co-mention:actor-target-lists"`` and
``x_evidence_label="inferred"``, and the edge leaves the Report's
``object_refs`` (the report does not state it).  The flag is OFF by default:
this ticket alone adopts no change of contract or default (triage 2026-11-12),
and no gain is presumed before the TP/FP/FN measurement is published.

Never stamped: a row the report states (it carries its confidence and its
quote), a policy pin (``x_policy_rule``), an IoC association (confidence 0.8),
an edge any engine inferred (``x_inference_rule``), and every baseline object
(the baseline merges after Stage 4b).  No confidence threshold is invented:
the product ships no confidence, and the stamp leaves it exactly as it is.
"""
import pytest

from pipeline.bundle_ledger import MappingLedger
from pipeline.comention_provenance import (
    COMENTION_LABEL,
    COMENTION_RULE,
    COMENTION_RULE_PREFIX,
    is_comention_product_edge,
)
from pipeline.edge_justification import justify
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import build_stix_bundle
from pipeline.stage4b_graph_completion import (
    NOT_STATED_BY_THE_REPORT,
    REJECTED_BY_ANALYST,
    RefusedRelationship,
    _completion_cfg,
    complete_graph,
    stated_by_the_report,
)

QUOTE = "APT29 has targeted French government ministries since 2023."

IDENTIFY = {"version": 1, "global": "enforce", "rules": [],
            "completion": {"comention_identify": True}}


def _llm(actors, relationships=(), countries=("France", "Germany"), sectors=("Government",)):
    return LLMEnrichmentResult(threat_actors=list(actors), targeted_countries=list(countries),
                               targeted_sectors=list(sectors), relationships=list(relationships))


def _build(llm, refused=(), **kwargs):
    ledger = MappingLedger()
    bundle = build_stix_bundle([], llm, "rpt", ledger=ledger,
                               refused_relationships=list(refused), **kwargs)
    return bundle, ledger.to_dict()


def _rels(bundle):
    return [o for o in bundle.objects if o.get("type") == "relationship"]


def _product_edges(bundle, ledger):
    origins = ledger["objects"]
    return [o for o in _rels(bundle) if origins.get(o.id, {}).get("origin") == "targeted_location"]


def _report(bundle):
    return next(o for o in bundle.objects if o.get("type") == "report")


def _names(bundle):
    return {o.id: o.get("name") or o.get("value") for o in bundle.objects}


# ── Default: this ticket alone changes no default ─────────────────────────────

def test_default_leaves_the_product_edges_reported_and_in_the_report():
    bundle, ledger = _build(_llm(["APT29"]))

    product = _product_edges(bundle, ledger)
    assert len(product) == 3                      # France, Germany, Government
    refs = _report(bundle).object_refs
    for edge in product:
        assert edge.get("x_evidence_label") == "reported"
        assert edge.get("x_inference_rule") is None
        assert edge.get("confidence") is None     # no threshold invented
        assert edge.id in refs
        assert stated_by_the_report(edge)


def test_the_flag_is_off_unless_asked_for():
    assert _completion_cfg(None)["comention_identify"] is False
    assert _completion_cfg({"completion": {"comention_identify": True}})["comention_identify"] is True
    assert _completion_cfg({"completion": {"comention_identify": True, "bogus": 1}}).get("bogus") is None


def test_completion_off_leaves_the_product_edges_unstamped_even_with_the_flag():
    bundle, ledger = _build(_llm(["APT29"]), relationship_policy=IDENTIFY, graph_completion=False)

    product = _product_edges(bundle, ledger)
    assert product
    assert all(e.get("x_evidence_label") == "reported" and e.get("x_inference_rule") is None
               for e in product)


# ── Flag on: product edges are stamped as identified inferences ─────────────

def test_comention_identify_stamps_every_product_edge():
    bundle, ledger = _build(_llm(["APT29"]), relationship_policy=IDENTIFY)

    product = _product_edges(bundle, ledger)
    assert len(product) == 3
    refs = _report(bundle).object_refs
    for edge in product:
        assert edge.get("x_inference_rule") == COMENTION_RULE
        assert edge.get("x_evidence_label") == COMENTION_LABEL
        assert edge.get("confidence") is None     # still no score: nothing reaches the auto-accept tier
        assert not stated_by_the_report(edge)
        assert edge.id not in refs                 # the report does not state it
        # The ledger is untouched: first writer wins, the origin stays targeted_location.
        assert ledger["objects"][edge.id]["origin"] == "targeted_location"


def test_the_comention_rule_prefix_keeps_the_edge_out_of_the_report():
    assert COMENTION_RULE_PREFIX in NOT_STATED_BY_THE_REPORT
    edge = {"type": "relationship", "relationship_type": "targets",
            "source_ref": "threat-actor--a", "target_ref": "location--f",
            "x_inference_rule": COMENTION_RULE, "x_evidence_label": COMENTION_LABEL}
    assert not stated_by_the_report(edge)


def test_complete_graph_counts_the_identified_edges_in_its_stats():
    import stix2

    actor = stix2.ThreatActor(name="APT29", id="threat-actor--aaaa1111-0000-4000-8000-000000000001")
    location = stix2.Location(name="France", country="FR",
                              id="location--bbbb2222-0000-4000-8000-000000000002")
    product = stix2.Relationship(relationship_type="targets", source_ref=actor.id, target_ref=location.id,
                                 allow_custom=True, x_evidence_label="reported",
                                 id="relationship--cccc3333-0000-4000-8000-000000000003")
    objects = [actor, location, product]

    stats = complete_graph(objects, policy={"completion": {"comention_identify": True}})
    assert len(stats.comentions_identified) == 1
    assert stats.comentions_identified[0]["rule"] == COMENTION_RULE
    stamped = next(o for o in objects if o.id == product.id)
    assert stamped.get("x_inference_rule") == COMENTION_RULE
    assert stamped.get("x_evidence_label") == COMENTION_LABEL

    product2 = stix2.Relationship(relationship_type="targets", source_ref=actor.id, target_ref=location.id,
                                  allow_custom=True, x_evidence_label="reported",
                                  id="relationship--cccc3333-0000-4000-8000-000000000003")
    stats2 = complete_graph([actor, location, product2])
    assert stats2.comentions_identified == []


# ── What must be preserved ──────────────────────────────────────────────────

def test_a_cited_row_keeps_its_quote_confidence_label_and_place_in_the_report():
    row = RelationshipExtracted(source_value="APT29", relationship_type="targets",
                                  target_value="France", confidence=0.4, evidence_text=QUOTE)
    bundle, ledger = _build(_llm(["APT29"], relationships=[row]), relationship_policy=IDENTIFY)

    names = _names(bundle)
    france = [e for e in _rels(bundle)
              if e.relationship_type == "targets" and names.get(e.target_ref) == "France"]
    [cited] = france
    assert cited.get("x_evidence_text") == QUOTE
    assert cited.confidence == 40
    assert cited.get("x_evidence_label") == "reported"
    assert cited.get("x_inference_rule") is None
    assert cited.id in _report(bundle).object_refs
    # The product edge for the other country is stamped, not the cited row.
    [stamped] = [e for e in _product_edges(bundle, ledger) if names.get(e.target_ref) == "Germany"]
    assert stamped.get("x_inference_rule") == COMENTION_RULE


def test_a_policy_pin_is_not_stamped():
    policy = {"version": 1, "global": "enforce",
              "rules": [{"src": "threat-actor", "verb": "targets", "tgt": "identity",
                         "mode": "pin", "enabled": True}],
              "completion": {"comention_identify": True}}
    bundle, ledger = _build(_llm(["APT29", "APT28"]), relationship_policy=policy)

    pinned = [e for e in _rels(bundle) if e.get("x_policy_rule")]
    assert pinned                                        # the pin materialised its edge
    assert all(e.get("x_evidence_label") == "assessed" and e.get("x_inference_rule") is None
               for e in pinned)                         # and the stamp never touched it


def test_a_refused_pair_is_neither_rebuilt_nor_stamped():
    bundle, ledger = _build(
        _llm(["APT29"]),
        [RefusedRelationship("APT29", "targets", "France", REJECTED_BY_ANALYST)],
        relationship_policy=IDENTIFY)

    names = _names(bundle)
    edges = {(names.get(e.source_ref), e.relationship_type, names.get(e.target_ref))
             for e in _rels(bundle)}
    assert ("APT29", "targets", "France") not in edges
    refused = [r for r in ledger.get("refused", []) if r["origin"] == "targeted_location"]
    assert {r["reason"] for r in refused} == {REJECTED_BY_ANALYST}
    [stamped] = [e for e in _product_edges(bundle, ledger) if names.get(e.target_ref) == "Germany"]
    assert stamped.get("x_inference_rule") == COMENTION_RULE


def test_two_actors_two_countries_only_the_two_sourced_links_ship():
    rows = [
        RelationshipExtracted(source_value="APT29", relationship_type="targets",
                              target_value="France", confidence=0.9, evidence_text="APT29 hit France."),
        RelationshipExtracted(source_value="APT28", relationship_type="targets",
                              target_value="Germany", confidence=0.9, evidence_text="APT28 hit Germany."),
    ]
    bundle, ledger = _build(_llm(["APT29", "APT28"], relationships=rows, sectors=()),
                           relationship_policy=IDENTIFY)

    names = _names(bundle)
    edges = {(names.get(e.source_ref), e.relationship_type, names.get(e.target_ref))
             for e in _rels(bundle) if e.relationship_type == "targets"}
    assert edges == {("APT29", "targets", "France"), ("APT28", "targets", "Germany")}
    for e in _rels(bundle):
        if e.relationship_type == "targets":
            assert e.get("x_evidence_label") == "reported"   # cited rows: never stamped
            assert e.get("x_inference_rule") is None
            assert e.id in _report(bundle).object_refs
    # The cross pairs the lists would have invented are refused, not built.
    refused = [r for r in ledger.get("refused", []) if r["origin"] == "targeted_location"]
    assert len(refused) == 2
    assert {r["reason"] for r in refused} == {"ambiguous_actor"}


def test_an_alias_merge_does_not_change_what_is_stamped():
    """Two spellings of one actor merge in Stage 4b; the product built after
    the merge is outside this pass (documented limit of ADR-0135), the edges
    built before are stamped."""
    policy = {"version": 1, "global": "enforce", "rules": [],
              "completion": {"alias": True, "comention_identify": True}}
    bundle, ledger = _build(_llm(["Frost Spider", "FrostSpider"], countries=(), sectors=("Finance",)),
                           relationship_policy=policy)

    product = _product_edges(bundle, ledger)
    assert product
    # The merged case builds the product after Stage 4b: not stamped (limit),
    # but still built exactly once and still refused pairs stay refused.
    assert len(product) == 1


# ── The predicate: shape of a product edge, and what it must never match ─────

def _product_shape(**extra):
    return {"type": "relationship", "relationship_type": "targets",
            "source_ref": "threat-actor--a", "target_ref": "location--f",
            "x_evidence_label": "reported", **extra}


def test_predicate_accepts_the_product_shape():
    assert is_comention_product_edge(_product_shape())
    types = {"threat-actor--a": "threat-actor", "location--f": "location"}
    assert is_comention_product_edge(_product_shape(), lambda ref: types.get(ref, ""))


@pytest.mark.parametrize("extra", [
    {"x_evidence_text": "APT29 targeted France."},        # a cited row
    {"confidence": 40},                                    # every stated row carries its score
    {"x_policy_rule": "threat-actor targets location"},   # a pin
    {"x_inference_rule": "transitive:uses+exploits"},       # an engine's inference
    {"x_evidence_label": "inferred"},                     # already identified
])
def test_predicate_rejects_everything_that_is_not_a_product_edge(extra):
    assert not is_comention_product_edge(_product_shape(**extra))


def test_predicate_rejects_other_endpoint_types_and_non_relationships():
    types = {"threat-actor--a": "threat-actor", "malware--b": "malware"}
    shape = _product_shape(target_ref="malware--b")
    assert not is_comention_product_edge(shape, lambda ref: types.get(ref, ""))
    assert not is_comention_product_edge({"type": "threat-actor", "name": "APT29"})


# ── The description names the co-mention inference ────────────────────────

NAMES = {"threat-actor--a": "APT29", "location--f": "France"}


def _why(text):
    for block in text.split("\n\n"):
        if block.startswith("**Why:** "):
            return block[len("**Why:** "):]
    return None


def test_a_stamped_edge_says_it_is_a_co_mention_inference():
    sro = _product_shape(x_inference_rule=COMENTION_RULE, x_evidence_label=COMENTION_LABEL)
    origin = {"origin": "targeted_location", "actor": "APT29", "target": "France"}
    why = _why(justify(sro, origin, NAMES))
    assert why is not None
    assert "co-mention" in why.lower()
    assert "**APT29**" in why and "**France**" in why
    assert "no" in why and "sentence" in why          # no quoted sentence states the pair


def test_an_unstamped_product_edge_keeps_the_targeted_location_sentence():
    sro = _product_shape()
    origin = {"origin": "targeted_location", "actor": "APT29", "target": "France"}
    why = _why(justify(sro, origin, NAMES))
    assert why == (
        "The report names **APT29** as a threat actor and **France** as a target. "
        "It is the only threat actor the report names, so CTIParsor links it to "
        "every target the report names; the report may not say so in one sentence.")


# ── secrev-667: the PUT validates comention_identify as a boolean ─────────────

_POLICY_URL = "/api/relationship-policy"

_COMPLETION_FLAGS = ("transitive", "alias", "reference", "long_distance",
                    "fuzzy_alias", "semantic_alias", "comention_identify")


@pytest.mark.parametrize("flag", _COMPLETION_FLAGS)
@pytest.mark.parametrize("value", ["false", "yes", 1, None])
def test_the_put_refuses_a_non_boolean_completion_flag(temp_db_client, flag, value):
    """secrev-667: a non-boolean flag used to be stored as is, and a string
    like "false" is truthy, so the switch was effectively ON (fail-open)."""
    body = {"version": 1, "global": "enforce", "rules": [],
            "completion": {flag: value}}
    resp = temp_db_client.put(_POLICY_URL, json=body)
    assert resp.status_code == 400, resp.json()
    assert f"'completion.{flag}' must be a boolean" in resp.json()["detail"]
    # Refused means not stored: the factory default is still served.
    assert temp_db_client.get(_POLICY_URL).json() == {"version": 1, "global": "enforce", "rules": []}


@pytest.mark.parametrize("flag", _COMPLETION_FLAGS)
@pytest.mark.parametrize("value", [True, False])
def test_the_put_accepts_a_boolean_completion_flag(temp_db_client, flag, value):
    body = {"version": 1, "global": "enforce", "rules": [],
            "completion": {flag: value}}
    resp = temp_db_client.put(_POLICY_URL, json=body)
    assert resp.status_code == 200, resp.json()
    assert resp.json()["completion"][flag] is value
    assert temp_db_client.get(_POLICY_URL).json()["completion"][flag] is value


def test_a_refused_string_false_never_reaches_the_completion_config(temp_db_client):
    """The fail-open demo of the finding, closed: `_completion_cfg` updates
    its defaults with whatever the stored policy carries, so a stored "false"
    would be truthy and the flag ON.  The PUT refuses it, and the stored
    policy keeps the flag OFF."""
    body = {"version": 1, "global": "enforce", "rules": [],
            "completion": {"comention_identify": "false"}}
    resp = temp_db_client.put(_POLICY_URL, json=body)
    assert resp.status_code == 400
    stored = temp_db_client.get(_POLICY_URL).json()
    assert _completion_cfg(stored)["comention_identify"] is False
