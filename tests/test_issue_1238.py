"""#1238 — a triple marked "seen" before the stix2 build must not swallow a
later LLM row on the same triple.

`_add_relationship` used to add (source, type, target) to `seen` BEFORE calling
`stix2.Relationship(...)`.  When stix2 refused the build (e.g. an invalid custom
property), the key stayed in `seen` with no SRO in the bundle, and a later LLM
relationship row on the same triple entered the duplicate branch, was ledgered
"merged" with stix_id=None, and disappeared from the bundle.  Two guards now:
the key joins `seen` only after the SRO exists, and a seen triple with no SRO in
the bundle is emitted normally, never merged into None.
"""
import stix2

from pipeline import stix_ids
from pipeline.bundle_ledger import MappingLedger
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage4_stix_mapping import _add_relationship, build_stix_bundle


def _llm_row() -> RelationshipExtracted:
    # One threat actor, one targeted country: the targets product builds the
    # (APT29, targets, France) edge before the LLM SRO loop runs.
    return RelationshipExtracted(
        source_value="APT29", relationship_type="targets", target_value="France",
        evidence_text="APT29 targets France.",
    )


def _llm_result() -> LLMEnrichmentResult:
    return LLMEnrichmentResult(
        threat_actors=["APT29"],
        targeted_countries=["France"],
        relationships=[_llm_row()],
    )


def _fail_builder_calls_only(monkeypatch) -> None:
    """stix2.Relationship refuses the targets-product build (the first call of
    this scenario: no confidence, no x_assertion_* — the LLM row's kwargs carry
    both), then builds everything after it normally."""
    real = stix2.Relationship

    def flaky(**kwargs):
        if "x_assertion_polarity" not in kwargs:
            raise ValueError("invalid custom property (simulated stix2 refusal, #1238)")
        return real(**kwargs)

    monkeypatch.setattr(stix2, "Relationship", flaky)


def test_a_refused_build_does_not_mark_the_triple_seen(monkeypatch):
    # Unit level: stix2 refuses the build, `_add_relationship` returns None and
    # records the refusal — and the triple is NOT left in `seen`.
    _fail_builder_calls_only(monkeypatch)
    actor = stix2.ThreatActor(name="APT29")
    location = stix2.Location(name="France", country="FR")
    stix_objects: list = []
    seen: set = set()
    led = MappingLedger()

    rel = _add_relationship(stix_objects, actor, "targets", location,
                            seen=seen, custom={"x_evidence_label": "reported"},
                            ledger=led)

    assert rel is None
    assert (actor.id, "targets", location.id) not in seen
    (entry,) = led.to_dict()["relationships"]
    assert entry["outcome"] == "dropped" and entry["reason"] == "stix2_refused"
    assert stix_objects == []


def test_llm_row_on_the_triple_ships_after_a_refused_build(monkeypatch):
    # The #1238 scenario end to end: the targets product's build of
    # (APT29, targets, France) is refused by stix2, then the LLM row on the same
    # triple must ship in the bundle — not vanish as "merged" into None.
    _fail_builder_calls_only(monkeypatch)
    led = MappingLedger()
    bundle = build_stix_bundle([], _llm_result(), "r",
                               report_text="APT29 targets France.", ledger=led)

    sros = [o for o in bundle.objects if o.get("type") == "relationship"]
    (sro,) = [o for o in sros if o.relationship_type == "targets"]
    # The LLM row's edge is in the bundle, between the actor and the location.
    # ADR-0142: APT29 is a gazetteer group (G0016), so the actor is an intrusion-set.
    assert sro.source_ref == stix_ids.named_object_id("intrusion-set", "APT29")
    assert sro.target_ref.startswith("location--")
    entries = led.to_dict()["relationships"]
    # The refused product build is ledgered as dropped, the LLM row as emitted.
    refused = [e for e in entries if e["outcome"] == "dropped"]
    emitted = [e for e in entries if e["outcome"] == "emitted"]
    assert len(refused) == 1 and refused[0]["reason"] == "stix2_refused"
    assert len(emitted) == 1 and emitted[0]["stix_id"] == sro.id
    # No ledger entry claims a merge into a null stix_id.
    assert not any(e["outcome"] == "merged" and not e.get("stix_id") for e in entries)


def test_without_the_refusal_the_llm_row_still_merges_into_the_product_edge():
    # Control: the normal dedup path is unchanged — the product edge ships and
    # the LLM row on the same triple merges into it under its real stix_id.
    led = MappingLedger()
    bundle = build_stix_bundle([], _llm_result(), "r",
                               report_text="APT29 targets France.", ledger=led)

    (sro,) = [o for o in bundle.objects if o.get("type") == "relationship"]
    (entry,) = [e for e in led.to_dict()["relationships"] if e["outcome"] == "merged"]
    assert entry["stix_id"] == sro.id and entry["merged_with"] == sro.id
