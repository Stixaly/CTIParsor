"""Issue #1638 — merge_baseline rewrites a nested reference to a remapped id.

A CTIParsor object holding a reference to an actor that the baseline holds under
another id: the actor is remapped, so the nested reference must follow it. Only the
top-level _ref / _refs properties were read through the remap, so a nested one
kept the id of an object that is no longer shipped.
"""
import json

import stix2

from pipeline import baseline_stix as bs
from tests.test_baseline_merge import APT29, _build


def test_nested_reference_follows_the_remapped_object():
    build = _build()
    actor = stix2.ThreatActor(name="APT29")
    malware = stix2.Malware(
        name="SUNBURST", is_family=True, allow_custom=True,
        x_context={"sighting_of_ref": actor.id},
    )
    objects = [actor, malware]

    result = bs.merge_baseline(objects, build)

    assert result.remap == {actor.id: APT29}
    shipped = next(o for o in objects if o.id == malware.id)
    assert json.loads(shipped.serialize())["x_context"]["sighting_of_ref"] == APT29
