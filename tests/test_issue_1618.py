"""Issue #1618 — L01 checks granular_markings[].marking_ref like the other references.

bundle_export and baseline_stix treat a granular marking whose marking_ref is
missing as a dangling reference, so the lint panel must not report "no dangling
reference" for it.
"""

from pipeline.bundle_lint import lint_bundle


def obj(kind, suffix, **fields):
    return {"type": kind, "id": f"{kind}--{suffix}", "name": suffix, **fields}


def check(rule, *objects):
    return [f for f in lint_bundle({"objects": list(objects)}, None)["findings"] if f["rule"] == rule]


def test_l01_checks_granular_marking_refs():
    source = obj("report", "r", granular_markings=[
        {"marking_ref": "marking-definition--missing", "selectors": ["name"]},
    ])
    finding, = check("L01", source)
    assert finding["severity"] == "warning"
    assert finding["object_ids"] == ["report--r"]
    assert "marking-definition--missing" in finding["message"]


def test_l01_granular_marking_to_an_existing_object_is_fine():
    marking = obj("marking-definition", "m")
    source = obj("report", "r", granular_markings=[{"marking_ref": marking["id"], "selectors": ["name"]}])
    assert not check("L01", source, marking)
