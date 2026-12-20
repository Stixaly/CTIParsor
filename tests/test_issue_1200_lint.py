"""Issue #1200, point 3 — L02 is about named SDOs, not about SCOs.

`_check_name` compared the names of ALL objects, SCOs included, so two
`file` objects with the same `name` but different hashes (`svchost.exe`,
`update.exe` dropped in different directories) raised L02 ("duplicate name")
although they are distinct observables — the hash names the content.  L02 now
applies only to named SDOs (malware, threat-actor, tool, intrusion-set,
campaign, identity, … — `SDO_TYPES`); L03 (the same name across types) is
unchanged, and an SDO duplicate still reports the first object's id.
"""
from pipeline.bundle_lint import lint_bundle
from pipeline.stix_rel_spec import SDO_TYPES


def obj(kind, suffix, **fields):
    return {"id": f"{kind}--{suffix}", "type": kind, **fields}


def check(rule, *objects):
    return [f for f in lint_bundle({"objects": list(objects)}, None)["findings"] if f["rule"] == rule]


def file_obj(suffix, name, sha):
    return obj("file", suffix, name=name, hashes={"SHA-256": sha})


def test_two_files_same_name_different_hashes_are_no_duplicate():
    a = file_obj("a", "svchost.exe", "aa" * 32)
    b = file_obj("b", "svchost.exe", "bb" * 32)
    assert check("L02", a, b) == []
    assert lint_bundle({"objects": [a, b]}, None)["counts"]["L02"] == 0


def test_two_files_same_name_and_same_hash_are_one_observable():
    # same name AND same hash → same deterministic id → one object in the
    # bundle, so lint never sees two: no L02 either way.
    a = file_obj("a", "update.exe", "cc" * 32)
    b = {**a, "id": a["id"]}   # the graph's id lookup keeps the last version only
    assert check("L02", a, b) == []


def test_two_mutexes_with_the_same_name_are_no_duplicate():
    a = obj("mutex", "a", name="Global\\BaseNamedMutex")
    b = obj("mutex", "b", name=" Global\\BASENAMEDMUTEX ")   # same after folding
    assert check("L02", a, b) == []


def test_two_named_sdos_with_the_same_name_still_raise_l02():
    finding, = check("L02", obj("malware", "a", name="Emotet"),
                     obj("malware", "b", name=" emoTET "))
    assert finding["severity"] == "warning"
    assert finding["object_ids"] == ["malware--a", "malware--b"]
    finding, = check("L02", obj("threat-actor", "a", name="APT29"),
                     obj("threat-actor", "b", name="APT29"))
    assert finding["object_ids"] == ["threat-actor--a", "threat-actor--b"]


def test_l03_across_types_is_unchanged():
    # a file and a malware sharing a name is still a cross-type name sharing
    finding, = check("L03", file_obj("a", "svchost.exe", "aa" * 32),
                     obj("malware", "b", name="Svchost.exe"))
    assert finding["object_ids"] == ["file--a", "malware--b"]
    # two files of the same name: no L02 and no same-type L03
    assert check("L03", file_obj("a", "svchost.exe", "aa" * 32),
                 file_obj("b", "svchost.exe", "bb" * 32)) == []


def test_only_sdo_types_are_gated_in():
    # the gate is SDO_TYPES exactly: every SDO with a name keeps L02, every
    # SCO with a name never raises it
    assert "file" not in SDO_TYPES and "mutex" not in SDO_TYPES and "software" not in SDO_TYPES
    assert {"malware", "threat-actor", "tool", "intrusion-set", "campaign", "identity"} <= SDO_TYPES
    a = obj("software", "a", name="rundll32.exe")
    b = obj("software", "b", name="RUNDLL32.EXE")
    assert check("L02", a, b) == []
