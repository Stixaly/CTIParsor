"""scripts/build_indexes.py (#1604): the domain of a bundle comes from the option it
was given (--enterprise, --mobile, --ics), not from the name of its file."""
from __future__ import annotations

import json

from scripts import build_indexes as bi


def test_a_bundle_with_an_unusual_name_is_indexed_in_its_domain(tmp_path):
    path = tmp_path / "attack.json"
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": [{
        "type": "attack-pattern", "id": "attack-pattern--1", "name": "Phish",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}],
    }]}), encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()

    bi.build_mitre_index({"enterprise": path, "mobile": None, "ics": None, "capec": None}, out_dir=out)

    index = json.loads((out / "mitre_index.json").read_text(encoding="utf-8"))
    assert {t["id"]: t["domain"] for t in index["techniques"]} == {"T1566": "enterprise-attack"}
