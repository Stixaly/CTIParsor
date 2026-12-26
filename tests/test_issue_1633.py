"""#1633 — an index entry without a string id or name does not crash the lookups.

The index is valid JSON with the two lists, so `_load` keeps it; `lookup_by_id` and `search`
then read `entry["id"]` and `entry["name"]` of every entry and raised KeyError on the first
malformed one.  Such an entry is dropped when the index is loaded, and the good ones stay.
"""
from __future__ import annotations

import json

import pytest

from pipeline import mitre_db

_INDEX = {
    "tactics": [
        {"id": "TA0001", "name": "Initial Access"},
        {"name": "Execution without an id"},
    ],
    "techniques": [
        {"id": "T1566", "name": "Phishing"},
        {"id": "T1059", "description": "no name"},
        {"id": 1204, "name": "User Execution"},
        "not an object",
    ],
}


@pytest.fixture()
def index(tmp_path, monkeypatch):
    path = tmp_path / "mitre_index.json"
    path.write_text(json.dumps(_INDEX), encoding="utf-8")
    monkeypatch.setattr(mitre_db, "_INDEX_PATH", path)
    mitre_db._load.cache_clear()
    yield path
    mitre_db._load.cache_clear()


def test_a_malformed_entry_does_not_break_the_lookup(index):
    assert mitre_db.lookup_by_id("T1566")["name"] == "Phishing"
    assert mitre_db.lookup_by_id("TA0001")["name"] == "Initial Access"
    assert mitre_db.lookup_by_id("T1059") is None


def test_a_malformed_entry_does_not_break_the_search(index):
    assert [e["id"] for e in mitre_db.search("phish")] == ["T1566"]
    assert [e["id"] for e in mitre_db.search("initial")] == ["TA0001"]


def test_only_the_well_formed_entries_are_kept(index):
    assert [e["id"] for e in mitre_db.get_techniques()] == ["T1566"]
    assert [e["id"] for e in mitre_db.get_tactics()] == ["TA0001"]
