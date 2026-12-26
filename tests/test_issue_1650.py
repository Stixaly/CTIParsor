"""ioc_fp_958.diagnose_run: a source that cannot be read gives an empty text.
Its false positives must not be filed as figure/OCR causes silently: the doc is
left out of the cause table and named in the report (#1650)."""
import json

import pytest

from evaluation import ioc_fp_958


@pytest.fixture
def _unreadable_source(tmp_path, monkeypatch):
    runs, inhouse_root = tmp_path / "runs", tmp_path / "inhouse"
    (runs / "r1" / "docs").mkdir(parents=True)
    (inhouse_root / "d1").mkdir(parents=True)
    (inhouse_root / "d1" / "gold.json").write_text(json.dumps(
        {"layers": ["iocs"], "iocs": [{"type": "ipv4", "value": "192.0.2.9"}]}), encoding="utf-8")
    (runs / "r1" / "docs" / "d1.json").write_text(json.dumps(
        {"entities": [{"type": "ipv4", "value": "192.0.2.1"}], "bundle_indicated": []}), encoding="utf-8")
    monkeypatch.setattr(ioc_fp_958, "RUNS", runs)
    monkeypatch.setattr(ioc_fp_958, "INHOUSE", inhouse_root)

    def _missing(doc_id, gold):
        raise FileNotFoundError("source.pdf")
    monkeypatch.setattr(ioc_fp_958, "_source_text", _missing)


def test_a_doc_whose_source_is_unreadable_is_left_out_of_the_causes_and_named(_unreadable_source):
    rep = ioc_fp_958.diagnose_run("r1")
    assert [r for r in rep["rows"] if r["doc"] == "d1"] == []
    assert [u["doc"] for u in rep["unreadable_sources"]] == ["d1"]
    assert "FileNotFoundError" in rep["unreadable_sources"][0]["error"]
    assert "d1" in ioc_fp_958.render_markdown(rep)
