"""ioc_layout_1144.analyse reads a run's bundle through the checks every other
reader applies (secrev-934): the file must stay in the run folder, match the
recorded hash.  A record with an error or without ledger is named, not a crash (#1603)."""
import json
from types import SimpleNamespace

from evaluation import inhouse, ioc_layout_1144


def test_a_record_that_cannot_be_analysed_is_named_and_the_run_goes_on(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    (run_dir / "docs").mkdir(parents=True)
    (tmp_path / "secret.json").write_text("not json", encoding="utf-8")   # outside the run folder
    (run_dir / "docs" / "d1.json").write_text(json.dumps({"error": "boom"}), encoding="utf-8")
    (run_dir / "docs" / "d2.json").write_text(json.dumps(
        {"bundle_file": "../secret.json", "bundle_sha256": "x", "ledger": {"objects": {}}, "entities": []}),
        encoding="utf-8")
    monkeypatch.setattr(inhouse, "load", lambda *a, **k: [SimpleNamespace(doc_id=d, gold={}) for d in ("d1", "d2")])

    result = ioc_layout_1144.analyse(run_dir, tmp_path, tmp_path / "text")

    assert result["not_analysed"] == [{"document": "d1", "reason": "processing error"},
                                      {"document": "d2", "reason": "bundle missing"}]
