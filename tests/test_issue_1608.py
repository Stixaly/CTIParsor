"""two_pass_964.cmd_score: a document both runs recorded but the in-house gold no
longer has is named in score.json and left out, not a KeyError (#1608)."""
import json
from types import SimpleNamespace

from evaluation import inhouse, two_pass_964


def _record(seconds=1.0):
    return {"relations": [], "seconds": seconds, "llm_stats": {}}


def test_a_run_document_without_gold_is_named_and_not_scored(tmp_path, monkeypatch):
    out = tmp_path / "two-pass-964"
    for mode in ("free", "two_pass"):
        (out / mode / "docs").mkdir(parents=True)
        for doc_id in ("d1", "d2"):
            (out / mode / "docs" / f"{doc_id}.json").write_text(json.dumps(_record()), encoding="utf-8")
    monkeypatch.setattr(two_pass_964, "OUT", out)
    monkeypatch.setattr(inhouse, "load", lambda *a, **k: [SimpleNamespace(doc_id="d1", gold={"relations": []})])

    two_pass_964.cmd_score(SimpleNamespace())

    report = json.loads((out / "score.json").read_text(encoding="utf-8"))
    assert report["documents_without_gold"] == ["d2"]
    assert set(report["per_doc"]) == {"d1"}
