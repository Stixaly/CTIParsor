"""campaign_fp_936.campaign_contexts: a document whose source is missing or cannot
be read gets an empty context, and is named as such, not measured silently (#1646)."""
from pathlib import Path

import pipeline.stage1_ingestion as stage1
from evaluation import campaign_fp_936


def test_missing_and_unreadable_sources_are_named(tmp_path, monkeypatch, capsys):
    for d in ("d1", "d2", "d3"):
        (tmp_path / d).mkdir()
    (tmp_path / "d2" / "source.txt").write_text("APT28 used X.", encoding="utf-8")
    (tmp_path / "d3" / "source.txt").write_text("corrupt", encoding="utf-8")
    monkeypatch.setattr(campaign_fp_936, "INHOUSE", tmp_path)

    def _ingest(path):
        if Path(path).parent.name == "d3":      # not "d3" in path: a temporary folder can hold it
            raise OSError("cannot decode")
        return "APT28 used X."
    monkeypatch.setattr(stage1, "ingest", _ingest)

    empty = {"entities": []}
    ctx, unreadable = campaign_fp_936.campaign_contexts(["d1", "d2", "d3"],
                                                        {d: empty for d in ("d1", "d2", "d3")},
                                                        {d: empty for d in ("d1", "d2", "d3")})
    assert unreadable == ["d1", "d3"]
    assert set(ctx) == {"d2", "d3"} and ctx["d3"] == set()
    assert "d3" in capsys.readouterr().err
