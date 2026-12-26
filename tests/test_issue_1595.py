"""annoctr.load refuses a copy without its annotations: the reports would be
scored against an empty gold (#1595)."""
import pytest

from evaluation import annoctr


@pytest.mark.parametrize("missing", ["linking_mitre_only/dev.jsonl", "ner_json/dev.json"])
def test_a_missing_annotation_file_is_an_error(tmp_path, missing):
    for name in ("text/dev/zscaler_2021-01-01_r.txt", "linking_mitre_only/dev.jsonl", "ner_json/dev.json"):
        if name != missing:
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text("", encoding="utf-8")
    with pytest.raises(FileNotFoundError, match="AnnoCTR copy incomplete"):
        annoctr.load(tmp_path, splits=("dev",))
