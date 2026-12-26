"""llm_schema_955.journal: a calls.jsonl is read bounded, and a line that is not
JSON is refused by its number, not by a bare traceback (#1654)."""
import pytest

from evaluation import llm_schema_955


@pytest.fixture
def _journal(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_schema_955, "OUT", tmp_path)
    run_dir = tmp_path / "inhouse-runs" / "r1"
    run_dir.mkdir(parents=True)
    return run_dir / "calls.jsonl"


def test_a_line_that_is_not_json_is_refused_by_its_number(_journal):
    _journal.write_text('{"doc_id": "d1"}\n{not json\n', encoding="utf-8")
    with pytest.raises(SystemExit, match="line 2"):
        llm_schema_955.journal("r1")


def test_an_oversized_journal_is_refused(_journal, monkeypatch):
    _journal.write_text('{"doc_id": "d1"}\n' * 10, encoding="utf-8")
    monkeypatch.setattr(llm_schema_955, "MAX_RUN_BYTES", 16)
    with pytest.raises(SystemExit, match="too large"):
        llm_schema_955.journal("r1")
