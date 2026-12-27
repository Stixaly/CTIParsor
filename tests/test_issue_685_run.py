"""The language of the report, in the stage report of the run (#685)."""
import socket

import pytest

from pipeline import language, orchestrator

_EN = ("The threat actor used a new malware against the network of the company and then moved to other systems. "
       "The attackers have been using this server for command and control since the campaign was observed. ") * 6
_FR = ("Le groupe a utilisé un logiciel malveillant contre le réseau de la société, puis il est passé à d'autres "
       "systèmes. Les attaquants ont utilisé ce serveur pendant toute la campagne observée par notre équipe. ") * 6


@pytest.mark.parametrize("text, expected, shown", [
    (_EN, "en", False), (_FR, "fr", True), (f"{_EN}\n\n{_FR}", "mixed", True), ("185.220.101.34", "unknown", True),
])
def test_the_record_and_when_it_warns(monkeypatch, text, expected, shown):
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("the detector opened a socket"))
    record = orchestrator.language_record(text)
    assert record["language"] == expected and record["method"] == language.DEFAULT_METHOD
    assert 0 <= record["confidence"] <= 1 and bool(record["warnings"]) is shown


def test_a_french_excerpt_is_located_in_an_english_report_without_a_banner_when_it_is_short():
    excerpt = "Le groupe a utilisé un logiciel malveillant contre le réseau de la société."
    text = f"{_EN * 3}\n\n{excerpt}\n\n{_EN * 3}"
    record = orchestrator.language_record(text)
    passage, = record["other_passages"]
    assert text[passage["start"]:passage["end"]] == excerpt and passage["language"] == "fr"
    assert record["language"] == "en" and record["warnings"] == [] and record["notes"]


def _run(text):
    disabled = frozenset(orchestrator.STAGES) - {"1", "3r", "4", "5"}
    return orchestrator.run_document(orchestrator.Document(text=text), orchestrator.RunOptions(disabled=disabled))


def test_the_run_stores_it_with_stage_1_and_leaves_the_text_as_it_was():
    result = _run(_FR)
    stage, = [s for s in result.stage_report() if s["stage"] == "1"]
    assert stage["language"]["language"] == "fr" and stage["language"]["warnings"] and stage["status"] == "ran"
    assert result.text.strip() == _FR.strip() and result.bundle is not None


def test_a_detector_that_fails_does_not_stop_the_analysis(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("secret of the report")
    monkeypatch.setattr(language, "detect_language", fail)
    result = _run(_EN)
    record = result.stage_report()[[s.stage for s in result.stages].index("1")]["language"]
    assert result.bundle is not None and record["language"] == "unknown" and record["warnings"]
    assert "secret" not in str(record)
