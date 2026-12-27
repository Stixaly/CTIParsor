"""ioc_fp_958.render_markdown writes the counts of the run, not a conclusion
that was true of one earlier run (#1585)."""
import pytest

from evaluation import ioc_fp_958


@pytest.mark.parametrize("detail, undetermined", [("victim", 0), ("undetermined", 1)])
def test_the_report_states_no_conclusion_the_run_does_not_support(detail, undetermined):
    layer = {"precision": 0.5, "recall": 0.5, "tp": 1, "fp": 1, "fn": 1}
    lost = {"doc": "d1", "value": "192.0.2.1", "role": "victim", "reason": "r"}
    text = ioc_fp_958.render_markdown({
        "run": "r1", "fp_total": 1, "unreadable_sources": [],
        "table": [{"cause": ioc_fp_958.ROLE, "fp": 1, "exemples": []}],
        "rows": [{"cause": ioc_fp_958.ROLE, "detail": detail, "doc": "d1", "value": "192.0.2.1"}],
        "ioc_layer_entities": layer, "ioc_layer_bundle_sco": layer,
        "indicator_before_role": layer, "indicator_after_role": layer,
        "held_by_role": [lost], "gold_lost_by_role": [lost]})
    assert f"{undetermined} tombent en `undetermined`" in text
    assert "aucune règle ne renvoie ce rôle" not in text     # the rules do return it
    assert "aucun IoC gold" not in text
    assert "n'est pas justifiée" not in text
