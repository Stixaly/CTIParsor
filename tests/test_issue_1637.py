"""Issue #1637 — a repeated canonical is still judged by the gazetteer policy.

Stage 2b claimed the span of every repeated occurrence of a canonical before the
policy looked at it. In apply mode a lowercase "barium" that the policy withholds
(case_mismatch) still became a mention of APT41, and it was never traced.
"""
import pytest

import pipeline.stage2b_gazetteer as gaz
from tests import test_gazetteer_policy

matcher = test_gazetteer_policy.matcher     # both matcher paths, as the policy tests run them

pytestmark = pytest.mark.skipif(not gaz.available(), reason="gazetteer.json not built")

TEXT = "Barium operators struck first.  A barium meal followed."


def test_apply_withholds_a_repeated_case_form_from_the_mentions(matcher):
    entities, trace = gaz.match_gazetteer_traced(TEXT, policy_mode="apply")
    [apt41] = [e for e in entities if e.mitre_id == "G0096"]
    assert [(m.start, m.end) for m in apt41.mentions] == [(0, 6)]
    assert [i["start"] for i in trace if i["reason"] == "case_mismatch"] == [TEXT.index("barium")]
