"""#1632 — a confidence that is not a finite number shows "—" in the summary.

`round(float("nan") * 100)` raises ValueError, which the old code already answered with "—".
`round(float("inf") * 100)` raises OverflowError, which it did not catch: a non-finite
confidence in the store made the summary fail.  Calibration filters those upstream, so this
is a guard for the renderer, not a path a normal run takes.
"""
from __future__ import annotations

import pytest

from pipeline import summary


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), "nan", None, "x"])
def test_a_confidence_without_a_percentage_is_a_dash(value):
    assert summary._confidence(value) == "—"


@pytest.mark.parametrize("value, shown", [(0.5, "50%"), ("0.875", "88%"), (1, "100%")])
def test_a_finite_confidence_is_a_percentage(value, shown):
    assert summary._confidence(value) == shown
