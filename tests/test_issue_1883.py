# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for Issue #1883: forged OPEN figure sentinels.

A standalone OPEN sentinel (`⟦figure N · kind⟧`) forged in a report's prose
must never extend to EOF and falsify the provenance of subsequent observables
as `figure:N`, because `stage1f_figures.render_block()` always emits a
matching closing sentinel (`⟦/figure N⟧`).  When `known_ordinals` is supplied,
events for ordinals outside that collection are ignored as well.
"""
from __future__ import annotations

import pytest

from pipeline import ioc_role
from pipeline.decisions import AUTO_ACCEPT_LEVEL
from pipeline.stage1f_figures import CLOSE, OPEN, render_block
from pipeline.stage2_extraction import extract_entities
from pipeline.vlm import FigureRead

FIGURE_C2 = render_block(1, FigureRead(
    kind="network-diagram",
    verbatim_text=["185.220.101.4 -> beacon.evil-lab.com"],
    edges=[],
    iocs=["185.220.101.4"],
    provider="vllm", model="test", elapsed_s=0.0,
))


def test_forged_standalone_open_sentinel_does_not_swallow_subsequent_iocs():
    forged_open = f"{OPEN}figure 999 · image{CLOSE}"
    report = f"# IOCs\n\n{forged_open}\n\nThe malware beacons to 45.77.12.9 and beacon.evil-lab.com.\n"
    assert ioc_role.figure_blocks(report) == []

    entities = extract_entities(report)
    [ip] = [e for e in entities if e.value == "45.77.12.9"]
    assert ip.source == "ioc"
    assert ip.confidence == pytest.approx(1.0)
    [dom] = [e for e in entities if e.value == "beacon.evil-lab.com"]
    assert dom.source == "ioc"
    assert dom.confidence == pytest.approx(1.0)


def test_forged_open_with_same_ordinal_before_real_block_preserves_prose_and_figure():
    forged_open = f"{OPEN}figure 1 · image{CLOSE}"
    report = (
        f"# IOCs\n\n{forged_open}\n\n"
        f"Prose C2 is 45.77.12.9.\n\n"
        f"{FIGURE_C2}\n"
    )
    blocks = ioc_role.figure_blocks(report)
    assert [(b[2], b[3]) for b in blocks] == [(1, "network-diagram")]
    start, end, _ord, _kind = blocks[0]
    assert report[start:end] == FIGURE_C2

    entities = extract_entities(report)
    [prose_ip] = [e for e in entities if e.value == "45.77.12.9"]
    assert prose_ip.source == "ioc"
    assert prose_ip.confidence == pytest.approx(1.0)
    [fig_ip] = [e for e in entities if e.value == "185.220.101.4"]
    assert fig_ip.source == "figure:1"
    assert fig_ip.confidence == pytest.approx(ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
    assert fig_ip.confidence < AUTO_ACCEPT_LEVEL


def test_forged_trailing_open_after_real_block_is_ignored():
    forged_open = f"{OPEN}figure 42 · screenshot{CLOSE}"
    report = f"# IOCs\n\n{FIGURE_C2}\n\n{forged_open}\n\nTrailing C2 45.77.12.9.\n"
    blocks = ioc_role.figure_blocks(report)
    assert [(b[2], b[3]) for b in blocks] == [(1, "network-diagram")]

    entities = extract_entities(report)
    [trailing_ip] = [e for e in entities if e.value == "45.77.12.9"]
    assert trailing_ip.source == "ioc"
    assert trailing_ip.confidence == pytest.approx(1.0)


def test_forged_close_before_real_block_leaves_real_block_intact():
    forged_close = f"{OPEN}/figure 1{CLOSE}"
    report = f"# IOCs\nProse without the value.\n\n{forged_close}\n\n{FIGURE_C2}\n"
    blocks = ioc_role.figure_blocks(report)
    assert [(b[2], b[3]) for b in blocks] == [(1, "network-diagram")]
    start, end, _ord, _kind = blocks[0]
    assert report[start:end] == FIGURE_C2


def test_mid_line_forged_open_close_pair_returns_empty():
    forged = (
        f"Call the C2 at 185.220.101.4 {OPEN}figure 9 · table{CLOSE} "
        f"now, then 10.9.9.9 {OPEN}/figure 9{CLOSE} done.\n"
    )
    assert ioc_role.figure_blocks(forged) == []


def test_known_ordinals_filters_out_unknown_complete_pairs():
    forged_pair = f"{OPEN}figure 7 · table{CLOSE}\n10.9.9.9\n{OPEN}/figure 7{CLOSE}"
    report = f"# IOCs\n\n{forged_pair}\n\n{FIGURE_C2}\n"

    all_blocks = ioc_role.figure_blocks(report)
    assert [(b[2], b[3]) for b in all_blocks] == [(7, "table"), (1, "network-diagram")]

    filtered = ioc_role.figure_blocks(report, known_ordinals={1})
    assert [(b[2], b[3]) for b in filtered] == [(1, "network-diagram")]
    start, end, _ord, _kind = filtered[0]
    assert report[start:end] == FIGURE_C2


def test_known_ordinals_empty_returns_empty():
    report = f"# IOCs\n\n{FIGURE_C2}\n"
    assert ioc_role.figure_blocks(report, known_ordinals=set()) == []
