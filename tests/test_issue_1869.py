# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Issue #1869 — Stage 3e consensus reconciliation keys on polarity and doubt.

``reconcile()`` previously keyed secondary lookups on the bare 3-tuple
``(source_value.lower(), relationship_type, target_value.lower())``, so a denied
primary claim could be boosted by an affirmed secondary claim (and vice versa),
and claims with different doubt levels were treated as corroboration.  It now
reuses ``pipeline.stage3_llm._claim_key``.
"""
from __future__ import annotations

import pytest

from models.schemas import (
    AssertionModality,
    AssertionPolarity,
    AssertionSource,
    AssertionStatus,
    EvidenceLabel,
)
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
from pipeline.stage3e_consensus import CONSENSUS_HELD_REASON, reconcile


def _rel(
    source: str = "APT29",
    rel_type: str = "uses",
    target: str = "Cobalt Strike",
    *,
    confidence: float = 0.80,
    label: EvidenceLabel = EvidenceLabel.OBSERVED,
    polarity: AssertionPolarity = AssertionPolarity.AFFIRMED,
    modality: AssertionModality = AssertionModality.CERTAIN,
    source_attr: AssertionSource = AssertionSource.REPORT,
) -> RelationshipExtracted:
    return RelationshipExtracted(
        source_value=source,
        relationship_type=rel_type,
        target_value=target,
        confidence=confidence,
        evidence_label=label,
        assertion=AssertionStatus(
            polarity=polarity,
            modality=modality,
            source=source_attr,
        ),
    )


def _res(*rels: RelationshipExtracted) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(relationships=list(rels))


# ── Polarity mismatch (denied vs affirmed, affirmed vs denied) ────────────────


@pytest.mark.parametrize(
    "pri_pol, sec_pol",
    [
        (AssertionPolarity.DENIED, AssertionPolarity.AFFIRMED),
        (AssertionPolarity.AFFIRMED, AssertionPolarity.DENIED),
    ],
)
def test_opposite_polarity_is_disagreement_penalty(pri_pol, sec_pol, caplog):
    primary = _res(_rel(polarity=pri_pol))
    secondary = _res(_rel(source="apt29", target="cobalt strike", polarity=sec_pol))

    with caplog.at_level("INFO"):
        out = reconcile(primary, secondary, disagree_review=False)

    assert out.rel_review == []
    assert len(out.relationships) == 1
    rel = out.relationships[0]
    assert rel.confidence == pytest.approx(0.60)
    assert rel.evidence_label == EvidenceLabel.REPORTED
    assert rel.assertion.polarity == pri_pol
    assert "0/1 relationships corroborated" in caplog.text


@pytest.mark.parametrize(
    "pri_pol, sec_pol",
    [
        (AssertionPolarity.DENIED, AssertionPolarity.AFFIRMED),
        (AssertionPolarity.AFFIRMED, AssertionPolarity.DENIED),
    ],
)
def test_opposite_polarity_is_disagreement_review(pri_pol, sec_pol, caplog):
    primary = _res(_rel(polarity=pri_pol))
    secondary = _res(_rel(source="apt29", target="cobalt strike", polarity=sec_pol))

    with caplog.at_level("INFO"):
        out = reconcile(primary, secondary, disagree_review=True)

    assert out.relationships == []
    assert len(out.rel_review) == 1
    held = out.rel_review[0]
    assert held.confidence == pytest.approx(0.80)
    assert held.evidence_label == EvidenceLabel.OBSERVED
    assert held.assertion.polarity == pri_pol
    assert held.reason == CONSENSUS_HELD_REASON
    assert "0/1 relationships corroborated" in caplog.text


# ── Doubt-level mismatch (modality / source attribution) ──────────────────────


@pytest.mark.parametrize(
    "pri_mod, pri_src, sec_mod, sec_src",
    [
        (AssertionModality.CERTAIN, AssertionSource.REPORT, AssertionModality.HYPOTHETICAL, AssertionSource.REPORT),
        (AssertionModality.HYPOTHETICAL, AssertionSource.REPORT, AssertionModality.CERTAIN, AssertionSource.REPORT),
        (AssertionModality.CERTAIN, AssertionSource.REPORT, AssertionModality.PROBABLE, AssertionSource.REPORT),
        (
            AssertionModality.CERTAIN,
            AssertionSource.REPORT,
            AssertionModality.CERTAIN,
            AssertionSource.NAMED_THIRD_PARTY,
        ),
    ],
)
def test_doubt_mismatch_is_disagreement_penalty(pri_mod, pri_src, sec_mod, sec_src):
    primary = _res(_rel(modality=pri_mod, source_attr=pri_src))
    secondary = _res(_rel(modality=sec_mod, source_attr=sec_src))

    out = reconcile(primary, secondary, disagree_review=False)

    assert out.rel_review == []
    rel = out.relationships[0]
    assert rel.confidence == pytest.approx(0.60)
    assert rel.evidence_label == EvidenceLabel.REPORTED


@pytest.mark.parametrize(
    "pri_mod, pri_src, sec_mod, sec_src",
    [
        (AssertionModality.CERTAIN, AssertionSource.REPORT, AssertionModality.HYPOTHETICAL, AssertionSource.REPORT),
        (
            AssertionModality.CERTAIN,
            AssertionSource.REPORT,
            AssertionModality.CERTAIN,
            AssertionSource.NAMED_THIRD_PARTY,
        ),
    ],
)
def test_doubt_mismatch_is_disagreement_review(pri_mod, pri_src, sec_mod, sec_src):
    primary = _res(_rel(modality=pri_mod, source_attr=pri_src))
    secondary = _res(_rel(modality=sec_mod, source_attr=sec_src))

    out = reconcile(primary, secondary, disagree_review=True)

    assert out.relationships == []
    assert len(out.rel_review) == 1
    held = out.rel_review[0]
    assert held.confidence == pytest.approx(0.80)
    assert held.evidence_label == EvidenceLabel.OBSERVED
    assert held.reason == CONSENSUS_HELD_REASON


# ── Matching polarity and doubt still boost ───────────────────────────────────


@pytest.mark.parametrize("disagree_review", [False, True])
@pytest.mark.parametrize(
    "polarity, modality, source_attr",
    [
        (AssertionPolarity.AFFIRMED, AssertionModality.CERTAIN, AssertionSource.REPORT),
        (AssertionPolarity.DENIED, AssertionModality.CERTAIN, AssertionSource.REPORT),
        (AssertionPolarity.AFFIRMED, AssertionModality.HYPOTHETICAL, AssertionSource.NAMED_THIRD_PARTY),
    ],
)
def test_matching_polarity_and_doubt_boosts(disagree_review, polarity, modality, source_attr, caplog):
    primary = _res(_rel(polarity=polarity, modality=modality, source_attr=source_attr))
    secondary = _res(
        _rel(
            source="apt29",
            target="cobalt strike",
            confidence=0.70,
            polarity=polarity,
            modality=modality,
            source_attr=source_attr,
        )
    )

    with caplog.at_level("INFO"):
        out = reconcile(primary, secondary, disagree_review=disagree_review)

    assert out.rel_review == []
    assert len(out.relationships) == 1
    rel = out.relationships[0]
    assert rel.confidence == pytest.approx(0.90)
    assert rel.evidence_label == EvidenceLabel.OBSERVED
    assert "1/1 relationships corroborated" in caplog.text


# ── GAP neutrality (#399) preserved per claim key ─────────────────────────────


@pytest.mark.parametrize("disagree_review", [False, True])
@pytest.mark.parametrize("polarity", [AssertionPolarity.AFFIRMED, AssertionPolarity.DENIED])
def test_gap_only_matching_claim_stays_neutral(disagree_review, polarity, caplog):
    primary = _res(_rel(polarity=polarity))
    secondary = _res(_rel(source="apt29", target="cobalt strike", label=EvidenceLabel.GAP, polarity=polarity))

    with caplog.at_level("INFO"):
        out = reconcile(primary, secondary, disagree_review=disagree_review)

    assert out.rel_review == []
    assert len(out.relationships) == 1
    rel = out.relationships[0]
    assert rel.confidence == pytest.approx(0.80)
    assert rel.evidence_label == EvidenceLabel.OBSERVED
    assert "0/1 relationships corroborated" in caplog.text


@pytest.mark.parametrize("disagree_review", [False, True])
def test_gap_on_opposite_polarity_does_not_neutralize_disagreement(disagree_review):
    primary = _res(_rel(polarity=AssertionPolarity.DENIED))
    secondary = _res(
        _rel(
            source="apt29",
            target="cobalt strike",
            label=EvidenceLabel.GAP,
            polarity=AssertionPolarity.AFFIRMED,
        )
    )

    out = reconcile(primary, secondary, disagree_review=disagree_review)

    if disagree_review:
        assert out.relationships == []
        assert len(out.rel_review) == 1
        assert out.rel_review[0].confidence == pytest.approx(0.80)
        assert out.rel_review[0].reason == CONSENSUS_HELD_REASON
    else:
        assert out.rel_review == []
        assert out.relationships[0].confidence == pytest.approx(0.60)
        assert out.relationships[0].evidence_label == EvidenceLabel.REPORTED


# ── Two primary claims with opposite polarities on the same triplet ───────────


@pytest.mark.parametrize("disagree_review", [False, True])
def test_two_primary_opposite_polarities_reconciled_independently(disagree_review, caplog):
    primary = _res(
        _rel(confidence=0.80, label=EvidenceLabel.OBSERVED, polarity=AssertionPolarity.AFFIRMED),
        _rel(confidence=0.80, label=EvidenceLabel.OBSERVED, polarity=AssertionPolarity.DENIED),
    )
    secondary = _res(
        _rel(source="apt29", target="cobalt strike", confidence=0.70, polarity=AssertionPolarity.AFFIRMED),
    )

    with caplog.at_level("INFO"):
        out = reconcile(primary, secondary, disagree_review=disagree_review)

    assert "1/2 relationships corroborated" in caplog.text
    if disagree_review:
        assert len(out.relationships) == 1
        affirmed = out.relationships[0]
        assert affirmed.assertion.polarity == AssertionPolarity.AFFIRMED
        assert affirmed.confidence == pytest.approx(0.90)
        assert affirmed.evidence_label == EvidenceLabel.OBSERVED

        assert len(out.rel_review) == 1
        denied = out.rel_review[0]
        assert denied.assertion.polarity == AssertionPolarity.DENIED
        assert denied.confidence == pytest.approx(0.80)
        assert denied.evidence_label == EvidenceLabel.OBSERVED
        assert denied.reason == CONSENSUS_HELD_REASON
    else:
        assert out.rel_review == []
        by_pol = {r.assertion.polarity: r for r in out.relationships}
        assert set(by_pol) == {AssertionPolarity.AFFIRMED, AssertionPolarity.DENIED}
        assert by_pol[AssertionPolarity.AFFIRMED].confidence == pytest.approx(0.90)
        assert by_pol[AssertionPolarity.AFFIRMED].evidence_label == EvidenceLabel.OBSERVED
        assert by_pol[AssertionPolarity.DENIED].confidence == pytest.approx(0.60)
        assert by_pol[AssertionPolarity.DENIED].evidence_label == EvidenceLabel.REPORTED


def test_two_primary_opposite_polarities_with_reversed_secondary_match():
    primary = _res(
        _rel(confidence=0.80, label=EvidenceLabel.OBSERVED, polarity=AssertionPolarity.AFFIRMED),
        _rel(confidence=0.80, label=EvidenceLabel.OBSERVED, polarity=AssertionPolarity.DENIED),
    )
    secondary = _res(
        _rel(source="apt29", target="cobalt strike", label=EvidenceLabel.OBSERVED, polarity=AssertionPolarity.DENIED),
        _rel(source="apt29", target="cobalt strike", label=EvidenceLabel.GAP, polarity=AssertionPolarity.AFFIRMED),
    )

    out = reconcile(primary, secondary, disagree_review=False)

    assert out.rel_review == []
    by_pol = {r.assertion.polarity: r for r in out.relationships}
    assert by_pol[AssertionPolarity.DENIED].confidence == pytest.approx(0.90)
    assert by_pol[AssertionPolarity.DENIED].evidence_label == EvidenceLabel.OBSERVED
    assert by_pol[AssertionPolarity.AFFIRMED].confidence == pytest.approx(0.80)
    assert by_pol[AssertionPolarity.AFFIRMED].evidence_label == EvidenceLabel.OBSERVED
