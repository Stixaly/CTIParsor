"""Issue #1269 — Stage 3d blind verification and the Stage 3 checkpoint fingerprint.

Regression tests for:
- blind matching ignored `relationship_type` (a blind "uses" row verified an
  "authored-by" claim) and clobbered an earlier non-empty quote with "" on
  duplicate (source, target) rows;
- blind + hold_non_statement held 100% of the retrieved claims with
  "verification gave no context", because the blind item carried no `context`;
- STIX_VERIFY_HOLD_NON_STATEMENT / STIX_VERIFY_MIN_RELS / TTP_VERIFY_MIN were
  absent from stage3_settings(), so the Stage 3 checkpoint fingerprint did not
  move when they were toggled, while stage3d/stage3e cached them at import time
  and stage3_settings() read the environment dynamically.
"""
from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

from pipeline.stage3_llm import (
    LLMEnrichmentResult,
    RelationshipExtracted,
    stage3_settings,
)
from pipeline.stage3d_verify import verify_relationships

TEXT = "APT29 used CobaltStrike during the intrusion."


def _rel(verb: str = "uses") -> RelationshipExtracted:
    return RelationshipExtracted(
        source_value="APT29",
        relationship_type=verb,
        target_value="CobaltStrike",
        evidence_text=TEXT,
    )


def _result(*rels: RelationshipExtracted) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(relationships=list(rels))


def _blind_fake(rows: list[dict]):
    def fake(system: str, user: str) -> str:
        return json.dumps(rows)
    return fake


def _claim_fake(items: list[dict]):
    def fake(system: str, user: str) -> str:
        return json.dumps(items)
    return fake


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ("STIX_VERIFY_MIN_RELS", "STIX_VERIFY_HOLD_NON_STATEMENT",
                "TTP_VERIFY_MIN", "STIX_VERIFY_BLIND", "STIX_VERIFY_BATCH_SIZE"):
        monkeypatch.delenv(var, raising=False)


# ── 1. Blind matching ──────────────────────────────────────────────────────────


def test_blind_verifies_a_uses_claim_retrieved_by_name():
    fake = _blind_fake([{"q": 1, "target": "CobaltStrike", "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("uses")), fake, enabled=True, blind=True)
    assert len(out.relationships) == 1
    assert out.rel_review == []
    assert out.relationships[0].evidence_text == TEXT


def test_blind_does_not_verify_a_claim_with_another_verb():
    """A blind "uses" answer must not verify an "authored-by" claim (#1269)."""
    fake = _blind_fake([{"q": 1, "target": "CobaltStrike", "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("authored-by")), fake, enabled=True, blind=True)
    assert out.relationships == []
    assert len(out.rel_review) == 1
    assert out.rel_review[0].reason == "verification answer silent on this claim"


def test_blind_verb_matching_ignores_case_and_separators():
    fake = _blind_fake([{"q": 1, "target": "CobaltStrike", "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("Uses")), fake, enabled=True, blind=True)
    assert len(out.relationships) == 1


def test_blind_keeps_an_earlier_non_empty_quote_on_duplicate_rows():
    """A later duplicate row with quote=None must not clobber the quote (#1269)."""
    rows = [
        {"q": 1, "target": "CobaltStrike", "quote": TEXT},
        {"q": 1, "target": "COBALTSTRIKE", "quote": None},
    ]
    out = verify_relationships(TEXT, _result(_rel("uses")), _blind_fake(rows),
                               enabled=True, blind=True)
    assert len(out.relationships) == 1
    assert out.relationships[0].evidence_text == TEXT


# ── 2. blind + hold_non_statement ──────────────────────────────────────────────


def test_blind_with_hold_non_statement_does_not_hold_everything():
    """blind + hold_non_statement used to hold 100% of the claims with
    "verification gave no context" (#1269): the combination is rejected."""
    fake = _blind_fake([{"q": 1, "target": "CobaltStrike", "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("uses")), fake, enabled=True,
                               blind=True, hold_non_statement=True)
    assert len(out.relationships) == 1
    assert out.rel_review == []


def test_non_blind_hold_non_statement_still_holds_without_context():
    """The rejection is specific to the blind form: a non-blind answer without
    `context` is still held when hold_non_statement is on (ADR-0082)."""
    fake = _claim_fake([{"n": 1, "verified": True, "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("uses")), fake, enabled=True,
                               hold_non_statement=True)
    assert out.relationships == []
    assert out.rel_review[0].reason == "verification gave no context"


# ── 3. Call-time env reads ─────────────────────────────────────────────────────


def test_min_rels_is_read_at_call_time(monkeypatch):
    rels = _result(_rel("uses"), _rel("uses"))
    calls: list[str] = []

    def fake(system: str, user: str) -> str:
        calls.append(user)
        return json.dumps([{"n": 1, "verified": True, "quote": TEXT},
                           {"n": 2, "verified": True, "quote": TEXT}])

    out = verify_relationships(TEXT, rels, fake, enabled=True)
    assert len(out.relationships) == 2         # 2 rels >= default min 1 -> one call
    assert len(calls) == 1
    monkeypatch.setenv("STIX_VERIFY_MIN_RELS", "5")
    out2 = verify_relationships(TEXT, rels, fake, enabled=True)
    assert out2 is rels                         # 2 < 5 -> pass skipped, no LLM call
    assert len(calls) == 1


def test_hold_non_statement_is_read_at_call_time(monkeypatch):
    fake = _claim_fake([{"n": 1, "verified": True, "quote": TEXT}])
    out = verify_relationships(TEXT, _result(_rel("uses")), fake, enabled=True)
    assert len(out.relationships) == 1          # flag off -> kept
    monkeypatch.setenv("STIX_VERIFY_HOLD_NON_STATEMENT", "true")
    out2 = verify_relationships(TEXT, _result(_rel("uses")), fake, enabled=True)
    assert out2.relationships == []             # flag on at call time -> held
    assert out2.rel_review[0].reason == "verification gave no context"


# ── 4. Stage 3 checkpoint fingerprint ──────────────────────────────────────────


def _settings(**env: str) -> dict:
    with patch.dict(os.environ, env):
        return stage3_settings(consensus=True, verify_rels=True, verify_ttps=True)


def test_stage3_settings_carry_the_verification_flags():
    s = _settings(STIX_VERIFY_HOLD_NON_STATEMENT="false",
                  STIX_VERIFY_MIN_RELS="1", TTP_VERIFY_MIN="1")
    assert s["verify_form"]["hold_non_statement"] is False
    assert s["verify_form"]["min_rels"] == 1
    assert s["verify_ttp_min"] == 1


def test_stage3_settings_fingerprint_moves_with_each_verification_flag():
    base = {"STIX_VERIFY_HOLD_NON_STATEMENT": "false",
            "STIX_VERIFY_MIN_RELS": "1", "TTP_VERIFY_MIN": "1"}
    s_base = _settings(**base)
    for key, value in (("STIX_VERIFY_HOLD_NON_STATEMENT", "true"),
                       ("STIX_VERIFY_MIN_RELS", "99"),
                       ("TTP_VERIFY_MIN", "99")):
        env = dict(base)
        env[key] = value
        assert _settings(**env) != s_base, key
