"""Issue #962 — the FORM of the 3d verification, measured one variant at a time.

Six form variants of the relationship verifier, all opt-in (default off, so a
run that changes none of them keeps today's prompts, schema and behaviour):

1. batch size            STIX_VERIFY_BATCH_SIZE (40/10/5/1) — `batch_size=` kwarg
2. citation first        STIX_VERIFY_CITE_FIRST — quote + justification are
                         asked for BEFORE the verdict, and the answer schema
                         orders them first, so the verdict is conditioned by
                         what the model just cited
3. blind question        STIX_VERIFY_BLIND — the verifier is NOT shown the
                         claim: it is asked, per actor, which tools/malware
                         the passage says it uses, with the sentence; the code
                         then compares the answer to the claim, and a claim the
                         blind answer does not retrieve goes to review
4. multi-class verdict   STIX_VERIFY_MULTICLASS — "supported" / "denied" /
                         "hypothetical" / "unsupported" instead of a boolean
5. restricted passage    STIX_VERIFY_PARAGRAPH_FIRST — verify against the
                         paragraph of the extraction's citation first, widen
                         to the whole text only when nothing was found
6. consensus role        CONSENSUS_DISAGREE_REVIEW (stage 3e) — a disagreement
                         sends the claim to review instead of -0.20

Each variant is measured alone on the verifier bench with a neutral witness
(same items, same seed, variant off): evaluation/verify3d_forms.py.
"""
import importlib
import json
import re

import pytest

import pipeline.stage3d_verify as v
import pipeline.stage3e_consensus as c
from pipeline.llm_parse import parse_blind_answers
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted, all_prompts_fingerprint

_CLAIM = re.compile(r'^(\d+)\. "([^"]+)" uses "([^"]+)"$', re.MULTILINE)
_QUESTION = re.compile(r'^(\d+)\. "([^"]+)"$', re.MULTILINE)


def _rels(n: int) -> LLMEnrichmentResult:
    return LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=f"Actor{i}", relationship_type="uses",
                              target_value=f"Malware{i}")
        for i in range(n)
    ])


def _text(n: int) -> str:
    return " ".join(f"Actor{i} uses Malware{i} in the wild." for i in range(n))


def _scripted():
    """An llm_fn that reads the claims (or the blind questions) out of the user
    prompt and answers every one verified with the sentence `_text` states."""
    calls: list[tuple[str, str]] = []

    def llm_fn(system: str, user: str) -> str:
        calls.append((system, user))
        if "Actors:" in user:  # blind form: answer per question
            rows = []
            for q, src in _QUESTION.findall(user):
                # the blind prompt never contains the assertion; answer from the text
                tgt = re.search(rf"{re.escape(src)} uses (\w+) in the wild", user)
                if tgt:
                    rows.append({"q": int(q), "target": tgt.group(1),
                                 "quote": f"{src} uses {tgt.group(1)} in the wild."})
            return json.dumps(rows)
        return json.dumps([{"n": int(n), "verified": True,
                            "quote": f"{src} uses {tgt} in the wild."}
                           for n, src, tgt in _CLAIM.findall(user)])
    return llm_fn, calls


def _reasons(out) -> dict[str, str]:
    return {h.source_value: h.reason for h in out.rel_review}


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)
    monkeypatch.setattr(v, "_VERIFY_CITE_FIRST", False)
    monkeypatch.setattr(v, "_VERIFY_BLIND", False)
    monkeypatch.setattr(v, "_VERIFY_MULTICLASS", False)
    monkeypatch.setattr(v, "_VERIFY_PARAGRAPH_FIRST", False)


# ── 1. Taille de lot ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("batch, expected_calls", [(40, 1), (10, 4), (5, 8), (1, 40)])
def test_batch_size_sets_the_number_of_calls(batch, expected_calls):
    llm_fn, calls = _scripted()
    v.verify_relationships(_text(40), _rels(40), llm_fn, enabled=True, batch_size=batch)
    assert len(calls) == expected_calls


def test_batch_size_defaults_to_the_env_value(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_BATCH", 7)
    llm_fn, calls = _scripted()
    v.verify_relationships(_text(40), _rels(40), llm_fn, enabled=True)
    assert len(calls) == 6  # ceil(40/7)


# ── 2. Citation + justification avant le verdict ─────────────────────────────


def test_cite_first_schema_puts_quote_and_justification_before_the_verdict():
    schema = v.verify_response_schema(3, cite_first=True)
    props = schema["items"]["properties"]
    assert list(props)[:3] == ["n", "quote", "justification"]
    assert list(props)[-1] == "verified"
    assert props["verified"]["type"] == "boolean"
    # the base schema is untouched: variants are opt-in
    base = v.verify_response_schema(3)
    assert "justification" not in base["items"]["properties"]
    assert list(base["items"]["properties"])[-1] == "assertion"


def test_cite_first_prompt_asks_the_quote_before_the_verdict():
    llm_fn, calls = _scripted()
    v.verify_relationships(_text(2), _rels(2), llm_fn, enabled=True, cite_first=True)
    system, user = calls[0]
    assert "Order of the answer matters" in system      # quote + justification before the verdict
    assert "justification" in user
    assert user.index("quote") < user.index("verified")
    # the answer carries a justification and the claim is still kept
    answer = json.dumps([{"n": 1, "verified": True, "quote": "Actor0 uses Malware0 in the wild.",
                          "justification": "the sentence states the use"},
                         {"n": 2, "verified": True, "quote": "Actor1 uses Malware1 in the wild.",
                          "justification": "stated"}])
    out = v.verify_relationships(_text(2), _rels(2), lambda s, u: answer, enabled=True, cite_first=True)
    assert len(out.relationships) == 2


# ── 3. Question à l'aveugle ───────────────────────────────────────────────────


def test_blind_schema_is_a_numbered_list_of_q_target_quote():
    schema = v.verify_response_schema(2, blind=True)
    item = schema["items"]
    assert item["properties"]["q"]["enum"] == [1, 2]
    assert set(item["properties"]) == {"q", "target", "quote"}
    # "context" (#1269) is offered only to a caller that reads it (#1551)
    asked = v.verify_response_schema(2, blind=True, context=True)["items"]["properties"]
    assert asked["context"]["enum"] == list(v.VERIFY_CONTEXTS)
    assert item.get("additionalProperties") is False


def test_parse_blind_answers_groups_rows_by_question():
    raw = json.dumps([{"q": 1, "target": "SUNBURST", "quote": "APT29 used SUNBURST."},
                      {"q": 1, "target": "TEARDROP", "quote": "then TEARDROP."},
                      {"q": 2, "target": "DynoWiper", "quote": "XakNet used DynoWiper."}])
    out = parse_blind_answers(raw, 2)
    assert out is not None
    assert [r["target"] for r in out[1]] == ["SUNBURST", "TEARDROP"]
    assert out[2][0]["target"] == "DynoWiper"
    assert parse_blind_answers("no json", 2) is None
    assert parse_blind_answers(json.dumps([{"q": 9, "target": "X", "quote": "y"}]), 2) is None


def test_the_blind_question_never_shows_the_claim():
    llm_fn, calls = _scripted()
    v.verify_relationships(_text(3), _rels(3), llm_fn, enabled=True, blind=True)
    system, user = calls[0]
    assert "Actors:" in user
    assert 'uses "' not in user  # the assertion "X" uses "Y" is not in the prompt
    assert "which tools or" in user
    # each distinct source gets one numbered question
    assert _QUESTION.findall(user) == [("1", "Actor0"), ("2", "Actor1"), ("3", "Actor2")]


def test_a_claim_the_blind_answer_does_not_retrieve_goes_to_review():
    text = "Actor0 uses Malware0 in the wild. Actor1 uses Malware1 in the wild."
    rels = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="Actor0", relationship_type="uses", target_value="Malware0"),
        RelationshipExtracted(source_value="Actor0", relationship_type="uses", target_value="Malware9"),  # not in text
    ])
    blind_answer = json.dumps([{"q": 1, "target": "Malware0",
                                "quote": "Actor0 uses Malware0 in the wild."}])
    out = v.verify_relationships(text, rels, lambda s, u: blind_answer, enabled=True, blind=True)
    assert [r.target_value for r in out.relationships] == ["Malware0"]
    assert out.relationships[0].evidence_text == "Actor0 uses Malware0 in the wild."
    assert _reasons(out) == {"Actor0": "verification answer silent on this claim"} or \
        [h.target_value for h in out.rel_review] == ["Malware9"]
    assert out.rel_review[0].reason == "verification answer silent on this claim"


def test_a_retrieved_claim_still_needs_its_quote_in_the_text():
    text = "Actor0 uses Malware0 in the wild."
    rels = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="Actor0", relationship_type="uses", target_value="Malware0")])
    blind_answer = json.dumps([{"q": 1, "target": "Malware0", "quote": "Actor0 deployed Malware0."}])
    out = v.verify_relationships(text, rels, lambda s, u: blind_answer, enabled=True, blind=True)
    assert out.relationships == []
    assert out.rel_review[0].reason == "quote not found in the text"


def test_blind_comparison_ignores_case_and_spacing():
    text = "APT29  used SUNBURST in the wild."
    rels = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="apt29", relationship_type="uses", target_value="Sunburst")])
    blind_answer = json.dumps([{"q": 1, "target": "SUNBURST",
                                "quote": "APT29  used SUNBURST in the wild."}])
    out = v.verify_relationships(text, rels, lambda s, u: blind_answer, enabled=True, blind=True)
    assert len(out.relationships) == 1


# ── 4. Verdict multi-classes ──────────────────────────────────────────────────


def test_multiclass_schema_replaces_the_boolean_with_four_classes():
    schema = v.verify_response_schema(3, multiclass=True)
    item = schema["items"]
    props = item["properties"]
    assert "verified" not in props
    assert props["verdict"]["enum"] == ["supported", "denied", "hypothetical", "unsupported"]
    assert "verified" not in item["required"] and "verdict" in item["required"]
    base = v.verify_response_schema(3)
    assert base["items"]["properties"]["verified"]["type"] == "boolean"
    assert "verified" in base["items"]["required"]


def _multi_out(answer, text=None, n=1):
    return v.verify_relationships(text or _text(n), _rels(n), lambda s, u: answer, enabled=True,
                                  multiclass=True)


def test_multiclass_supported_keeps_the_claim():
    out = _multi_out(json.dumps([{"n": 1, "verdict": "supported",
                                  "quote": "Actor0 uses Malware0 in the wild."}]))
    assert len(out.relationships) == 1 and out.rel_review == []


def test_multiclass_denied_keeps_the_claim_marked_denied():
    out = _multi_out(json.dumps([{"n": 1, "verdict": "denied",
                                  "quote": "Actor0 uses Malware0 in the wild."}]))
    assert len(out.relationships) == 1
    assert out.relationships[0].assertion.polarity.value == "denied"


def test_multiclass_hypothetical_needs_its_word_in_the_quote():
    ans = json.dumps([{"n": 1, "verdict": "hypothetical",
                       "quote": "Actor0 may use Malware0 in the wild.",
                       "assertion": {"modality": "hypothetical", "modality_word": "may"}}])
    out = _multi_out(ans, text="Actor0 may use Malware0 in the wild.")
    assert len(out.relationships) == 1
    assert out.relationships[0].assertion.modality.value == "hypothetical"
    # without the founding word in the quote the claim is held, not guessed
    ans2 = json.dumps([{"n": 1, "verdict": "hypothetical",
                        "quote": "Actor0 may use Malware0 in the wild."}])
    out2 = _multi_out(ans2, text="Actor0 may use Malware0 in the wild.")
    assert out2.relationships == []
    assert out2.rel_review[0].reason == "modality word missing from the quote"


def test_multiclass_unsupported_refutes_and_a_missing_verdict_holds():
    out = _multi_out(json.dumps([{"n": 1, "verdict": "unsupported", "quote": None}]))
    assert out.relationships == [] and out.rel_review == []
    out = _multi_out(json.dumps([{"n": 1, "quote": "Actor0 uses Malware0 in the wild."}]))
    assert out.relationships == []
    assert out.rel_review[0].reason == "verification gave no true/false verdict"


# ── 5. Passage restreint au paragraphe de citation ────────────────────────────


def _two_paragraph_text():
    para_a = "Actor0 was seen in the wild. This paragraph says nothing about tools."
    para_b = "Elsewhere in the report: Actor0 uses Malware0 in the wild."
    return para_a + "\n\n" + para_b, para_a, para_b


def test_paragraph_first_verifies_against_the_citation_paragraph_then_widens():
    text, para_a, para_b = _two_paragraph_text()
    rel = RelationshipExtracted(source_value="Actor0", relationship_type="uses", target_value="Malware0",
                                evidence_text="Actor0 was seen in the wild.")
    answers = iter([
        json.dumps([{"n": 1, "verified": False, "quote": None}]),                     # restricted pass
        json.dumps([{"n": 1, "verified": True, "quote": "Actor0 uses Malware0 in the wild."}]),  # widened
    ])
    calls: list[tuple[str, str]] = []

    def llm_fn(s, u):
        calls.append((s, u))
        return next(answers)

    out = v.verify_relationships(text, LLMEnrichmentResult(relationships=[rel]), llm_fn,
                                 enabled=True, paragraph_first=True)
    assert len(calls) == 2
    assert "This paragraph says nothing about tools" in calls[0][1]
    assert "Elsewhere in the report" not in calls[0][1]      # the restricted pass sees only the paragraph
    assert "Elsewhere in the report" in calls[1][1]          # the widening sees the whole text
    assert len(out.relationships) == 1
    assert out.relationships[0].evidence_text == "Actor0 uses Malware0 in the wild."


def test_paragraph_first_does_not_widen_a_claim_found_in_its_paragraph():
    text = "Actor0 uses Malware0 in the wild.\n\nUnrelated filler paragraph here."
    rel = RelationshipExtracted(source_value="Actor0", relationship_type="uses", target_value="Malware0",
                                evidence_text="Actor0 uses Malware0 in the wild.")
    llm_fn, calls = _scripted()
    out = v.verify_relationships(text, LLMEnrichmentResult(relationships=[rel]), llm_fn,
                                 enabled=True, paragraph_first=True)
    assert len(calls) == 1
    assert len(out.relationships) == 1


def test_paragraph_first_without_a_citation_falls_back_to_the_whole_text():
    llm_fn, calls = _scripted()
    out = v.verify_relationships(_text(2), _rels(2), llm_fn, enabled=True, paragraph_first=True)
    assert len(calls) == 1
    assert len(out.relationships) == 2


# ── 6. Consensus 3e : désaccord → revue ───────────────────────────────────────


def _primary_secondary():
    primary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="A", relationship_type="uses", target_value="B", confidence=0.8),
        RelationshipExtracted(source_value="C", relationship_type="uses", target_value="D", confidence=0.8),
    ])
    secondary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="A", relationship_type="uses", target_value="B"),
    ])
    return primary, secondary


def test_consensus_disagreement_moves_the_claim_to_review_instead_of_penalising():
    primary, secondary = _primary_secondary()
    out = c.reconcile(primary, secondary, disagree_review=True)
    assert [r.source_value for r in out.relationships] == ["A"]
    assert out.relationships[0].confidence == pytest.approx(0.9)   # agreement still boosts
    assert len(out.rel_review) == 1
    held = out.rel_review[0]
    assert held.source_value == "C" and held.target_value == "D"
    assert held.confidence == pytest.approx(0.8)                    # no more -0.20
    assert held.reason in __import__("pipeline.decisions", fromlist=["REL_HELD_REASONS"]).REL_HELD_REASONS


def test_consensus_default_keeps_the_penalty():
    primary, secondary = _primary_secondary()
    out = c.reconcile(primary, secondary)
    by_src = {r.source_value: r for r in out.relationships}
    assert by_src["A"].confidence == pytest.approx(0.9)
    assert by_src["C"].confidence == pytest.approx(0.6)
    assert out.rel_review == []


def test_consensus_review_still_treats_an_all_gap_secondary_as_neutral():
    from models.schemas import EvidenceLabel
    primary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="C", relationship_type="uses", target_value="D", confidence=0.8)])
    secondary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value="C", relationship_type="uses", target_value="D",
                              evidence_label=EvidenceLabel.GAP)])
    out = c.reconcile(primary, secondary, disagree_review=True)
    assert out.rel_review == [] and out.relationships[0].confidence == pytest.approx(0.8)


# ── Empreinte des invites ─────────────────────────────────────────────────────


def test_the_env_selected_form_is_what_the_prompt_fingerprint_sees(monkeypatch):
    base_fp = all_prompts_fingerprint()
    monkeypatch.setenv("STIX_VERIFY_BLIND", "true")
    importlib.reload(v)
    try:
        assert v._VERIFY_SYSTEM == v._VERIFY_SYSTEM_BLIND
        assert v._VERIFY_USER_TEMPLATE == v._VERIFY_BLIND_USER_TEMPLATE
        assert all_prompts_fingerprint() != base_fp
    finally:
        monkeypatch.delenv("STIX_VERIFY_BLIND", raising=False)
        importlib.reload(v)
    assert all_prompts_fingerprint() == base_fp


@pytest.mark.parametrize("flag", ["STIX_VERIFY_CITE_FIRST", "STIX_VERIFY_BLIND",
                                  "STIX_VERIFY_MULTICLASS", "STIX_VERIFY_PARAGRAPH_FIRST"])
def test_every_env_form_flag_moves_the_prompt_fingerprint(monkeypatch, flag):
    """ADR-0138: a Stage 3 checkpoint must never resume across a change of
    verification form, so EVERY env-selected form has to move
    all_prompts_fingerprint() — the hash the checkpoint's settings carry."""
    base_fp = all_prompts_fingerprint()
    monkeypatch.setenv(flag, "true")
    importlib.reload(v)
    try:
        assert all_prompts_fingerprint() != base_fp, flag
    finally:
        monkeypatch.delenv(flag, raising=False)
        importlib.reload(v)
    assert all_prompts_fingerprint() == base_fp


# ── Banc de mesure (evaluation/verify3d_forms.py) ─────────────────────────────


def _require_gold():
    # data/ is not tracked: in a clean checkout (the GATE clone) the bench
    # has no gold to measure and these tests skip, like the other gold tests.
    from evaluation import inhouse
    if not inhouse.load(inhouse.ROOT):
        pytest.skip("data/eval/inhouse is not in this checkout")


def test_the_forms_bench_runs_off_llm_without_ever_calling_it(tmp_path):
    from evaluation import verify3d_forms as vf
    _require_gold()

    def _raise(system, user):
        raise AssertionError("llm_fn appelé alors que le mode est off")

    report = vf.measure(gold_root=None, docs=("intelsq1-day0-html",), cap_vrai=2, cap_mut=1,
                        seed=962, batch_sizes=(40,), llm_mode="off", llm_fn=_raise,
                        run_name="test-962", today="2026-12-18")
    assert report["format"] == vf.FORMAT
    assert report["llm"]["mode"] == "off"
    assert report["llm"]["appels"] == 0
    for name, res in report["variants"].items():
        assert res["state"] == vf.NON_MESUREE, name


def test_the_forms_bench_measures_each_variant_against_the_witness(tmp_path):
    from evaluation import verify3d_forms as vf
    _require_gold()

    llm_fn, calls = _scripted()
    report = vf.measure(gold_root=None, docs=("intelsq1-day0-html", "cert-ua"),
                        cap_vrai=3, cap_mut=2, seed=962, batch_sizes=(40, 1),
                        llm_mode="stub", llm_fn=llm_fn, run_name="test-962", today="2026-12-18")
    assert report["llm"]["mode"] == "stub"
    variants = report["variants"]
    assert "temoin" in variants and "batch:1" in variants
    # batch:1 costs one call per item; the witness batches them
    assert variants["batch:1"]["appels"] > variants["temoin"]["appels"]
    assert variants["temoin"]["state"] == vf.MESUREE
    # the sample is the same for every variant: same items, same categories
    for name in ("temoin", "batch:1", "cite_first", "blind", "multiclass", "paragraph_first"):
        assert variants[name]["items_total"] == report["sample"]["items"], name
    # per-category counts add up to the sample
    for name, res in variants.items():
        if res["state"] != vf.MESUREE:
            continue
        total = sum(c["retenu"] + c["indetermine"] + c["rejete"] for c in res["par_categorie"].values())
        assert total == report["sample"]["items"], name


def test_the_forms_bench_variants_filter_selects_only_what_is_asked():
    from evaluation import verify3d_forms as vf
    _require_gold()

    report = vf.measure(gold_root=None, docs=("intelsq1-day0-html",), cap_vrai=2, cap_mut=1,
                        seed=962, batch_sizes=(40,), llm_mode="off", llm_fn=lambda s, u: None,
                        run_name="test-962", today="2026-12-18", variants=("temoin", "blind"))
    assert set(report["variants"]) == {"temoin", "blind"}


def test_the_forms_bench_subsample_is_deterministic():
    from evaluation import inhouse
    from evaluation import verifier_bench as vb
    from evaluation import verify3d_forms as vf
    _require_gold()
    docs = inhouse.load(inhouse.ROOT)
    items = vb.build_items(docs)
    a = vf.subsample(docs, items, cap_vrai=4, cap_mut=2, seed=962)
    b = vf.subsample(docs, items, cap_vrai=4, cap_mut=2, seed=962)
    assert a == b
    assert len(a) > 0
    # every category is represented, capped
    from collections import Counter
    counts = Counter(i.categorie for i in a)
    assert counts[vb.CATEGORIE_VRAIE] <= 4 * len({i.doc_id for i in a})


# ── 962 adversarial review — env fail-closed, hostile answers, bench hygiene ─


@pytest.mark.parametrize("flag", ["STIX_VERIFY_CITE_FIRST", "STIX_VERIFY_BLIND",
                                  "STIX_VERIFY_MULTICLASS", "STIX_VERIFY_PARAGRAPH_FIRST"])
def test_an_invalid_env_value_keeps_the_variant_off_and_the_fingerprint_stable(monkeypatch, flag):
    base_fp = all_prompts_fingerprint()
    monkeypatch.setenv(flag, "banane")
    importlib.reload(v)
    try:
        assert getattr(v, "_VERIFY_" + flag.removeprefix("STIX_VERIFY_")) is False
        assert all_prompts_fingerprint() == base_fp
    finally:
        monkeypatch.delenv(flag, raising=False)
        importlib.reload(v)
    assert all_prompts_fingerprint() == base_fp


def test_consensus_disagree_review_invalid_env_value_stays_off(monkeypatch):
    monkeypatch.setenv("CONSENSUS_DISAGREE_REVIEW", "banane")
    importlib.reload(c)
    try:
        assert c._DISAGREE_REVIEW is False
    finally:
        monkeypatch.delenv("CONSENSUS_DISAGREE_REVIEW", raising=False)
        importlib.reload(c)


def test_parse_blind_answers_rejects_hostile_rows():
    hostile = [
        json.dumps([{"q": "1", "target": "A"}]),           # q not a number
        json.dumps([{"q": True, "target": "A"}]),         # a bool is not a question number
        json.dumps([{"q": 1.5, "target": "A"}]),           # non-integral
        json.dumps([{"q": 0, "target": "A"}]),              # out of range
        json.dumps([{"q": 4, "target": "A"}]),             # beyond count
        json.dumps([{"q": 1, "target": "   "}]),            # blank target
        json.dumps([{"q": 1, "target": 42}]),               # non-string target
        json.dumps([1, 2, 3]),                             # rows that are not objects
        "[" * 5000 + "]" * 5000,                           # too deep to scan
        '[{"q": 1,',                                       # unclosed
        "no json at all",
    ]
    for raw in hostile:
        assert parse_blind_answers(raw, 3) is None, raw[:40]
    # a valid row among junk is still read; invalid rows in the same array are dropped
    out = parse_blind_answers(json.dumps([{"q": 9, "target": "X"}, {"q": 2, "target": "B", "quote": "s"}]), 3)
    assert out == {2: [{"q": 2, "target": "B", "quote": "s"}]}


def test_the_bench_never_publishes_a_machine_path():
    from evaluation import verify3d_forms as vf
    _require_gold()
    report = vf.measure(gold_root=None, docs=("intelsq1-day0-html",), cap_vrai=2, cap_mut=1,
                        seed=962, batch_sizes=(40,), llm_mode="off", llm_fn=lambda s, u: None,
                        run_name="test-962", today="2026-12-18")
    root = report["sample"]["gold_root"]
    assert root == "data/eval/inhouse", root
    blob = json.dumps(report)
    assert "/mnt/" not in blob and "C:\\" not in blob and "/home/" not in blob


def test_the_new_form_flags_are_not_rerun_overridable():
    """The #962 form flags are deployment config, not run knobs: they must stay
    out of RERUN_OVERRIDABLE_ENV, so a rerun client cannot switch the
    verification form of a run (api/run_config_overrides.py, #690)."""
    from api.run_config_overrides import (
        RERUN_OVERRIDABLE_ENV,
        OverridesRejected,
        validate_run_config_overrides,
    )
    for flag in ("STIX_VERIFY_CITE_FIRST", "STIX_VERIFY_BLIND", "STIX_VERIFY_MULTICLASS",
                 "STIX_VERIFY_PARAGRAPH_FIRST", "CONSENSUS_DISAGREE_REVIEW"):
        assert flag not in RERUN_OVERRIDABLE_ENV, flag
        with pytest.raises(OverridesRejected) as exc:
            validate_run_config_overrides({flag: "true"})
        assert flag in exc.value.rejected


def test_the_bench_cli_refuses_a_traversal_cleanly(tmp_path, capsys):
    from evaluation import verify3d_forms as vf
    out = tmp_path / "x.md"
    for argv in (["--llm", "off", "--docs", "intelsq1-day0-html", "--run-name", "../evil", "--out", str(out)],
                 ["--llm", "off", "--docs", "intelsq1-day0-html", "--out", "../../evil.md"]):
        assert vf.main(argv) == 2, argv
        assert "banc refusé" in capsys.readouterr().err
    assert not out.exists()
