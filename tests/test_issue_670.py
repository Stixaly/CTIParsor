"""Issue #670 — réduire les violations de cas négatifs (protocole avant réglage).

Tests du protocole retenu dans la vérification 3d : le vérifieur rend désormais,
à côté du verdict, le `context` de la sentence citée (statement / denied /
partial_negation / recommendation / recommendation_with_fact / citation /
example).  Quand `hold_non_statement` est actif, une claim vérifiée par une
sentence qui n'est PAS un énoncé factuel (recommandation, exemple générique,
citation non portée par un tiers nommé, négation partielle) est mise de côté
pour revue (ADR-0082) au lieu de partir dans le bundle comme affirmée.

Règles absolues du protocole, testées ici :
  - aucune filtrage par mots-clés seuls : la décision vient du champ `context`
    rendu par le modèle + du contrôle quote-dans-le-texte, jamais d'une regex
    sur « not » / « should » dans le code ;
  - les négations sont préservées : context="denied" garde la claim, marquée
    polarity=denied (jamais supprimée) ;
  - une recommandation contenant un fait (recommendation_with_fact) soutient
    toujours la claim factuelle ;
  - une citation portée par un tiers nommé (source=named_third_party) est
    préservée ; une citation non portée est held ;
  - aucun changement de default adopté seul : hold_non_statement=False (défaut)
    laisse le comportement courant inchangé.

Cas positifs minimaux opposés à chaque négatif : une même phrase-énoncé
("APT29 deployed SUNBURST against SolarWinds.") fait retenir la claim qu'elle
affirme, pendant que les phrases de recommandation / exemple / citation /
négation partielle du même texte font hold les leurs.

Pas de DB, pas de LLM réel : llm_fn injecté.  La partie `evaluation.negative_cases`
(reclassement par contexte/producteur + simulation) est testée en fin de fichier
sur un mini-gold synthétique en tmp_path.
"""
from __future__ import annotations

import json
import os
import re

import pytest

import pipeline.stage3d_verify as v
from models.schemas import AssertionPolarity, AssertionSource
from pipeline import decisions, llm_stats
from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted

_CLAIM = re.compile(r'^(\d+)\. "([^"]+)" (\S+) "([^"]+)"$', re.MULTILINE)

# Un texte avec, côte à côte, un énoncé factuel et chaque contexte négatif.
TEXT = (
    "APT29 deployed SUNBURST against SolarWinds. "
    "Organizations should monitor outbound SMB traffic to detect exfiltration. "
    "Mandiant had previously attributed XakNet activity to APT28. "
    "DynoWiper uses the same technique as ArguePatch, but shares no code with it. "
    "WithSecure did not observe paste sites in these campaigns. "
    "Across these cases, the actors deployed NetSupport RAT as an early payload."
)
Q_STATEMENT = "APT29 deployed SUNBURST against SolarWinds."
Q_RECO = "Organizations should monitor outbound SMB traffic to detect exfiltration."
Q_CITATION = "Mandiant had previously attributed XakNet activity to APT28."
Q_PARTIAL = "DynoWiper uses the same technique as ArguePatch, but shares no code with it."
Q_DENIED = "WithSecure did not observe paste sites in these campaigns."
Q_EXAMPLE = "Across these cases, the actors deployed NetSupport RAT as an early payload."

CLAIMS = [
    ("APT29", "uses", "SUNBURST"),                    # énoncé
    ("APT29", "exfiltrates-via", "SMB"),               # recommandation
    ("XakNet", "attributed-to", "APT28"),              # citation
    ("DynoWiper", "related-to", "ArguePatch"),         # négation partielle
    ("WithSecure", "observed", "PasteSites"),         # négation
    ("GREYVIBE", "uses", "NetSupportRAT"),            # exemple générique
    ("APT29", "detects-via", "SMB-monitoring"),    # recommandation contenant le fait
]


def _answer(n: int, *, verified=True, quote=None, context=None, assertion=None) -> dict:
    item = {"n": n, "verified": verified, "quote": quote}
    if context is not None:
        item["context"] = context
    if assertion is not None:
        item["assertion"] = assertion
    return item


def _run(answers: list[dict], *, hold: bool | None = True, text: str = TEXT) -> object:
    rels = [RelationshipExtracted(source_value=s, relationship_type=t, target_value=o)
            for s, t, o in CLAIMS]

    def llm_fn(system: str, user: str) -> str:
        return json.dumps(answers)

    return v.verify_relationships(text, LLMEnrichmentResult(relationships=rels), llm_fn,
                                    enabled=True, hold_non_statement=hold)


def _kept(out) -> dict[tuple, object]:
    return {(r.source_value, r.relationship_type, r.target_value): r for r in out.relationships}


def _reasons(out) -> dict[tuple, str]:
    return {(h.source_value, h.relationship_type, h.target_value): h.reason for h in out.rel_review}


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(v, "_VERIFY_MIN_RELS", 1)
    monkeypatch.setattr(v, "_VERIFY_BATCH", 40)


def _answers(**kw) -> list[dict]:
    """Réponses par défaut : tout est vérifié, chaque claim citant la phrase de
    TEXT qui va avec son contexte."""
    ctx = kw.pop("ctx")
    quotes = kw.pop("quotes")
    out = []
    for i, _c in enumerate(CLAIMS, start=1):
        out.append(_answer(i, quote=quotes[i - 1], context=ctx[i - 1], **kw))
    return out


# ── Tests rouges : la règle #670 (hold_non_statement=True) ─────────────────────

def test_recommendation_context_is_held_not_shipped_affirmed():
    """Une recommandation (CourseOfAction) ne soutient pas la claim : held."""
    answers = _answers(
        ctx=["statement"] * 7,
        quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[1]["context"] = "recommendation"
    out = _run(answers, hold=True)
    assert ("APT29", "exfiltrates-via", "SMB") not in _kept(out)
    assert _reasons(out)[("APT29", "exfiltrates-via", "SMB")] == \
        "quote is a recommendation, not a statement"


def test_generic_example_context_is_held():
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[5]["context"] = "example"                 # GREYVIBE uses NetSupportRAT
    out = _run(answers, hold=True)
    assert ("GREYVIBE", "uses", "NetSupportRAT") not in _kept(out)
    assert _reasons(out)[("GREYVIBE", "uses", "NetSupportRAT")] == \
        "quote is a generic example, not a statement"


def test_partial_negation_is_held():
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[3]["context"] = "partial_negation"
    out = _run(answers, hold=True)
    assert ("DynoWiper", "related-to", "ArguePatch") not in _kept(out)
    assert _reasons(out)[("DynoWiper", "related-to", "ArguePatch")] == \
        "quote partially negates the claim"


def test_citation_is_held_unless_a_named_third_party_carries_it():
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[2]["context"] = "citation"
    answers[2]["assertion"] = {"source": "report"}
    out = _run(answers, hold=True)
    assert ("XakNet", "attributed-to", "APT28") not in _kept(out)
    assert _reasons(out)[("XakNet", "attributed-to", "APT28")] == "quote only cites a third party"
    # la citation portée par un tiers nommé est préservée :
    answers[2]["assertion"] = {"source": "named_third_party", "source_name": "Mandiant"}
    out = _run(answers, hold=True)
    kept = _kept(out)
    assert ("XakNet", "attributed-to", "APT28") in kept
    assert kept[("XakNet", "attributed-to", "APT28")].assertion.source == AssertionSource.NAMED_THIRD_PARTY


def test_denied_context_keeps_the_claim_marked_denied():
    """Négation préservée : la claim reste, marquée denied — jamais supprimée."""
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[4]["context"] = "denied"
    out = _run(answers, hold=True)
    kept = _kept(out)
    assert ("WithSecure", "observed", "PasteSites") in kept
    assert kept[("WithSecure", "observed", "PasteSites")].assertion.polarity == AssertionPolarity.DENIED
    assert kept[("WithSecure", "observed", "PasteSites")].evidence_text == Q_DENIED


def test_denied_context_forces_polarity_denied_even_if_the_answer_says_affirmed():
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[4] = _answer(5, quote=Q_DENIED, context="denied",
                        assertion={"polarity": "affirmed"})
    out = _run(answers, hold=True)
    kept = _kept(out)
    assert kept[("WithSecure", "observed", "PasteSites")].assertion.polarity == AssertionPolarity.DENIED


def test_recommendation_with_fact_still_supports_the_claim():
    """Une recommandation qui afirme aussi le fait soutient la claim (préservée)."""
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[6]["context"] = "recommendation_with_fact"  # 7e claim, quote de la reco
    out = _run(answers, hold=True)
    kept = _kept(out)
    assert ("APT29", "detects-via", "SMB-monitoring") in kept
    assert kept[("APT29", "detects-via", "SMB-monitoring")].assertion.polarity == AssertionPolarity.AFFIRMED


def test_statement_context_ships_as_before():
    """Cas positif minimal : l'énoncé factuel fait retenir la claim."""
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_STATEMENT, Q_STATEMENT, Q_STATEMENT,
                               Q_STATEMENT, Q_STATEMENT, Q_STATEMENT])
    out = _run(answers, hold=True)
    assert ("APT29", "uses", "SUNBURST") in _kept(out)
    assert out.rel_review == []


def test_context_omitted_when_the_rule_is_on_is_held_not_shipped():
    """Règle ON (#670) : un vérifieur qui ne rend pas `context` n'a PAS dit que
    la quote est un énoncé factuel — il n'a pas décidé.  ADR-0082 : la claim est
    held pour revue, jamais embarquée comme affirmée (sinon un modèle qui
    ignore le champ bypasserait silencieusement toute la règle)."""
    assert "verification gave no context" in decisions.REL_HELD_REASONS
    before = llm_stats.snapshot()
    answers = [{"n": i, "verified": True, "quote": Q_RECO} for i in range(1, 8)]
    out = _run(answers, hold=True)
    assert out.relationships == []
    assert len(out.rel_review) == 7
    assert all(h.reason == "verification gave no context" for h in out.rel_review)
    after = llm_stats.snapshot()
    assert after.get("rel_context_defaulted", 0) - before.get("rel_context_defaulted", 0) == 7


def test_context_omitted_when_the_rule_is_off_changes_nothing():
    """Règle OFF (défaut) : aucun changement de comportement — un modèle qui ne
    rend pas `context` ne change rien, et l'omission n'est même pas comptée."""
    before = llm_stats.snapshot()
    answers = [{"n": i, "verified": True, "quote": Q_STATEMENT} for i in range(1, 8)]
    out = _run(answers, hold=False)
    assert len(out.relationships) == 7
    after = llm_stats.snapshot()
    assert after.get("rel_context_defaulted", 0) - before.get("rel_context_defaulted", 0) == 0


def test_hold_reason_outside_the_shared_vocabulary_is_refused(monkeypatch):
    """Même garde que Stage 3t (stage3b_validate) : une raison hors de
    decisions.REL_HELD_REASONS est refusée à la production, pas écrite en base."""
    monkeypatch.setattr(decisions, "REL_HELD_REASONS",
                        tuple(r for r in decisions.REL_HELD_REASONS if r != "verification call failed"))
    rels = [RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="SUNBURST")]
    with pytest.raises(ValueError, match="unknown held reason"):
        v.verify_relationships(TEXT, LLMEnrichmentResult(relationships=rels),
                               lambda s, u: "", enabled=True)


def test_unknown_context_is_held():
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT] * 7)
    answers[0]["context"] = "weird-value"
    out = _run(answers, hold=True)
    assert ("APT29", "uses", "SUNBURST") not in _kept(out)
    assert _reasons(out)[("APT29", "uses", "SUNBURST")] == "verification gave an unknown context"


def test_default_off_leaves_the_current_behavior_unchanged():
    """Aucun changement de default adopté par ce ticket seul : hold off, une
    recommandation vérifiée part comme avant."""
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[1]["context"] = "recommendation"
    out = _run(answers, hold=False)
    kept = _kept(out)
    # la claim soutenue par une recommandation passe, comme avant la règle
    assert ("APT29", "exfiltrates-via", "SMB") in kept
    assert out.rel_review == []


def test_every_held_reason_is_in_the_shared_vocabulary():
    """Une raison hors vocabulaire est refusée : le producteur (3d) et les
    tests ne réécrivent jamais une raison chacun de leur côté."""
    answers = _answers(ctx=["statement"] * 7,
                       quotes=[Q_STATEMENT, Q_RECO, Q_CITATION, Q_PARTIAL, Q_DENIED, Q_EXAMPLE, Q_RECO])
    answers[1]["context"] = "recommendation"
    answers[2]["context"] = "citation"
    answers[2]["assertion"] = {"source": "report"}
    answers[3]["context"] = "partial_negation"
    answers[5]["context"] = "example"
    answers[0]["context"] = "unknown-thing"
    out = _run(answers, hold=True)
    reasons = set(_reasons(out).values())
    assert reasons, "le scénario doit produire des held"
    assert reasons <= set(decisions.REL_HELD_REASONS)
    # et les raisons historiques de 3d y figurent aussi
    for r in ("verification call failed", "verification answer unparseable",
              "verification answer silent on this claim", "verification gave no true/false verdict",
              "verified without a quote", "quote not found in the text",
              "modality word missing from the quote"):
        assert r in decisions.REL_HELD_REASONS


def test_the_prompts_ask_for_the_context_field():
    """Le protocole est demandé au modèle dans les deux prompts système."""
    calls: list[tuple[str, str]] = []

    def llm_fn(system: str, user: str) -> str:
        calls.append((system, user))
        return json.dumps([{"n": 1, "verified": True, "quote": Q_STATEMENT, "context": "statement"}])

    rels = [RelationshipExtracted(source_value="APT29", relationship_type="uses", target_value="SUNBURST")]
    v.verify_relationships(TEXT, LLMEnrichmentResult(relationships=rels), llm_fn, enabled=True,
                           hold_non_statement=True)
    v.verify_relationships(TEXT, LLMEnrichmentResult(relationships=rels), llm_fn,
                           enabled=True, document=True, hold_non_statement=True)
    assert len(calls) == 2
    for system, _user in calls:
        assert '"context"' in system
        for ctx in ("statement", "denied", "partial_negation", "recommendation",
                    "recommendation_with_fact", "citation", "example"):
            assert ctx in system


# ── evaluation/negative_cases.py : reclassement + simulation ──────────────────

def _doc(root, doc_id, text, entities, relations, negatives):
    folder = root / doc_id
    folder.mkdir(parents=True)
    (folder / "source.txt").write_text(text, encoding="utf-8")
    (folder / "gold.json").write_text(json.dumps({
        "doc_id": doc_id, "source_file": "source.txt", "annotator": "test", "annotated_at": "",
        "guide_version": "1", "status": "gold",
        "layers": ["iocs", "entities", "techniques", "relations"],
        "entities": entities, "relations": relations, "negatives": negatives,
    }, ensure_ascii=False), encoding="utf-8")


@pytest.fixture()
def mini_gold(tmp_path):
    root = tmp_path / "inhouse"
    _doc(root, "doc-a",
         "APT29 deployed SUNBURST against SolarWinds. "
         "XakNet and DynoWiper were both mentioned in the report. "
         "no evidence links SUNBURST to APT28.",
         [{"type": "threat_actor", "value": "APT29"},
          {"type": "malware", "value": "SUNBURST"},
          {"type": "threat_actor", "value": "XakNet"},
          {"type": "malware", "value": "DynoWiper"},
          {"type": "threat_actor", "value": "APT28"}],
         [{"source": "APT29", "type": "uses", "target": "SUNBURST",
           "quote": "APT29 deployed SUNBURST against SolarWinds."}],
         [{"kind": "relation", "triple": ["SUNBURST", "related-to", "APT28"],
           "quote": "no evidence links SUNBURST to APT28.", "why": "negated"},
          {"kind": "technique", "id": "T1547",
           "quote": "XakNet and DynoWiper were both mentioned in the report.", "why": "negated"}])
    return root


def test_reclassement_contexte_et_denominateurs(mini_gold):
    from evaluation import negative_cases as nc
    cases = nc.load_cases(mini_gold)
    assert len(cases) == 2
    assert all(c.context in nc.CONTEXTS for c in cases)
    rep = nc.reclassify(mini_gold, None)
    d = rep["denominators"]
    assert d["cases"] == 2 and d["violated"] == 0
    assert d["precision_negatifs"] == 1.0
    assert set(d["par_contexte"]) == {"negation"}
    # split : doc inconnu -> hors_split, train/dev disjoints
    assert nc.split_of("doc-a") == "hors_split"
    assert not (nc.TRAIN_DOCS & nc.DEV_DOCS)


def test_context_table_distinguishes_two_cases_with_the_same_id_by_why(tmp_path):
    """Deux cas négatifs du même (doc, kind, id) ne diffèrent que par leur
    `why` : l'entrée suffixée de la table curatée ("T1218 recommendation" ->
    recommandation_avec_fait) doit l'emporter sur la clé exacte ("T1218" ->
    exemple_generique).  Sur le vrai gold, apt44-mandiant-2024 a deux cas T1218
    (why=generic et why=recommendation)."""
    from evaluation import negative_cases as nc
    root = tmp_path / "inhouse"
    _doc(root, "apt44-mandiant-2024",
         "Once inside a network, APT44 commonly uses living-off-the-land binaries. "
         "Organizations at high risk of being targeted should monitor driver loads.",
         [{"type": "threat_actor", "value": "APT44"}],
         [],
         [{"kind": "technique", "id": "T1218",
           "quote": "Once inside a network, APT44 commonly uses living-off-the-land binaries.",
           "why": "generic"},
          {"kind": "technique", "id": "T1218",
           "quote": "Organizations at high risk of being targeted should monitor driver loads.",
           "why": "recommendation"}])
    ctx = {(c.id, c.why): c.context for c in nc.load_cases(root)}
    assert ctx[("T1218", "generic")] == "exemple_generique"
    assert ctx[("T1218", "recommendation")] == "recommandation_avec_fait"


def test_reclassement_producteur_depuis_un_run(mini_gold, tmp_path):
    from evaluation import negative_cases as nc
    run = tmp_path / "runs" / "run-x"
    (run / "docs").mkdir(parents=True)
    (run / "docs" / "doc-a.json").write_text(json.dumps({
        "ttps": [{"mitre_id": "T1547.001", "name": "Boot or Logon Autostart Execution",
                  "evidence_text": "XakNet and DynoWiper were both mentioned in the report.",
                  "evidence_label": "reported"}],
        "ttp_candidates": ["T1547"],
        "bundle_relations": [
            {"source": "SUNBURST", "type": "related-to", "target": "APT28",
             "evidence_label": "reported", "policy_rule": None},
        ],
    }), encoding="utf-8")
    (run / "score-bundle.json").write_text(json.dumps({
        "per_document": {"doc-a": {"negatives": {"cases": 2, "violated": 2, "violations": [
            {"kind": "relation", "triple": ["SUNBURST", "related-to", "APT28"],
             "quote": "no evidence links SUNBURST to APT28.", "why": "negated"},
            {"kind": "technique", "id": "T1547",
             "quote": "XakNet and DynoWiper were both mentioned in the report.", "why": "negated"},
        ]}}}}), encoding="utf-8")
    rep = nc.reclassify(mini_gold, run)
    d = rep["denominators"]
    assert d["violated"] == 2
    assert d["par_producteur_violes"]["stage3_llm"]["violated"] == 1
    assert d["par_producteur_violes"]["stage3f_llm"]["violated"] == 1
    tech = next(c for c in rep["cases"] if c["kind"] == "technique")
    assert tech["candidat_2c"] is True


def test_producteurs_regle_et_association_ioc(tmp_path):
    from evaluation import negative_cases as nc
    case_r = nc.NegativeCase("d", "relation", None, ("A", "targets", "B"), "negated", "q", "negation")
    case_i = nc.NegativeCase("d", "relation", None, ("H", "indicates", "M"), "negated", "q", "negation")
    assert nc.producer_of(case_r, {"bundle_relations": [
        {"source": "A", "type": "targets", "target": "B", "policy_rule": "targets"}]})[0] == "stage4_regle"
    assert nc.producer_of(case_i, {"bundle_relations": [
        {"source": "H", "type": "indicates", "target": "M", "policy_rule": None}]})[0] == "association_ioc"
    assert nc.producer_of(case_r, {"bundle_relations": [
        {"source": "A", "type": "targets", "target": "B", "policy_rule": None}]})[0] == "stage3_llm"
    assert nc.producer_of(case_r, {})[0] == "inconnu"


def test_simulation_mesure_avant_apres_avec_denominateurs(mini_gold):
    """Protocole mesuré sans LLM : avant (hold off) les cas négatifs vérifiés
    passent ; après (hold on) les contextes non factuels sont held, les énoncés
    et le rappel des relations vraies ne bougent pas."""
    from evaluation import inhouse
    from evaluation import negative_cases as nc
    docs = inhouse.load(mini_gold)
    sim = nc.simulate(docs, hold_non_statement=True)
    a, b = sim["avant"], sim["apres"]
    # dénominateurs
    assert a["negatifs"]["cases"] == b["negatifs"]["cases"] >= 1
    assert a["relations_vraies"]["total"] == b["relations_vraies"]["total"] >= 1
    # avant : la panne historique laisse passer les négatifs vérifiés
    assert a["negatifs"]["retenus"] == a["negatifs"]["cases"]
    # après : les contextes non factuels sont retenus à part (held), plus aucun
    # négatif n'est retenu comme AFFIRMÉ
    assert b["negatifs"]["retenus_affirmes"] == 0
    # le rappel des relations vraies est préservé
    assert b["relations_vraies"]["retenues"] == a["relations_vraies"]["retenues"] == \
        a["relations_vraies"]["total"]


# ── Gardes-fou sécurité (revue secrev-670) ─────────────────────────────────

@pytest.mark.parametrize("payload,expected", [
    ('x"); DROP TABLE relationships; --', "verification gave an unknown context"),
    ("statement' OR '1'='1", "verification gave an unknown context"),
    ("recommendation\ninjected", "verification gave an unknown context"),
    ("statement\x00x", "verification gave an unknown context"),
    ("statement " * 500, "verification gave an unknown context"),
    ({"$gt": ""}, "verification gave no context"),
    (["statement"], "verification gave no context"),
    (123, "verification gave no context"),
    (None, "verification gave no context"),
    ("", "verification gave no context"),
    ("   ", "verification gave no context"),
    ("RECOMMENDATION", "quote is a recommendation, not a statement"),
])
def test_model_controlled_context_stays_inside_the_held_reason_vocabulary(payload, expected):
    """Revue sécurité : quelle que soit la valeur de `context` rendue par le
    modèle (chaîne d'injection SQL, type inattendu, vide, très longue), la raison
    écrite dans `held_reason` reste dans le vocabulaire fermé REL_HELD_REASONS —
    jamais une chaîne coming du modèle ou du document."""
    answers = [_answer(i, quote=Q_STATEMENT, context=payload) for i in range(1, 8)]
    out = _run(answers, hold=True)
    assert out.relationships == []
    reasons = list(_reasons(out).values())
    assert len(reasons) == 7
    assert set(reasons) <= set(decisions.REL_HELD_REASONS)
    assert set(reasons) == {expected}


def test_context_is_not_read_at_all_when_the_rule_is_off():
    """Règle OFF (défaut) : le champ `context` n'est même pas lu — un payload
    d'injection dans ce champ ne change rien au résultat."""
    answers = [_answer(i, quote=Q_STATEMENT, context='DROP TABLE relationships; --')
               for i in range(1, 8)]
    out = _run(answers, hold=False)
    assert len(out.relationships) == 7
    assert out.rel_review == []


def test_hold_non_statement_flag_is_not_settable_by_a_rerun_client():
    """Revue sécurité : STIX_VERIFY_HOLD_NON_STATEMENT ne figure PAS dans la liste
    blanche des `run_config_overrides` d'un rerun — un client de l'API, même
    authentifié, qui le demande reçoit 400 (OverridesRejected) ; il ne peut pas
    changer le comportement exporté d'un run.  Seul l'environnement du process
    (opérateur) peut l'activer, et le défaut est false."""
    from api.run_config_overrides import (
        RERUN_OVERRIDABLE_ENV,
        OverridesRejected,
        validate_run_config_overrides,
    )
    assert "STIX_VERIFY_HOLD_NON_STATEMENT" not in RERUN_OVERRIDABLE_ENV
    with pytest.raises(OverridesRejected) as exc:
        validate_run_config_overrides({"STIX_VERIFY_HOLD_NON_STATEMENT": "true"})
    assert "STIX_VERIFY_HOLD_NON_STATEMENT" in exc.value.rejected


def test_the_replay_counts_what_a_model_answers_with_the_option_off_then_on(mini_gold, monkeypatch, tmp_path, capsys):
    from evaluation import inhouse, verifier_bench
    from evaluation import negative_cases as nc
    asked, seeds = [], []
    monkeypatch.setenv("LLM_SEED", "13")

    def model(system, user):
        asked.append(user)
        seeds.append(os.environ["LLM_SEED"])
        return json.dumps([{"n": int(n), "verified": False, "quote": None} for n, *_ in nc._claims_in(user)])
    result = nc.replay(inhouse.load(mini_gold), model, draws=2)
    assert [(p["draw"], p["hold_non_statement"]) for p in result["passes"]] == [
        (1, False), (1, True), (2, False), (2, True)]
    assert sorted(set(seeds)) == ["13", "14"] == sorted({p["seed"] for p in result["passes"]})
    assert os.environ["LLM_SEED"] == "13"
    assert all(p["counts"][k] == {verifier_bench.REJETE: n} for p in result["passes"]
               for k, n in result["cases"].items())
    assert min(result["cases"].values()) >= 1
    assert asked[0] != asked[len(asked) // 4]                        # the option changes the question

    monkeypatch.setattr(verifier_bench, "modele_document", lambda: lambda system, user: "")
    assert nc.main(["--gold-root", str(mini_gold), "--llm", "auto", "--out", str(tmp_path)]) == 0
    saved = json.loads((tmp_path / "negative-replay.json").read_text(encoding="utf-8"))
    assert all(set(c) == {verifier_bench.ERREUR} for p in saved["passes"] for c in p["counts"].values())
    assert "| 1 | off | negative," in capsys.readouterr().out
    assert set(saved["llm"]) == {"provider", "model", "temperature"}

    for wrong in (["--draws", "2"], ["--llm", "auto", "--simulate"], ["--llm", "auto", "--draws", "0"]):
        with pytest.raises(SystemExit):
            nc.main(["--gold-root", str(mini_gold), *wrong])
    monkeypatch.setenv("STIX_VERIFY_MIN_RELS", "5")
    with pytest.raises(SystemExit, match="STIX_VERIFY_MIN_RELS"):
        nc.main(["--gold-root", str(mini_gold), "--llm", "auto"])
