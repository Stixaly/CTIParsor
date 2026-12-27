"""Issue #936: campaign F1 0 and low malware/actor precision, diagnosed per stage.

The diagnostic itself is `evaluation/campaign_fp_936.py` (a standalone module,
like `evaluation/ioc_fp_958.py` for #958); the published tables are
`docs/eval/campaign-fp-936.md`.  These tests cover the pure functions on
synthetic predictions, so they run without the in-house runs under `data/`:

- `campaign_rows` — for each gold campaign, the stage where it disappears:
  never proposed, extracted under another type, proposed as a campaign by the
  LLM then dropped by ADR-0092 (`outranked_type`), lost at the mapping, or
  shipped in the bundle;
- `fp_entity_rows` / `aggregate_by_source` — the malware/threat-actor false
  positives of the exported bundle, attributed to the source that produced
  them (gazetteer, CyNER, GLiNER, LLM, alias merge of Stage 4b, ...);
- `sweep_cyner_threshold` — the measured correction on the dominant FP source,
  under a recall floor fixed in advance;
- `simulate_campaign_rule` / `campaign_context_names` — the measured campaign
  correction: a name the report marks as a campaign (a "campaign"/"operation"
  wording near the mention) is re-typed campaign, and the LLM's
  `campaign_name` survives ADR-0092.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from evaluation.campaign_fp_936 import (
    CAUSE_AUTRE_TYPE,
    CAUSE_BUNDLE,
    CAUSE_JAMAIS,
    CAUSE_MAPPING,
    CAUSE_OUTRANKED,
    _load_run,
    aggregate_by_source,
    campaign_context_names,
    campaign_rows,
    fp_entity_rows,
    simulate_campaign_rule,
    simulate_unconfirmed_spacy,
    sweep_cyner_threshold,
)

_WT = Path(__file__).resolve().parent.parent


def _gold(entities) -> dict:
    return {"doc_id": "d1", "layers": ["entities"], "entities": entities}


def _pred(entities) -> dict:
    return {"doc_id": "d1", "entities": entities}


CAMP = {"type": "campaign", "value": "KongTuke", "aliases": ["KongTuke ClickFix"]}


def test_campaign_autre_type_cyner():
    pred = _pred([{"type": "malware", "value": "KongTuke", "source": "cyner", "confidence": 0.9}])
    rows = campaign_rows("d1", pred, _gold([CAMP]))
    assert len(rows) == 1
    r = rows[0]
    assert r["cause"] == CAUSE_AUTRE_TYPE
    assert r["last_stage"] == "2d"  # CyNER proposed it, typed malware
    assert r["source"] == "cyner"
    assert "malware" in r["detail"]


def test_campaign_matched_by_alias():
    pred = _pred([{"type": "malware", "value": "KongTuke ClickFix", "source": "cyner", "confidence": 0.8}])
    rows = campaign_rows("d1", pred, _gold([CAMP]))
    assert rows[0]["cause"] == CAUSE_AUTRE_TYPE
    assert "KongTuke ClickFix" in rows[0]["detail"]


def test_campaign_outranked_adr0092():
    # The LLM's campaign_name, with the same name typed malware by CyNER:
    # ADR-0092 ranks a campaign last, the drop happens before Stage 4.
    pred = _pred(
        [
            {"type": "malware", "value": "KongTuke", "source": "cyner", "confidence": 0.9},
            {"type": "threat_actor", "value": "KongTuke", "source": "cyner", "confidence": 0.7},
            {"type": "campaign", "value": "KongTuke", "source": "llm", "confidence": None},
        ]
    )
    rows = campaign_rows("d1", pred, _gold([CAMP]))
    assert rows[0]["cause"] == CAUSE_OUTRANKED
    assert rows[0]["last_stage"] == "3"
    assert "outranked_type" in rows[0]["detail"]
    assert "malware" in rows[0]["detail"]  # the kept type is named


def test_campaign_llm_alone_ships_in_bundle():
    pred = _pred([{"type": "campaign", "value": "KongTuke", "source": "llm", "confidence": None}])
    proj = {"entities": [{"type": "campaign", "forms": ["KongTuke"]}]}
    rows = campaign_rows("d1", pred, _gold([CAMP]), projection=proj)
    assert rows[0]["cause"] == CAUSE_BUNDLE


def test_campaign_llm_alone_lost_at_mapping():
    pred = _pred([{"type": "campaign", "value": "KongTuke", "source": "llm", "confidence": None}])
    rows = campaign_rows("d1", pred, _gold([CAMP]), projection={"entities": []})
    assert rows[0]["cause"] == CAUSE_MAPPING
    assert rows[0]["last_stage"] == "4"


def test_campaign_jamais_proposee():
    pred = _pred([{"type": "malware", "value": "SUNBURST", "source": "cyner", "confidence": 0.9}])
    rows = campaign_rows("d1", pred, _gold([CAMP]))
    assert rows[0]["cause"] == CAUSE_JAMAIS
    assert rows[0]["last_stage"] is None


def _fp_doc():
    gold = _gold(
        [
            {"type": "malware", "value": "SUNBURST", "aliases": ["Solorigate"]},
            {"type": "threat_actor", "value": "APT29", "aliases": []},
        ]
    )
    pred = _pred(
        [
            {"type": "malware", "value": "SUNBURST", "source": "cyner", "confidence": 0.95},
            {"type": "malware", "value": "GHOST", "source": "cyner", "confidence": 0.55},
            {"type": "threat_actor", "value": "APT29", "source": "gliner", "confidence": 0.9},
            {"type": "threat_actor", "value": "Fancy Bear", "source": "llm", "confidence": None},
        ]
    )
    proj = {
        "entities": [
            {"type": "malware", "forms": ["SUNBURST", "Solorigate"]},
            {"type": "malware", "forms": ["GHOST"]},
            {"type": "threat_actor", "forms": ["APT29"]},
            {"type": "threat_actor", "forms": ["Fancy Bear"]},
            {"type": "malware", "forms": ["BundleOnly"]},  # name only in the bundle (alias merge)
        ]
    }
    return gold, pred, proj


def test_fp_entity_rows_attribue_la_source():
    gold, pred, proj = _fp_doc()
    rows = fp_entity_rows("d1", pred, gold, proj)
    by_val = {r["valeur"]: r for r in rows}
    assert set(by_val) == {"GHOST", "Fancy Bear", "BundleOnly"}  # SUNBURST/APT29 are TP
    assert by_val["GHOST"]["source"] == "cyner"
    assert by_val["GHOST"]["étape"] == "2d"
    assert by_val["GHOST"]["confiance"] == 0.55
    assert by_val["Fancy Bear"]["source"] == "llm"
    assert by_val["BundleOnly"]["source"] == "alias_4b"
    assert by_val["BundleOnly"]["étape"] == "4b"


def test_aggregate_by_source():
    gold, pred, proj = _fp_doc()
    rows = fp_entity_rows("d1", pred, gold, proj)
    agg = aggregate_by_source(rows)
    assert agg["malware"] == {"cyner": 1, "alias_4b": 1}
    assert agg["threat_actor"] == {"llm": 1}


def test_sweep_cyner_threshold_respects_recall_floor():
    # 2 gold malware: one found by CyNER at 0.95 (TP), one found by the LLM
    # (TP regardless of the threshold); 3 CyNER FPs at 0.55/0.60/0.65.
    gold = _gold(
        [
            {"type": "malware", "value": "A", "aliases": []},
            {"type": "malware", "value": "B", "aliases": []},
        ]
    )
    pred = _pred(
        [
            {"type": "malware", "value": "A", "source": "cyner", "confidence": 0.95},
            {"type": "malware", "value": "B", "source": "llm", "confidence": None},
            {"type": "malware", "value": "FP1", "source": "cyner", "confidence": 0.55},
            {"type": "malware", "value": "FP2", "source": "cyner", "confidence": 0.60},
            {"type": "malware", "value": "FP3", "source": "cyner", "confidence": 0.65},
        ]
    )
    proj = {"entities": [{"type": "malware", "forms": [e["value"]]} for e in pred["entities"]]}
    res = sweep_cyner_threshold([{"pred": pred, "proj": proj, "gold": gold}], recall_floor=0.90)
    before = res["before"]["malware"]
    after = res["chosen"]["malware"]
    assert before["tp"] == 2 and before["fp"] == 3
    # The floor keeps both TPs (recall 1.0 >= 0.90) and drops the three FPs.
    assert after["recall"] >= 0.90
    assert after["fp"] == 0
    assert after["precision"] == 1.0
    assert res["chosen"]["threshold"] > 0.65


def test_sweep_cyner_threshold_never_breaks_the_floor():
    # The only TP is a CyNER hit at 0.50: any threshold above 0.50 loses it,
    # so the sweep must stay at (or below) a threshold that keeps recall >= floor.
    gold = _gold([{"type": "malware", "value": "A", "aliases": []}])
    pred = _pred(
        [
            {"type": "malware", "value": "A", "source": "cyner", "confidence": 0.50},
            {"type": "malware", "value": "FP1", "source": "cyner", "confidence": 0.90},
        ]
    )
    proj = {"entities": [{"type": "malware", "forms": [e["value"]]} for e in pred["entities"]]}
    res = sweep_cyner_threshold([{"pred": pred, "proj": proj, "gold": gold}], recall_floor=0.90)
    assert res["chosen"]["malware"]["recall"] >= 0.90
    assert res["chosen"]["malware"]["tp"] == 1


def test_campaign_context_names():
    text = (
        "Nebo is a lure. "
        + "filler sentence without any keyword. " * 12
        + "Operation KongTuke delivered DroneLink. The PhantomMail campaign used spear-phishing."
    )
    names = campaign_context_names(text, ["PhantomMail", "Nebo", "KongTuke", "DroneLink"])
    assert "phantommail" in names
    assert "kongtuke" in names  # "Operation KongTuke"
    assert "dronelink" in names  # same sentence as "Operation"
    assert "nebo" not in names


def test_simulate_campaign_rule_retypes_context_names():
    gold = _gold(
        [
            {"type": "campaign", "value": "PhantomMail", "aliases": []},
            {"type": "malware", "value": "SUNBURST", "aliases": []},
        ]
    )
    pred = _pred(
        [
            {"type": "malware", "value": "PhantomMail", "source": "cyner", "confidence": 0.9},
            {"type": "malware", "value": "SUNBURST", "source": "cyner", "confidence": 0.9},
            {"type": "campaign", "value": "PrincessClub", "source": "llm", "confidence": None},
        ]
    )
    proj = {
        "entities": [
            {"type": "malware", "forms": ["PhantomMail"]},
            {"type": "malware", "forms": ["SUNBURST"]},
            {"type": "campaign", "forms": ["PrincessClub"]},
        ]
    }
    doc = {"pred": pred, "proj": proj, "gold": gold, "context": {"phantommail"}}
    res = simulate_campaign_rule([doc])
    before, after = res["before"], res["after"]
    assert before["campaign"]["tp"] == 0 and before["campaign"]["fn"] == 1
    # The context rule retypes PhantomMail: campaign TP, malware FP removed.
    assert after["campaign"]["tp"] == 1 and after["campaign"]["fn"] == 0
    assert after["malware"]["fp"] == before["malware"]["fp"] - 1
    # SUNBURST is not in a campaign context: untouched.
    assert after["malware"]["tp"] == before["malware"]["tp"] == 1
    # The LLM's campaign_name survives ADR-0092 under the rule: PrincessClub
    # stays a campaign (it was a FP before and stays one — no new FP created).
    assert after["campaign"]["fp"] == before["campaign"]["fp"]


def test_simulate_unconfirmed_spacy_drops_only_uncorroborated_hits():
    gold = _gold(
        [
            {"type": "malware", "value": "SUNBURST", "aliases": []},
            {"type": "malware", "value": "GHOST", "aliases": []},
        ]
    )
    pred = _pred(
        [
            {"type": "malware", "value": "SUNBURST", "source": "cyner", "confidence": 0.9},
            {"type": "malware", "value": "GHOST", "source": "spacy", "confidence": 0.6},  # TP but spaCy-only
            {"type": "malware", "value": "JUNK", "source": "spacy", "confidence": 0.6},  # FP, spaCy-only
            {"type": "malware", "value": "CORRO", "source": "spacy", "confidence": 0.6},  # FP but cyner also lists it
            {"type": "malware", "value": "CORRO", "source": "cyner", "confidence": 0.8},
        ]
    )
    proj = {"entities": [{"type": "malware", "forms": [v]} for v in ("SUNBURST", "GHOST", "JUNK", "CORRO")]}
    doc = {"pred": pred, "proj": proj, "gold": gold}
    res = simulate_unconfirmed_spacy([doc])
    before, after = res["before"]["malware"], res["after"]["malware"]
    # before: SUNBURST and GHOST are TP, JUNK and CORRO are FP.
    assert (before["tp"], before["fp"]) == (2, 2)
    # JUNK (spaCy-only FP) is dropped; GHOST (spaCy-only TP) is dropped too;
    # CORRO stays (cyner corroborates), SUNBURST stays (cyner).
    assert (after["tp"], after["fp"]) == (1, 1)


# ── Bugs traqués (chasseur adversarial) ────────────────────────────────────


def test_load_run_refuse_un_run_hors_de_runs(tmp_path, monkeypatch):
    # `--run ..` passe le regex [A-Za-z0-9._-]+ mais résout hors de RUNS :
    # le run doit être refusé (resolve + is_relative_to, comme
    # evaluation/__main__.py::_bundle_projection), jamais lu hors de RUNS.
    from evaluation import campaign_fp_936 as m

    runs = tmp_path / "runs"
    (runs / "ok" / "docs").mkdir(parents=True)
    (runs / "ok" / "docs" / "d1.json").write_text('{"entities": []}', encoding="utf-8")
    outside = tmp_path / "docs"  # voisin de runs/, atteignable via ".."
    outside.mkdir()
    (outside / "secret.json").write_text(
        '{"entities": [{"type": "malware", "value": "X", "source": "cyner"}]}', encoding="utf-8"
    )
    monkeypatch.setattr(m, "RUNS", runs)
    for bad in ("..", "."):
        with pytest.raises(SystemExit):
            _load_run(bad)
    preds, _golds, _bundles, _projections = _load_run("ok")
    assert set(preds) == {"d1"}


def test_attribution_source_deterministe():
    # Une même entité FP doit être attribuée à la même source dans chaque
    # processus, quel que soit PYTHONHASHSEED (l'itération d'un set ne doit
    # pas fuiter dans le résultat).
    code = (
        "import sys; sys.path.insert(0, {root!r});"
        "from evaluation.campaign_fp_936 import fp_entity_rows;"
        "pred = {{'entities': ["
        "{{'type': 'malware', 'value': 'Zeta Nine', 'source': 'cyner', 'confidence': 0.9}},"
        "{{'type': 'malware', 'value': 'Zeta', 'source': 'spacy', 'confidence': 0.6}}]}};"
        "proj = {{'entities': [{{'type': 'malware', 'forms': ['Zeta Nine', 'Zeta']}}]}};"
        "print(fp_entity_rows('d1', pred, {{'entities': []}}, proj)[0]['source'])"
    ).format(root=str(_WT))
    seen = set()
    for seed in ("0", "42"):  # deux graines où l'ordre d'itération du set diffère
        env = dict(os.environ, PYTHONHASHSEED=seed, SKIP_HEAVY_MODELS="1")
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=str(_WT), check=False
        )
        assert out.returncode == 0, out.stderr[-500:]
        seen.add(out.stdout.strip().splitlines()[-1])
    assert seen == {"spacy"}  # forms triés : « zeta » (spacy) avant « zeta nine » (cyner)


def test_campaign_outranked_adr0092_exception_analyst():
    # ADR-0092 ne démote une campagne que si sa source n'est pas celle de
    # l'analyste (rang -1) : une campagne "analyst" n'est PAS outranked.
    pred = _pred(
        [
            {"type": "campaign", "value": "KongTuke", "source": "analyst", "confidence": None},
            {"type": "malware", "value": "KongTuke", "source": "cyner", "confidence": 0.9},
        ]
    )
    proj = {"entities": [{"type": "campaign", "forms": ["KongTuke"]}]}
    rows = campaign_rows("d1", pred, _gold([CAMP]), projection=proj)
    assert rows[0]["cause"] == CAUSE_BUNDLE


def test_sweep_plancher_irrealiste_ne_crash_pas():
    # Le rappel de base (0,5) est déjà sous le plancher : aucun seuil ne peut
    # le satisfaire, le balayage doit le rapporter au lieu de crasher sur max([]).
    gold = _gold(
        [
            {"type": "malware", "value": "A", "aliases": []},
            {"type": "malware", "value": "B", "aliases": []},
        ]
    )
    pred = _pred([{"type": "malware", "value": "A", "source": "cyner", "confidence": 0.9}])
    proj = {"entities": [{"type": "malware", "forms": ["A"]}]}
    res = sweep_cyner_threshold([{"pred": pred, "proj": proj, "gold": gold}], recall_floor=0.90)
    assert res["floor_met"] is False
    assert res["chosen"]["malware"]["recall"] == 0.5


def test_campaign_context_names_espaces_inhabituels():
    # Une mention coupée par un saut de ligne dans la source doit quand même
    # matcher sa forme normalisée (espaces collapsés, comme metrics.norm_forms).
    text = "the campaign Kong\nTuke struck\n\ntoday"
    assert campaign_context_names(text, ["Kong Tuke"]) == {"kong tuke"}


# ── AnnoCTR dev: the corrections chosen elsewhere, checked and not tuned again ───────────────


def _annoctr_doc(doc_id="d1"):
    from evaluation.annoctr import AnnoctrDoc, GoldEntity

    return AnnoctrDoc(doc_id, "dev", "v", "2021", "", frozenset({"cyber"}), entities={
        "a": GoldEntity("malware", "Emotet", {"Emotet", "Heodo"}),
        "b": GoldEntity("threat_actor", "TA542", {"TA542"})})


def _entity(etype, value, source, confidence):
    return {"type": etype, "value": value, "source": source, "confidence": confidence}


def _annoctr_pred():
    return {"entities": [
        _entity("malware", "Heodo", "cyner", 0.99),
        _entity("malware", "heodo", "gazetteer", 0.95),      # the same name: one object
        _entity("malware", "loader stage", "cyner", 0.5),
        _entity("malware", "Bellingcat", "spacy", 0.6),
        _entity("threat_actor", "TA542", "cyner", 0.7)]}


def test_the_chosen_corrections_are_measured_on_annoctr_as_they_are():
    from evaluation.campaign_fp_936 import CHOSEN_CYNER_THRESHOLD, annoctr_per_doc, check_on_annoctr

    result = check_on_annoctr(annoctr_per_doc([_annoctr_doc()], {"d1": _annoctr_pred()}))
    assert result["threshold"] == CHOSEN_CYNER_THRESHOLD == 0.763
    assert (result["before"]["malware"]["tp"], result["before"]["malware"]["fp"]) == (1, 2)
    assert result["cyner_threshold"]["malware"]["fp"] == 1          # "loader stage" goes
    assert result["cyner_threshold"]["threat_actor"]["fn"] == 1     # and so does a right actor
    assert result["unconfirmed_spacy"]["malware"]["fp"] == 1        # "Bellingcat" goes
    assert result["unconfirmed_spacy"]["malware"]["diff"]["recall"]["observed_diff"] == 0


@pytest.mark.parametrize("split, preds, said", [
    ("test", ["d1"], "only an AnnoCTR dev run"),
    ("dev", [], "without a result"),
    ("dev", ["d1", "other"], "outside AnnoCTR dev"),
])
def test_another_split_or_other_documents_are_refused(tmp_path, monkeypatch, split, preds, said):
    import json

    from evaluation import annoctr, campaign_fp_936

    docs = tmp_path / "run1" / "docs"
    docs.mkdir(parents=True)
    (tmp_path / "run1" / "run.json").write_text(json.dumps({"split": split}), encoding="utf-8")
    for name in preds:
        (docs / f"{name}.json").write_text(json.dumps(_annoctr_pred()), encoding="utf-8")
    monkeypatch.setattr(campaign_fp_936, "ANNOCTR_RUNS", tmp_path)
    monkeypatch.setattr(annoctr, "load", lambda splits: [_annoctr_doc()])
    with pytest.raises(SystemExit, match=said):
        campaign_fp_936.main(["--annoctr-run", "run1"])


def test_the_table_is_printed_and_written(tmp_path, monkeypatch, capsys):
    import json

    from evaluation import annoctr, campaign_fp_936

    docs = tmp_path / "run1" / "docs"
    docs.mkdir(parents=True)
    (tmp_path / "run1" / "run.json").write_text('{"split": "dev"}', encoding="utf-8")
    (docs / "d1.json").write_text(json.dumps(_annoctr_pred()), encoding="utf-8")
    monkeypatch.setattr(campaign_fp_936, "ANNOCTR_RUNS", tmp_path)
    monkeypatch.setattr(annoctr, "load", lambda splits: [_annoctr_doc()])
    out = tmp_path / "out.json"
    assert campaign_fp_936.main(["--annoctr-run", "run1", "--json", str(out)]) == 0
    assert "| cyner_threshold | malware |" in capsys.readouterr().out
    assert json.loads(out.read_text(encoding="utf-8"))["campaign"] == "not annotated in AnnoCTR"
