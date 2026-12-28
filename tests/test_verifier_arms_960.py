"""The checks of a relationship alone and together, on the same candidates (#960)."""
import json

import pytest

from evaluation import verifier_arms_960 as arms
from evaluation import verifier_bench as vb

TEXTS = {"doc-a": "Alder Wolf used Oldrat. Birch Fox was seen elsewhere.", "doc-b": "Birch Fox used Newrat."}


def _gold(root, doc_id, group, tool, others=()):
    folder = root / doc_id
    folder.mkdir(parents=True)
    (folder / "source.txt").write_text(TEXTS[doc_id], encoding="utf-8")
    entities = [("threat_actor", group), ("malware", tool), *others]
    (folder / "gold.json").write_text(json.dumps({
        "doc_id": doc_id, "status": "gold", "layers": ["entities", "relations"],
        "entities": [{"type": t, "value": v, "aliases": []} for t, v in entities],
        "relations": [{"source": group, "type": "uses", "target": tool, "quote": f"{group} used {tool}."}]}),
        encoding="utf-8")


@pytest.fixture
def gold(tmp_path):
    root = tmp_path / "inhouse"
    _gold(root, "doc-a", "Alder Wolf", "Oldrat", [("threat_actor", "Birch Fox")])
    _gold(root, "doc-b", "Birch Fox", "Newrat")
    return root


def _reading(number, document, triple, *verdicts, arbitration=None):
    return {"id": f"R{number}", "document": document, "triple": triple, "in_gold": False, "automatic": "x", "kind": "x",
            "readers": [{"verdict": v, "cause": None} for v in verdicts], "arbitration": arbitration}


def _readings():
    return {"run": "r", "relations": [
        _reading(1, "doc-a", ["Alder Wolf", "uses", "Oldrat"], "right", "right"),
        _reading(2, "doc-a", ["Birch Fox", "uses", "Oldrat"], "wrong", "wrong"),
        _reading(3, "doc-b", ["Birch Fox", "uses", "Newrat"], "right", "right"),
        _reading(4, "doc-b", ["Newrat", "uses", "Birch Fox"], "wrong", "right",
                 arbitration={"verdict": "undecidable", "cause": None})]}


def _model(second="[]"):
    """Stage 3d keeps what the text says word for word; the second extraction answers `second`."""
    def call(system, user):
        if "List every relationship" in user:
            return second
        claims = [line for line in user.splitlines() if line[:1].isdigit() and '"' in line]
        rows = []
        for n, claim in enumerate(claims, start=1):
            source, target = claim.split('"')[1], claim.split('"')[3]
            quote = f"{source} used {target}."
            told = any(quote in t for t in TEXTS.values())
            rows.append({"n": n, "verified": told, "quote": quote if told else None})
        return json.dumps(rows)
    return call


def _report(gold, llm, **kw):
    return vb.run_bench(gold_root=gold, llm_mode="auto", llm_fn=llm, run_name="t", lectures=_readings(), **kw)


@pytest.mark.parametrize("verdicts, expected", [
    ({"3b": vb.RETENU, "3d": vb.RETENU, "3e": vb.CORROBORE}, arms.KEPT),
    ({"3b": vb.RETENU, "3d": vb.INDETERMINE, "3e": vb.CORROBORE}, arms.REVIEW),
    ({"3b": vb.REJETE, "3d": vb.INDETERMINE, "3e": vb.ERREUR}, arms.REFUSED),
    ({"3b": vb.RETENU, "3d": vb.INDETERMINE, "3e": vb.ERREUR}, arms.ERROR)])
def test_the_checks_in_a_row(verdicts, expected):
    assert arms.decision(verdicts, vb.BARRIERES) == expected
    assert arms.decision(verdicts, ()) == arms.KEPT


def test_a_claim_the_answer_skipped_was_not_judged(gold):
    def model(system, user):
        if "List every relationship" in user:
            return "[]"
        return json.dumps([{"n": 1, "verified": True, "quote": "Alder Wolf used Oldrat."}])
    verdicts = {(i["doc_id"], i["source"]): i["verdicts"]["3d"] for i in _report(gold, model)["items"]}
    assert verdicts["doc-a", "Alder Wolf"] == vb.RETENU
    assert verdicts["doc-a", "Birch Fox"] == vb.ERREUR


def test_the_second_extraction_is_given_the_types(gold):
    asked = []
    _report(gold, lambda system, user: asked.append(user) or _model()(system, user))
    second = [u for u in asked if "List every relationship" in u]
    assert second and all("variant-of" in u and "{types}" not in u for u in second)


def test_the_read_relationships_replace_the_made_up_ones(gold):
    report = _report(gold, _model())
    assert [(i["source"], i["vrai"]) for i in report["items"]] == [
        ("Alder Wolf", True), ("Birch Fox", False), ("Birch Fox", True)]              # the undecidable one is left out
    assert set(report["par_categorie"]) == set(vb.CATEGORIES_LECTURES)
    assert "lue_fausse" in vb.markdown(report)


def test_a_reading_of_an_unknown_report_is_refused(gold):
    data = _readings()
    data["relations"][0]["document"] = "doc-z"
    with pytest.raises(vb.BenchError, match="doc-z"):
        vb.run_bench(gold_root=gold, llm_mode="off", lectures=data)


def test_the_arms_are_read_on_the_same_candidates(gold):
    second = '[{"source": "Alder Wolf", "type": "uses", "target": "Oldrat"}]'
    result = arms.compare(_report(gold, _model(second)))
    assert (result["judged"], result["right"], result["events"], result["in_error"]) == (3, 2, 2, 0)
    got = {a: (r["precision"], r["recall"]) for a, r in result["arms"].items()}
    assert got == {"none": (0.6667, 1.0), "3b": (0.6667, 1.0), "3d": (1.0, 1.0), "3e": (1.0, 0.5),
                   "3b+3d": (1.0, 1.0), "3b+3d+3e": (1.0, 0.5)}
    assert result["arms"]["3b"]["difference"] is None
    f1 = result["arms"]["3d"]["difference"]["f1"]
    assert f1["observed"] == 0.2 and f1["ci95"][0] <= 0.2 <= f1["ci95"][1]
    assert result["cost"]["3d"]["appels"] == 2 and result["cost"]["3b"]["appels"] == 0
    page = arms.markdown(result)
    assert "| 3b+3d | 1.000 | 1.000 | 1.000 |" in page and "| lue_fausse | 1 |" in page


@pytest.mark.parametrize("answer", ["", "sorry", '[{"source": "Alder Wolf", "ty', '[{"foo": 1}]', "Refused [1]."])
def test_no_answer_is_an_error_and_not_a_refusal(gold, answer):
    report = _report(gold, _model(answer))
    assert {i["verdicts"]["3e"] for i in report["items"]} == {vb.ERREUR}
    assert report["barrieres"]["3e"]["erreurs"] == 3 and report["barrieres"]["3e"]["counts"]["fn"] == 0
    assert sum(c["erreur"] for c in report["matrice"]["3e"].values()) == 3
    with pytest.raises(SystemExit, match="no candidate"):
        arms.compare(report)


def test_a_footnote_before_the_answer_is_not_the_answer(gold):
    answer = 'As stated in [1]:\n[{"source": "Alder Wolf", "type": "uses", "target": "Oldrat"}]'
    assert [i["verdicts"]["3e"] for i in _report(gold, _model(answer))["items"]][0] == vb.CORROBORE


def test_the_question_reaches_the_model_after_a_long_report(gold, monkeypatch):
    from pipeline import stage3_llm
    monkeypatch.setattr(stage3_llm, "_MAX_PROMPT_LENGTH", 2_000)
    sent = []
    monkeypatch.setattr(stage3_llm, "_dispatch_llm", lambda prov, system, user, *a, **k: sent.append(user) or "[]")
    source = gold / "doc-a" / "source.txt"
    source.write_text(source.read_text(encoding="utf-8") + "\n" + "A quiet day. " * 1_000, encoding="utf-8")
    vb.run_bench(gold_root=gold, llm_mode="auto", llm_fn=vb.modele_document(), limit=1)
    assert len(sent) == 2 and "Return ONLY a JSON array" in sent[1]
    assert '"Alder Wolf" uses "Oldrat"' in sent[0]


def test_a_part_of_the_reports_takes_their_readings_only(gold):
    report = vb.run_bench(gold_root=gold, llm_mode="off", limit=1, lectures=_readings())
    assert {i["doc_id"] for i in report["items"]} == {"doc-a"} and len(report["items"]) == 2


def test_a_report_of_the_former_format_is_refused():
    with pytest.raises(SystemExit, match="verifier-bench/1"):
        arms.compare({"format": "verifier-bench/1", "items": []})


def test_a_failed_call_of_the_check_is_an_error_and_a_quote_not_in_the_text_a_review(gold):
    failed = _report(gold, lambda s, u: "[]" if "List every relationship" in u else "")
    assert {i["verdicts"]["3d"] for i in failed["items"]} == {vb.ERREUR}
    rows = [{"n": n, "verified": True, "quote": "These words are in no report."} for n in (1, 2)]
    invented = _report(gold, lambda s, u: "[]" if "List every relationship" in u else json.dumps(rows))
    assert {i["verdicts"]["3d"] for i in invented["items"]} == {vb.INDETERMINE}


def test_without_a_model_only_the_free_check_is_compared(gold, tmp_path, capsys):
    out = tmp_path / "bench.md"
    readings = tmp_path / "readings.json"
    readings.write_text(json.dumps(_readings()), encoding="utf-8")
    report = vb.run_bench(gold_root=gold, llm_mode="off", out_path=None, lectures=_readings())
    out.with_suffix(".json").write_text(json.dumps(report), encoding="utf-8")
    assert arms.main(["table", str(out.with_suffix(".json")), "--json", str(tmp_path / "arms.json")]) == 0
    assert set(json.loads((tmp_path / "arms.json").read_text(encoding="utf-8"))["arms"]) == {"none", "3b"}
    assert "| 3b | 0.667 |" in capsys.readouterr().out
    assert arms.main(["run", "--gold", str(tmp_path / "nothing"), "--out", "x.md"]) == 2


def test_a_link_that_names_an_end_by_its_identifier_is_left_out(gold):
    readings = _readings()
    readings["relations"].append(_reading(5, "doc-a", ["indicator--aabe0e6d-86e9-5731-849e-41886a39dae5", "indicates",
                                                       "Oldrat"], "right", "right"))
    report = vb.run_bench(gold_root=gold, llm_mode="auto", llm_fn=_model(), run_name="t", lectures=readings)
    result = arms.compare(report)
    assert (result["candidates"], result["judged"], result["by_identifier"], result["in_error"]) == (4, 3, 1, 0)
    assert "1 left out: an end is a STIX identifier" in arms.markdown(result)
