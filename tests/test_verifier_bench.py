"""Tests of evaluation/verifier_bench.py — the anti-hallucination barrier bench
(issue #960).  No LLM, no DB: a synthetic mini-gold of 3 reports in tmp_path, and
an llm_fn stub that raises if the bench ever calls it in --llm off."""
import json
from types import SimpleNamespace

import pytest

from evaluation import inhouse
from evaluation import verifier_bench as vb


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
    """Three reports whose texts name only their own entities, so any
    cross-report name is a name absent from the text."""
    root = tmp_path / "inhouse"
    _doc(root, "doc-a",
         "APT29 deployed SUNBURST against targets. CERT recommends patching.",
         [{"type": "threat_actor", "value": "APT29"}, {"type": "malware", "value": "SUNBURST"}],
         [{"source": "APT29", "type": "uses", "target": "SUNBURST",
           "quote": "APT29 deployed SUNBURST against targets."}],
         [{"kind": "relation", "triple": ["SUNBURST", "related-to", "APT29"],
           "quote": "no evidence links SUNBURST to APT29", "why": "negated"}])
    _doc(root, "doc-b",
         "XakNet operators deployed DynoWiper in Ukraine.",
         [{"type": "threat_actor", "value": "XakNet"}, {"type": "malware", "value": "DynoWiper"}],
         [{"source": "XakNet", "type": "uses", "target": "DynoWiper",
           "quote": "XakNet operators deployed DynoWiper in Ukraine."}],
         [{"kind": "technique", "id": "T1547",
           "quote": "XakNet and DynoWiper were both mentioned", "why": "negated"}])
    _doc(root, "doc-c",
         "ShinyHunters used MeshCentral, unlike Conti which was not involved.",
         [{"type": "threat_actor", "value": "ShinyHunters"}, {"type": "tool", "value": "MeshCentral"},
          {"type": "threat_actor", "value": "Conti"}],
         [{"source": "ShinyHunters", "type": "uses", "target": "MeshCentral",
           "quote": "ShinyHunters used MeshCentral, unlike Conti which was not involved."}],
         [])
    return root


def _bench(mini_gold, tmp_path, **kw):
    kw.setdefault("llm_mode", "off")
    kw.setdefault("runs_root", tmp_path / "no-runs")
    kw.setdefault("today", "2026-12-11")
    return vb.run_bench(gold_root=mini_gold, **kw)


def _stub_llm():
    def _raise(system, user):
        raise AssertionError("llm_fn appelé alors que --llm off")
    return _raise


def test_3b_rejete_les_mutations_dont_un_nom_est_absent_du_texte(mini_gold, tmp_path):
    from pipeline.stage3b_validate import _name_in_text

    report = _bench(mini_gold, tmp_path, llm_fn=_stub_llm())
    docs = {d.doc_id: d for d in inhouse.load(mini_gold)}
    textes = {i: vb._texte_doc(d) for i, d in docs.items()}
    absents = 0
    for it in report["items"]:
        texte = textes[it["doc_id"]]
        dans_texte = (_name_in_text(it["source"], texte) and _name_in_text(it["target"], texte))
        if not dans_texte:
            absents += 1
            assert it["verdicts"]["3b"] == vb.REJETE, it
        else:
            assert it["verdicts"]["3b"] == vb.RETENU, it
    assert absents > 0, "le mini-gold doit produire des mutations au nom absent du texte"
    # Les relations vraies du gold sont citées telles quelles dans le texte.
    for it in report["items"]:
        if it["vrai"]:
            assert it["verdicts"]["3b"] == vb.RETENU, it


def test_chaque_categorie_de_mutation_est_generee_et_comptee(mini_gold, tmp_path):
    report = _bench(mini_gold, tmp_path, llm_fn=_stub_llm())
    for cat in vb.CATEGORIES_MUTATIONS:
        c = report["par_categorie"][cat]
        assert c["total"] >= 1, cat
        assert c["fausse"] == c["total"] and c["vrai"] == 0, cat
    assert report["gold"]["relations_vraies"] == 3
    assert report["gold"]["mutations"] == report["gold"]["items"] - 3
    assert report["gold"]["negatives"] == 2
    # Les règles sont déterministes : même gold, mêmes items.
    docs = inhouse.load(mini_gold)
    assert vb.build_items(docs) == vb.build_items(docs)
    cats_vues = {i["categorie"] for i in report["items"] if not i["vrai"]}
    assert cats_vues == set(vb.CATEGORIES_MUTATIONS)


def test_gold_vide_ou_absent_quitte_non_zero_avec_message(tmp_path, capsys, monkeypatch):
    vide = tmp_path / "vide"
    vide.mkdir()
    with pytest.raises(vb.BenchError, match="pas de gold"):
        vb.run_bench(gold_root=vide, llm_mode="off", runs_root=tmp_path / "no-runs")
    # La commande traduit ça en exit non-zéro + message explicite (pas de F1 0).
    from evaluation import __main__ as ev_main
    monkeypatch.setattr(inhouse, "ROOT", vide)
    args = SimpleNamespace(llm="off", gold="inhouse", limit=None, out=None)
    with pytest.raises(SystemExit) as exc:
        ev_main.cmd_verifier_bench(args)
    assert exc.value.code != 0
    assert "pas de gold" in capsys.readouterr().err


def test_nom_de_run_et_chemin_de_sortie_sanitises(tmp_path, mini_gold):
    assert vb.sanitize_run_name("verifier-bench-2026-12-11") == "verifier-bench-2026-12-11"
    for mauvais in ("../x", "..", "a/b", "a b", "../x.md", ""):
        with pytest.raises(vb.BenchError):
            vb.sanitize_run_name(mauvais)
    assert str(vb.safe_out_path("docs/eval/verifier-bench-2026-12-11.md")) == \
        "docs/eval/verifier-bench-2026-12-11.md"
    for mauvais in ("../x.md", "docs/../x.md", "a b.md", "x/y/../z.md"):
        with pytest.raises(vb.BenchError, match="traversal|refusé"):
            vb.safe_out_path(mauvais)
    with pytest.raises(vb.BenchError, match="nom de run"):
        _bench(mini_gold, tmp_path, run_name="../x")
    with pytest.raises(vb.BenchError, match="refusé"):
        _bench(mini_gold, tmp_path, out_path="../x.md")


def test_llm_off_3d_3e_non_mesurees_et_llm_fn_jamais_appele(mini_gold, tmp_path):
    report = _bench(mini_gold, tmp_path, llm_fn=_stub_llm())
    assert report["llm"] == {"mode": "off", "appels": 0}
    for it in report["items"]:
        assert it["verdicts"]["3d"] == vb.NON_MESUREE
        assert it["verdicts"]["3e"] == vb.NON_MESUREE
    assert report["barrieres"]["3d"] == {"state": vb.NON_MESUREE}
    assert report["barrieres"]["3e"] == {"state": vb.NON_MESUREE}
    assert "counts" not in report["barrieres"]["3d"]
    assert report["matrice"]["3d"] is None and report["matrice"]["3e"] is None
    # 3b est mesurée, elle, avec un vrai score.
    assert report["barrieres"]["3b"]["state"] == vb.MESUREE
    assert set(report["barrieres"]["3b"]["counts"]) == {"tp", "fp", "fn", "precision", "recall", "f1"}


def test_schema_json_de_sortie_stable(mini_gold, tmp_path):
    out = tmp_path / "rapport.md"
    report = _bench(mini_gold, tmp_path, out_path=out, llm_fn=_stub_llm())
    assert set(report) == {"format", "run", "date", "gold", "llm", "barrieres",
                          "par_categorie", "matrice", "items", "re_baseline"}
    assert report["format"] == vb.FORMAT
    assert set(report["gold"]) == {"source", "root", "documents", "items",
                                  "relations_vraies", "mutations", "negatives"}
    assert set(report["llm"]) == {"mode", "appels"}
    assert set(report["barrieres"]) == set(vb.BARRIERES)
    for b in vb.BARRIERES:
        e = report["barrieres"][b]
        if e["state"] == vb.MESUREE:
            assert set(e) == {"state", "counts", "erreurs", "appels", "secondes"}
            assert set(e["counts"]) == {"tp", "fp", "fn", "precision", "recall", "f1"}
        else:
            assert set(e) == {"state"}
    assert set(report["par_categorie"]) == set(vb.CATEGORIES)
    for c in report["par_categorie"].values():
        assert set(c) == {"total", "vrai", "fausse"}
    assert set(report["matrice"]) == set(vb.BARRIERES)
    assert report["matrice"]["3b"] is not None
    for cat in vb.CATEGORIES:
        assert set(report["matrice"]["3b"][cat]) == {"retenu", "non_retenu", "erreur"}
    for it in report["items"]:
        assert set(it) == {"doc_id", "source", "type", "target", "categorie", "vrai", "base", "verdicts"}
        assert set(it["verdicts"]) == set(vb.BARRIERES)
    assert set(report["re_baseline"]) == {"state", "raison"}
    # Le JSON écrit à côté a exactement ce schéma, et le Markdown existe.
    on_disk = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    assert on_disk == report
    md = out.read_text(encoding="utf-8")
    assert md.startswith("# Banc de mesure des barrières anti-hallucination")
    assert "non mesurée" in md  # 3d/3e en --llm off : état affiché, pas un score


def test_re_baseline_mesuree_depuis_le_dernier_run_enregistre(mini_gold, tmp_path):
    runs = tmp_path / "runs"
    run = runs / "r1" / "docs"
    run.mkdir(parents=True)
    (runs / "r1" / "run.json").write_text("{}", encoding="utf-8")
    (run / "doc-a.json").write_text(json.dumps({
        "doc_id": "doc-a",
        "relations": [{"source": "APT29", "type": "uses", "target": "SUNBURST"}],
    }), encoding="utf-8")
    report = _bench(mini_gold, tmp_path, runs_root=runs, llm_fn=_stub_llm())
    rb = report["re_baseline"]
    assert rb["state"] == vb.MESUREE
    assert rb["run"] == "r1" and rb["documents"] == 1
    assert rb["documents_missing"] == ["doc-b", "doc-c"]
    assert set(rb["relations"]) == {"tp", "fp", "fn", "precision", "recall", "f1"}
    assert rb["relations"]["f1"] == 1.0  # la seule relation gold scorée est prédite
    # Sans aucun run enregistré : état "non mesuré", aucun chiffre.
    report2 = _bench(mini_gold, tmp_path, runs_root=tmp_path / "no-runs", llm_fn=_stub_llm())
    assert report2["re_baseline"]["state"] == vb.NON_MESURE
    assert "raison" in report2["re_baseline"]



def test_verdicts_sont_indexes_par_document_pas_par_triplet_seul(tmp_path):
    """Regression (revue #960) : le meme triplet dans deux rapports ne partage pas
    son verdict — un nom present dans un seul des deux textes."""
    root = tmp_path / "inhouse"
    _doc(root, "doc-x",
         "Conti used Ryuk in 2021.",
         [{"type": "threat_actor", "value": "Conti"}, {"type": "malware", "value": "Ryuk"}],
         [{"source": "Conti", "type": "uses", "target": "Ryuk", "quote": "Conti used Ryuk in 2021."}],
         [])
    _doc(root, "doc-y",
         "Another group was seen. The names are absent from this text.",
         [{"type": "threat_actor", "value": "Conti"}, {"type": "malware", "value": "Ryuk"}],
         [{"source": "Conti", "type": "uses", "target": "Ryuk", "quote": "Conti used Ryuk"}],
         [])
    report = _bench(root, tmp_path, llm_fn=_stub_llm())
    v3b = {(it["doc_id"], it["source"], it["type"], it["target"]): it["verdicts"]["3b"]
           for it in report["items"]}
    assert v3b[("doc-x", "Conti", "uses", "Ryuk")] == vb.RETENU
    assert v3b[("doc-y", "Conti", "uses", "Ryuk")] == vb.REJETE


def test_3b_finds_a_defanged_address_as_the_product_does():
    text = "Oldrat calls evil[.]com and notevil[.]com."
    assert vb.nom_dans_texte("evil.com", text) and vb.nom_dans_texte("Oldrat", text)
    assert not vb.nom_dans_texte("vil.com", text) and not vb.nom_dans_texte("", text)
