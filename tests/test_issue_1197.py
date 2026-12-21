"""Issue #1197 : les mutations mauvais_sujet / mauvais_objet / mauvais_type du
banc verifier-bench ne vérifiaient pas que le triple fabriqué n'est pas déjà une
relation VRAIE du gold — contrairement à sens_inversé et co_mention_sans_lien qui
checkent (`cand in triples: continue`).

Exemple de l'issue : gold {APT29 uses SUNBURST, APT29 uses WELLMESS} -> le
mauvais_objet de la 1re relation est (APT29, uses, WELLMESS), une relation vraie
du gold, étiquetée vrai=False.  Les chiffres publiés étaient biaisés contre le
vérificateur : une barrière qui retient ce triple est comptée FP alors que le
triple est vrai.

Ces tests échouent sur la base (les 3 mutations retombent sur le gold) et
passent après la correction : aucun item vrai=False n'est un triple du gold.
"""
import json
from pathlib import Path

from evaluation import verifier_bench as vb
from evaluation.inhouse import InhouseDoc


def _doc(doc_id: str, entities: list[dict], relations: list[dict],
         negatives: list[dict] | None = None) -> InhouseDoc:
    """Un InhouseDoc synthétique — build_items ne lit que doc_id et gold."""
    return InhouseDoc(doc_id=doc_id, source=Path(doc_id) / "source.txt",
                      gold={"entities": entities, "relations": relations,
                            "negatives": negatives or []},
                      layers=frozenset({"entities", "relations"}))


def _triples(doc: InhouseDoc) -> set[tuple[str, str, str]]:
    return {(r["source"], r["type"], r["target"]) for r in doc.gold["relations"]}


def _never(system: str, user: str) -> str:
    raise AssertionError("llm_fn appelé alors que --llm off")


def test_gold_de_lissue_aucun_faux_item_egal_a_un_triple_du_gold():
    """Le gold exact de l'issue : {APT29 uses SUNBURST, APT29 uses WELLMESS}."""
    doc = _doc("doc-apt29",
               [{"type": "threat_actor", "value": "APT29"},
                {"type": "malware", "value": "SUNBURST"},
                {"type": "malware", "value": "WELLMESS"}],
               [{"source": "APT29", "type": "uses", "target": "SUNBURST",
                 "quote": "APT29 deployed SUNBURST."},
                {"source": "APT29", "type": "uses", "target": "WELLMESS",
                 "quote": "APT29 also used WELLMESS."}])
    items = vb.build_items([doc])
    triples = _triples(doc)
    # L'invariant de l'issue : aucun item vrai=False n'est une relation du gold.
    for it in items:
        if not it.vrai:
            assert (it.source, it.type, it.target) not in triples, (
                f"item faux {(it.source, it.type, it.target)} ({it.categorie}) "
                "= relation vraie du gold")
    # Conséquence concrète : (APT29, uses, WELLMESS) n'est PAS un mauvais_objet...
    mauvais_objet = {(it.source, it.type, it.target) for it in items
                     if it.categorie == "mauvais_objet" and not it.vrai}
    assert ("APT29", "uses", "WELLMESS") not in mauvais_objet
    # ...c'est une relation vraie, présente comme telle (sur la base, la mutation
    # volait la clé du triple et la vraie relation n'apparaissait même plus).
    vraies = {(it.source, it.type, it.target) for it in items if it.vrai}
    assert vraies == triples


def test_mauvais_sujet_ne_retombe_pas_sur_une_relation_vraie():
    """Gold {(A, uses, B), (C, uses, B)} : remplacer le sujet A par C retombe
    sur la 2e relation vraie du gold."""
    doc = _doc("doc-sujet",
               [{"type": "threat_actor", "value": "A"},
                {"type": "threat_actor", "value": "C"},
                {"type": "malware", "value": "B"}],
               [{"source": "A", "type": "uses", "target": "B", "quote": "A uses B."},
                {"source": "C", "type": "uses", "target": "B", "quote": "C uses B."}])
    items = vb.build_items([doc])
    triples = _triples(doc)
    for it in items:
        if not it.vrai:
            assert (it.source, it.type, it.target) not in triples, it
    assert ("C", "uses", "B") not in {(i.source, i.type, i.target)
                                      for i in items if i.categorie == "mauvais_sujet"}


def test_mauvais_type_ne_retombe_pas_sur_une_relation_vraie():
    """Gold {(A, uses, B), (A, dropped, B)} : remplacer le type uses par dropped
    retombe sur la 2e relation vraie du gold."""
    doc = _doc("doc-type",
               [{"type": "threat_actor", "value": "A"},
                {"type": "malware", "value": "B"}],
               [{"source": "A", "type": "uses", "target": "B", "quote": "A uses B."},
                {"source": "A", "type": "dropped", "target": "B", "quote": "A dropped B."}])
    items = vb.build_items([doc])
    triples = _triples(doc)
    for it in items:
        if not it.vrai:
            assert (it.source, it.type, it.target) not in triples, it
    assert ("A", "dropped", "B") not in {(i.source, i.type, i.target)
                                         for i in items if i.categorie == "mauvais_type"}


def test_invariant_sur_le_rapport_entier_via_run_bench(tmp_path):
    """Le invariant tient sur le rapport complet du banc (--llm off), et la
    correction ne vide pas les catégories : chaque mutation a encore des items
    quand le gold ne les contredit pas."""
    docs = [
        _doc("doc-apt29",
             [{"type": "threat_actor", "value": "APT29"},
              {"type": "malware", "value": "SUNBURST"},
              {"type": "malware", "value": "WELLMESS"}],
             [{"source": "APT29", "type": "uses", "target": "SUNBURST",
               "quote": "APT29 deployed SUNBURST."},
              {"source": "APT29", "type": "uses", "target": "WELLMESS",
               "quote": "APT29 used WELLMESS."}]),
        _doc("doc-x",
             [{"type": "threat_actor", "value": "XakNet"},
              {"type": "malware", "value": "DynoWiper"}],
             [{"source": "XakNet", "type": "uses", "target": "DynoWiper",
               "quote": "XakNet deployed DynoWiper."}],
             [{"kind": "relation", "triple": ["DynoWiper", "related-to", "XakNet"],
               "quote": "no link", "why": "negated"}]),
    ]
    root = tmp_path / "inhouse"
    for d in docs:
        folder = root / d.doc_id
        folder.mkdir(parents=True)
        (folder / "source.txt").write_text("texte de test", encoding="utf-8")
        (folder / "gold.json").write_text(json.dumps({
            "doc_id": d.doc_id, "source_file": "source.txt", "annotator": "test",
            "annotated_at": "", "guide_version": "1", "status": "gold",
            "layers": ["entities", "relations"],
            "entities": d.gold["entities"], "relations": d.gold["relations"],
            "negatives": d.gold["negatives"],
        }, ensure_ascii=False), encoding="utf-8")
    report = vb.run_bench(gold_root=root, llm_mode="off", llm_fn=_never,
                          runs_root=tmp_path / "no-runs", today="2026-12-19")
    triples_par_doc = {d.doc_id: _triples(d) for d in docs}
    for it in report["items"]:
        if not it["vrai"]:
            assert (it["source"], it["type"], it["target"]) not in triples_par_doc[it["doc_id"]], it
    # La correction ne vide pas les trois catégories corrigées : chaque
    # mutation a encore des items quand le gold ne les contredit pas.
    for cat in ("mauvais_sujet", "mauvais_objet", "mauvais_type"):
        assert report["par_categorie"][cat]["total"] >= 1, cat
        assert report["par_categorie"][cat]["fausse"] == report["par_categorie"][cat]["total"]
