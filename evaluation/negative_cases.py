"""Reclassement des cas négatifs du gold in-house — issue #670. ANALYSE SEULE.

Ce module ne modifie aucun pipeline : il lit les `negatives` du gold
in-house, les reclassifie par **contexte** (le rôle de la phrase citée dans le
rapport) et, quand on lui donne un run enregistré
(`data/eval/inhouse-runs/<run>/`), par **producteur** (la barrière du pipeline
qui a mis l'élément litigieux dans le bundle).

Pourquoi un reclassement et pas un filtre par mots-clés : une phrase contenant
« not » ou « should » n'est pas automatiquement une fausse attribution.  Le
contexte est une lecture de la phrase citée, enregistrée ici comme une table
curatée (une donnée d'annotation, pas une regex du pipeline) ; à défaut
d'entrée, le `why` du gold fait le classement.

Contexte (vocabulaire fermé, CONTEXTS) :
  - `negation`               la phrase nie le comportement ("did not observe")
  - `negation_partielle`      la phrase affirme une partie et en nie une autre
                             ("uses the same technique as ..., but its source
                             code shares no similarities")
  - `recommandation`         conseil / CourseOfAction ("Monitor ...", "Scan
                             ...", "Organizations should prioritize ...")
  - `recommandation_avec_fait`  recommandation qui contient aussi un fait
                             ("... as potential APT44 activity")
  - `citation`               la phrase rapporte ce qu'un tiers a dit ou
                             attribué ("Mandiant had previously attributed ...")
  - `exemple_generique`       exemple générique, listing, autre cluster
                             ("Host CLI - ...", "Across these cases, ...")
  - `hypothese`               illustration hypothétique ("would gain access
                             via RMM tools such as ...")

Producteur (vocabulaire fermé, PRODUCERS), lu dans le run :
  - `stage3_llm`     relation du Stage 3 (LLM) passée par 3d et embarquée
  - `stage3f_llm`    technique choisie par le LLM (3f select / liste 3)
  - `stage4_regle`   relation construite par une règle épinglée de Stage 4
                     (`policy_rule` renseigné dans le run)
  - `association_ioc`  relation `indicates` d'une association IoC
  - `inconnu`        violation sans élément correspondant dans le run

Split (ADR-0060 : concevoir sur train, décider sur dev) : TRAIN_DOCS tient la
conception (taxonomie, vocabulaire, règle), DEV_DOCS la décision mesurée.
Les deux ensembles sont disjoints et couvrent les 8 rapports du gold.

`simulate()` mesure le protocole retenu au niveau du vérifieur, sans LLM réel :
les items du banc (relations vraies + `niee_par_le_texte` fabriqués par
`verifier_bench.build_items`) sont soumis à `verify_relationships` avec un
llm_fn scénarisé qui reproduit la panne historique (verified=true + la quote
de la phrase négative), avant (hold_non_statement=False, comportement actuel)
et après (True, règle #670).  Précision/rappel avec dénominateurs.

`replay()` soumet les mêmes cas négatifs et les relations vraies au vrai modèle
(`--llm auto`), option éteinte puis allumée, `--draws` fois.

CLI : `python -m evaluation.negative_cases [--gold-root DIR] [--runs-root DIR]
       [--run NAME] [--out DIR] [--simulate] [--llm auto [--draws N]]`
"""
from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from evaluation import inhouse

FORMAT = "negative-cases/1"

# ── Vocabulaires ─────────────────────────────────────────────────────────────

CONTEXTS: tuple[str, ...] = (
    "negation",
    "negation_partielle",
    "recommandation",
    "recommandation_avec_fait",
    "citation",
    "exemple_generique",
    "hypothese",
)

PRODUCERS: tuple[str, ...] = (
    "stage3_llm",
    "stage3f_llm",
    "stage4_regle",
    "association_ioc",
    "inconnu",
)

# Le contexte du vérifieur (champ `context` de la réponse 3d, issue #670) que
# chaque contexte du gold simule.
CONTEXT_TO_VERIFIER: dict[str, str] = {
    "negation": "denied",
    "negation_partielle": "partial_negation",
    "recommandation": "recommendation",
    "recommandation_avec_fait": "recommendation_with_fact",
    "citation": "citation",
    "exemple_generique": "example",
    "hypothese": "example",
}

# ── Split train / dev (ADR-0060) ──────────────────────────────────────────────

TRAIN_DOCS: frozenset[str] = frozenset({
    "apt44-mandiant-2024", "cert-polska-energy-2025", "cert-ua",
    "industroyer2-eset-2022", "intelsq1-day0-html", "shinyhunters-gcb-2026",
})
DEV_DOCS: frozenset[str] = frozenset({
    "greyvibe-withsecure-2026", "greyvibe-withsecure-web",
})


def split_of(doc_id: str) -> str:
    if doc_id in TRAIN_DOCS:
        return "train"
    if doc_id in DEV_DOCS:
        return "dev"
    return "hors_split"


# ── Table curatée des contextes (annotation, pas une regex du pipeline) ───────
# Clé : (doc_id, kind, id ou triple).  Un cas absent retombe sur son `why`.

_CONTEXT_TABLE: dict[tuple[str, str, object], str] = {
    ("apt44-mandiant-2024", "technique", "T1218"): "exemple_generique",
    ("apt44-mandiant-2024", "technique", "T1218 recommendation"): "recommandation_avec_fait",
    ("apt44-mandiant-2024", "relation", ("XakNet", "attributed-to", "APT28")): "citation",
    ("apt44-mandiant-2024", "relation", ("CyberArmyofRussia_Reborn", "attributed-to", "APT28")): "citation",
    ("apt44-mandiant-2024", "technique", "T1136.001"): "exemple_generique",
    ("apt44-mandiant-2024", "technique", "T1543.002"): "exemple_generique",
    ("apt44-mandiant-2024", "technique", "T1218.005"): "exemple_generique",
    ("cert-polska-energy-2025", "technique", "T1547"): "negation",
    ("cert-polska-energy-2025", "technique", "T1071"): "negation",
    ("cert-polska-energy-2025", "technique", "T1059.003"): "negation",
    ("cert-polska-energy-2025", "relation", ("DynoWiper", "related-to", "ArguePatch")): "negation_partielle",
    ("cert-polska-energy-2025", "relation", ("DynoWiper", "related-to", "RansomBoggs")): "negation_partielle",
    ("cert-polska-energy-2025", "relation", ("DynoWiper", "attributed-to", "Sandworm")): "negation",
    ("cert-polska-energy-2025", "technique", "T1486"): "negation_partielle",
    ("greyvibe-withsecure-2026", "technique", "T1102"): "negation",
    ("greyvibe-withsecure-2026", "technique", "T1059"): "negation",
    ("greyvibe-withsecure-2026", "technique", "T1189"): "negation",
    ("greyvibe-withsecure-2026", "technique", "T1204.002"): "negation",
    ("greyvibe-withsecure-2026", "technique", "T1486"): "exemple_generique",
    ("greyvibe-withsecure-2026", "technique", "T1566.004"): "exemple_generique",
    ("greyvibe-withsecure-2026", "technique", "T1219"): "hypothese",
    ("greyvibe-withsecure-2026", "technique", "T1059.003"): "exemple_generique",
    ("greyvibe-withsecure-2026", "relation", ("GREYVIBE", "variant-of", "UAC-0098")): "negation",
    ("greyvibe-withsecure-2026", "relation", ("GREYVIBE", "uses", "NetSupportRAT")): "exemple_generique",
    ("greyvibe-withsecure-2026", "relation", ("GREYVIBE", "uses", "Matanbuchus")): "exemple_generique",
    ("greyvibe-withsecure-2026", "relation", ("GREYVIBE", "uses", "AnyDesk")): "hypothese",
    ("greyvibe-withsecure-2026", "relation", ("DroneLink", "attributed-to", "GREYVIBE")): "negation",
    ("greyvibe-withsecure-web", "relation", ("GREYVIBE", "related-to", "UAC-0098")): "negation",
    ("greyvibe-withsecure-web", "relation", ("GREYVIBE", "uses", "TrickBot")): "hypothese",
    ("greyvibe-withsecure-web", "technique", "T1566.004"): "exemple_generique",
    ("industroyer2-eset-2022", "technique", "T1190"): "negation",
    ("industroyer2-eset-2022", "technique", "T1484.001"): "exemple_generique",
    ("shinyhunters-gcb-2026", "technique", "T1048"): "recommandation",
    ("shinyhunters-gcb-2026", "technique", "T1505.003"): "recommandation",
    ("shinyhunters-gcb-2026", "technique", "T1553.002"): "exemple_generique",
    ("shinyhunters-gcb-2026", "technique", "T1105"): "recommandation",
}

# Deux cas du même (doc, kind, id) ne diffèrent que par leur `why` : la clé de
# la table distingue le `why` quand il le faut.
_WHY_FALLBACK: dict[str, str] = {
    "negated": "negation",
    "recommendation": "recommandation",
    "generic": "exemple_generique",
}


@dataclass(frozen=True)
class NegativeCase:
    doc_id: str
    kind: str                       # "technique" | "relation"
    id: str | None                  # technique
    triple: tuple | None            # relation
    why: str
    quote: str
    context: str

    @property
    def key(self) -> tuple:
        return (self.doc_id, self.kind, self.id or self.triple)


def _case_key(doc_id: str, n: dict) -> tuple:
    kind = n.get("kind")
    if kind == "relation" and isinstance(n.get("triple"), list) and len(n["triple"]) == 3:
        return (doc_id, kind, tuple(n["triple"]))
    return (doc_id, kind, n.get("id"))


def classify_context(doc_id: str, n: dict) -> str:
    """Le contexte d'un cas négatif : la table curatée d'abord, sinon le `why`
    du gold.  Le résultat est toujours dans CONTEXTS.

    Quand deux cas partagent le même (doc, kind, id), l'entrée suffixée par le
    `why` ("T1218 recommendation") est la plus spécifique : elle est cherchée
    AVANT la clé exacte ("T1218") — dans l'autre ordre, la clé exacte
    répondrait toujours et l'entrée suffixée serait morte (sur le vrai gold,
    apt44-mandiant-2024 a deux cas T1218, why=generic et why=recommendation)."""
    base = _case_key(doc_id, n)
    why = str(n.get("why", ""))
    if isinstance(base[2], str) and why:
        for key, ctx in _CONTEXT_TABLE.items():
            if key[0] == base[0] and key[1] == base[1] and key[2] == f"{base[2]} {why}":
                return ctx
    for key, ctx in _CONTEXT_TABLE.items():
        if key[0] == base[0] and key[1] == base[1] and key[2] == base[2]:
            return ctx
    return _WHY_FALLBACK.get(why, "exemple_generique")


def load_cases(gold_root: Path | None = None) -> list[NegativeCase]:
    """Tous les cas négatifs du gold, avec leur contexte reclassifié."""
    cases = []
    for d in inhouse.load(gold_root):
        for n in d.gold.get("negatives", []):
            cases.append(NegativeCase(
                doc_id=d.doc_id, kind=str(n.get("kind", "")),
                id=n.get("id") if n.get("kind") == "technique" else None,
                triple=(tuple(n["triple"]) if n.get("kind") == "relation"
                        and isinstance(n.get("triple"), list) else None),
                why=str(n.get("why", "")), quote=str(n.get("quote", "")),
                context=classify_context(d.doc_id, n)))
    return cases


# ── Producteur, lu dans un run enregistré ────────────────────────────────────

def producer_of(case: NegativeCase, pred: dict) -> tuple[str, bool]:
    """(producteur, candidat_2c) d'un cas violé, d'après le record du run.

    `pred` est le `docs/<doc_id>.json` du run : `ttps` (techniques embarquées),
    `ttp_candidates` (candidats 2c), `bundle_relations` / `relations`.
    """
    if case.kind == "technique" and case.id:
        parent = case.id.upper().split(".")[0]
        shipped = any(str(t.get("mitre_id", "")).upper().split(".")[0] == parent
                      for t in pred.get("ttps", []))
        cand = parent in {str(c).upper().split(".")[0] for c in pred.get("ttp_candidates", [])}
        return ("stage3f_llm" if shipped else "inconnu"), cand
    if case.kind == "relation" and case.triple:
        rels = pred.get("bundle_relations")
        if rels is None:
            rels = pred.get("relations", [])
        for r in rels:
            if (r.get("source"), r.get("type"), r.get("target")) == tuple(case.triple):
                if r.get("policy_rule"):
                    return "stage4_regle", False
                if r.get("type") == "indicates":
                    return "association_ioc", False
                return "stage3_llm", False
    return "inconnu", False


def _violations_of_run(run_dir: Path) -> dict[str, list[dict]]:
    """doc_id -> liste des violations lues dans le score-bundle.json du run."""
    sb = run_dir / "score-bundle.json"
    if not sb.exists():
        return {}
    s = json.loads(sb.read_text(encoding="utf-8"))
    pd = s.get("per_document", {})
    out: dict[str, list[dict]] = {}
    if isinstance(pd, dict):
        for doc_id, v in pd.items():
            if isinstance(v, dict):
                out[str(doc_id)] = (v.get("negatives") or {}).get("violations", [])
    else:
        for v in pd:
            if isinstance(v, dict) and v.get("doc_id"):
                out[str(v["doc_id"])] = (v.get("negatives") or {}).get("violations", [])
    return out


def reclassify(gold_root: Path | None = None, run_dir: Path | None = None,
              today: str | None = None) -> dict:
    """Le reclassement complet : chaque cas négatif du gold, son split, son
    contexte, et — quand `run_dir` est donné — s'il a été violé et par quel
    producteur.  Avec les dénominateurs (cas, violés, par split/contexte/
    producteur/rapport)."""
    cases = load_cases(gold_root)
    violations = _violations_of_run(run_dir) if run_dir is not None else {}
    entries: list[dict[str, Any]] = []
    for c in cases:
        viols = violations.get(c.doc_id, [])
        violated = any(
            v.get("kind") == c.kind
            and ((c.kind == "technique" and v.get("id") == c.id)
                 or (c.kind == "relation" and isinstance(v.get("triple"), list)
                     and tuple(v["triple"]) == c.triple))
            for v in viols)
        producer, cand2c = (producer_of(c, _load_doc_pred(run_dir, c.doc_id))
                            if (violated and run_dir is not None) else (None, False))
        entries.append({
            "doc_id": c.doc_id, "split": split_of(c.doc_id), "kind": c.kind,
            "id": c.id, "triple": list(c.triple) if c.triple else None,
            "why": c.why, "context": c.context, "quote": c.quote,
            "violated": violated, "producer": producer, "candidat_2c": cand2c or None,
        })

    def _count(field: str, violated_only: bool) -> dict:
        out: dict[str, dict[str, int]] = {}
        for e in entries:
            if violated_only and not e["violated"]:
                continue
            raw = e[field]
            key = raw if isinstance(raw, str) and raw else "inconnu"
            bucket = out.setdefault(key, {"cases": 0, "violated": 0})
            bucket["cases"] += 1
            bucket["violated"] += int(e["violated"])
        return out

    per_doc: dict[str, dict[str, int]] = {}
    for e in entries:
        per_doc.setdefault(e["doc_id"], {"cases": 0, "violated": 0})
        per_doc[e["doc_id"]]["cases"] += 1
        per_doc[e["doc_id"]]["violated"] += int(e["violated"])

    total = len(entries)
    n_violated = sum(1 for e in entries if e["violated"])
    return {
        "format": FORMAT,
        "date": today or date.today().isoformat(),
        "gold_root": str(gold_root or inhouse.ROOT),
        "run": run_dir.name if run_dir is not None else None,
        "denominators": {
            "cases": total, "violated": n_violated,
            "precision_negatifs": round((total - n_violated) / total, 4) if total else None,
            "par_split": _count("split", False),
            "par_contexte": _count("context", False),
            "par_contexte_violes": _count("context", True),
            "par_producteur_violes": _count("producer", True),
            "par_document": per_doc,
        },
        "cases": entries,
    }


def _load_doc_pred(run_dir: Path | None, doc_id: str) -> dict:
    if run_dir is None:
        return {}
    p = run_dir / "docs" / f"{doc_id}.json"
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


# ── Simulation du protocole retenu (pas de LLM réel) ────────────────────────

_CLAIM_RE = re.compile(r'^(\d+)\. "([^"]+)" (\S+) "([^"]+)"$', re.MULTILINE)


def _claims_in(prompt: str) -> list[tuple[str, str, str, str]]:
    """The claims of a verifier prompt.  Only the block after its last "Claims:"
    line: the report text comes first and may hold lines of the same shape (#1639)."""
    _, marker, claims = prompt.rpartition("\nClaims:\n")
    if not marker:
        raise ValueError("no Claims: block in the verifier prompt: this simulation does not read the blind form")
    return _CLAIM_RE.findall(claims)


def _precision(neg: dict) -> float | None:
    """1 - retenus/cases : share des cas négatifs que le run ne viole pas."""
    return round(1 - neg["retenus"] / neg["total"], 4) if neg["total"] else None


def _texte_doc(doc: inhouse.InhouseDoc) -> str:
    from pipeline.stage1_ingestion import ingest
    return ingest(str(doc.source))


def simulate(docs: list[inhouse.InhouseDoc], *, hold_non_statement: bool = True,
             today: str | None = None) -> dict:
    """Mesure du protocole #670 au niveau du vérifieur, sans LLM réel.

    Les items du banc (`verifier_bench.build_items` : relations vraies du gold
    + mutations) sont soumis à `verify_relationships` avec un llm_fn scénarisé
    qui reproduit la panne historique : pour un item `niee_par_le_texte`, il
    répond verified=true en citant la phrase négative du gold (avec le `context`
    que la règle #670 demande au modèle de rendre) ; pour une relation vraie,
    verified=true + sa quote, context="statement" ; pour une mutation,
    verified=false.

    Retourne avant/après (`hold_non_statement` False/True) : combien de cas
    négatifs restent retenus (une violation), combien de relations vraies restent
    retenues (le rappel à ne pas perdre) — avec les dénominateurs.
    """
    from evaluation import verifier_bench as vb
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3d_verify import verify_relationships

    items = vb.build_items(docs)
    by_doc: dict[str, list] = {}
    for i in items:
        by_doc.setdefault(i.doc_id, []).append(i)
    docs_by_id = {d.doc_id: d for d in docs}
    # item -> (quote, context) scénarisé
    scenario: dict[tuple, tuple[str, str]] = {}
    for d in docs:
        negs = d.gold.get("negatives", [])
        for i in by_doc.get(d.doc_id, []):
            if i.categorie == vb.CATEGORIE_VRAIE:
                rel = next((r for r in d.gold.get("relations", [])
                            if (r["source"], r["type"], r["target"]) == (i.source, i.type, i.target)), None)
                scenario[(i.doc_id, i.source, i.type, i.target)] = (
                    (rel or {}).get("quote") or "", "statement")
            elif i.categorie == "niee_par_le_texte":
                # base = "negative {kind} {id|triple} why={why}"
                m = re.match(r"negative (\S+) (.+) why=(\S+)$", i.base)
                n = None
                if m:
                    kind, ident, why = m.group(1), m.group(2), m.group(3)
                    for cand in negs:
                        if cand.get("kind") != kind or cand.get("why") != why:
                            continue
                        if kind == "technique" and str(cand.get("id")) == ident:
                            n = cand
                        elif kind == "relation" and json.loads(ident.replace("'", '"')) == cand.get("triple"):
                            n = cand
                if n is not None:
                    ctx = CONTEXT_TO_VERIFIER.get(classify_context(d.doc_id, n), "example")
                    scenario[(i.doc_id, i.source, i.type, i.target)] = (str(n.get("quote", "")), ctx)

    def run_once(hold: bool) -> dict:
        from models.schemas import AssertionPolarity
        from pipeline.evidence_span import stated_in, words
        retenus: set[tuple] = set()
        retenus_affirmes: set[tuple] = set()
        par_categorie: dict[str, dict[str, int]] = {}
        for doc_id, its in by_doc.items():
            doc = docs_by_id[doc_id]
            text = _texte_doc(doc)
            text_words = words(text)
            rels = [RelationshipExtracted(source_value=i.source, relationship_type=i.type,
                                          target_value=i.target, confidence=0.8,
                                          evidence_label=EvidenceLabel.OBSERVED) for i in its]

            def llm_fn(system: str, user: str, _its=its, _tw=text_words, _text=text) -> str:
                # La mesure isole la règle de contexte (#670), pas le contrôle
                # quote-dans-le-texte (déjà couvert par les tests de 3d) : si la
                # quote du gold ne se retrouve pas à l'identique dans le texte
                # ingéré, le scénario cite la première phrase du texte, présente.
                repli = _text.split(". ")[0] + "." if ". " in _text else _text
                out = []
                # La numérotation recommence à chaque batch : l'item se retrouve
                # par son triple (unique par document dans build_items).
                by_triple = {(it.source, it.type, it.target): it for it in _its}
                for n, s, t, o in _claims_in(user):
                    i = by_triple[(s, t, o)]
                    key = (i.doc_id, i.source, i.type, i.target)
                    if i.categorie in (vb.CATEGORIE_VRAIE, "niee_par_le_texte") and key in scenario:
                        quote, ctx = scenario[key]
                        if not quote or not stated_in(quote, _tw):
                            quote = repli
                        assertion = None
                        if ctx == "denied":
                            assertion = {"polarity": "denied"}
                        elif ctx == "citation":
                            assertion = {"source": "named_third_party", "source_name": "a third party"}
                        item = {"n": int(n), "verified": True, "quote": quote, "context": ctx}
                        if assertion:
                            item["assertion"] = assertion
                        out.append(item)
                    else:
                        out.append({"n": int(n), "verified": False, "quote": None})
                return json.dumps(out)

            res: Any = verify_relationships(text, LLMEnrichmentResult(relationships=rels), llm_fn,
                                            enabled=True, document=True, hold_non_statement=hold)
            for r in res.relationships:
                key = (doc_id, r.source_value, r.relationship_type, r.target_value)
                retenus.add(key)
                if getattr(r.assertion, "polarity", None) == AssertionPolarity.AFFIRMED:
                    retenus_affirmes.add(key)
        for i in items:
            c = par_categorie.setdefault(i.categorie, {"total": 0, "retenus": 0, "retenus_affirmes": 0})
            c["total"] += 1
            key = (i.doc_id, i.source, i.type, i.target)
            c["retenus"] += int(key in retenus)
            c["retenus_affirmes"] += int(key in retenus_affirmes)
        return {"par_categorie": par_categorie,
                "negatifs": par_categorie.get("niee_par_le_texte",
                                             {"total": 0, "retenus": 0, "retenus_affirmes": 0}),
                "vrais": par_categorie.get(vb.CATEGORIE_VRAIE, {"total": 0, "retenus": 0, "retenus_affirmes": 0})}

    avant = run_once(False)
    apres = run_once(hold_non_statement)

    return {
        "format": FORMAT, "date": today or date.today().isoformat(),
        "items": len(items),
        "avant": {"hold_non_statement": False,
                  "negatifs": {"cases": avant["negatifs"]["total"], "retenus": avant["negatifs"]["retenus"],
                               "retenus_affirmes": avant["negatifs"]["retenus_affirmes"],
                               "precision_negatifs": _precision(avant["negatifs"])},
                  "relations_vraies": {"total": avant["vrais"]["total"], "retenues": avant["vrais"]["retenus"],
                                        "rappel": round(avant["vrais"]["retenus"] / avant["vrais"]["total"], 4)
                                        if avant["vrais"]["total"] else None},
                  "par_categorie": avant["par_categorie"]},
        "apres": {"hold_non_statement": hold_non_statement,
                  "negatifs": {"cases": apres["negatifs"]["total"], "retenus": apres["negatifs"]["retenus"],
                               "retenus_affirmes": apres["negatifs"]["retenus_affirmes"],
                               "precision_negatifs": _precision(apres["negatifs"])},
                  "relations_vraies": {"total": apres["vrais"]["total"], "retenues": apres["vrais"]["retenus"],
                                        "rappel": round(apres["vrais"]["retenus"] / apres["vrais"]["total"], 4)
                                        if apres["vrais"]["total"] else None},
                  "par_categorie": apres["par_categorie"]},
    }


def replay(docs: list[inhouse.InhouseDoc], llm_fn: Any, *, draws: int = 1) -> dict:
    """The negative cases and the true relationships of the gold, judged by Stage 3d with a real model, the option of
    #670 off then on.  Each draw has its own LLM_SEED: with one seed, a server gives the same answers again.
    Only counts come out: no name and no sentence of a report.  A claim without a readable answer
    is an `erreur`, never a refusal."""
    from evaluation import verifier_bench as vb

    kinds = ("niee_par_le_texte", vb.CATEGORIE_VRAIE)
    by_doc: dict[str, list] = {}
    for i in vb.build_items(docs):
        if i.categorie in kinds:
            by_doc.setdefault(i.doc_id, []).append(i)
    texts = {d.doc_id: _texte_doc(d) for d in docs if d.doc_id in by_doc}
    passes = []
    first = os.environ.get("LLM_SEED", "").strip()
    for draw in range(1, draws + 1):
        if first:
            os.environ["LLM_SEED"] = str(int(first) + draw - 1)
        seed = os.environ.get("LLM_SEED") or None
        for hold in (False, True):
            counts: dict[str, dict[str, int]] = {k: {} for k in kinds}
            for doc_id, items in by_doc.items():
                verdicts = vb._verdicts_3d(items, texts[doc_id], llm_fn, hold)
                for i in items:
                    v = verdicts[(i.doc_id, i.source, i.type, i.target)]
                    counts[i.categorie][v] = counts[i.categorie].get(v, 0) + 1
            passes.append({"draw": draw, "seed": seed, "hold_non_statement": hold, "counts": counts})
    if first:
        os.environ["LLM_SEED"] = first
    return {"format": "negative-replay/1", "documents": len(by_doc), "passes": passes,
            "cases": {k: sum(i.categorie == k for its in by_doc.values() for i in its) for k in kinds}}


def markdown_replay(result: dict) -> str:
    from evaluation import verifier_bench as vb
    states = (vb.RETENU, vb.MARQUE, vb.INDETERMINE, vb.REJETE, vb.ERREUR)
    lines = [f"{result['documents']} reports", "",
             "| Draw | Option | Claims | Kept | Marked | To review | Refused | Error |",
             "|--:|---|---|--:|--:|--:|--:|--:|"]
    for p in result["passes"]:
        for kind, label in (("niee_par_le_texte", "negative"), (vb.CATEGORIE_VRAIE, "right")):
            cells = " | ".join(str(p["counts"][kind].get(s, 0)) for s in states)
            lines.append(f"| {p['draw']} | {'on' if p['hold_non_statement'] else 'off'} "
                         f"| {label}, {result['cases'][kind]} | {cells} |")
    return "\n".join(lines) + "\n"


# ── Rapport Markdown ─────────────────────────────────────────────────────────

def markdown(report: dict) -> str:
    d = report["denominators"]
    L = [f"# Reclassement des cas négatifs — issue #670 ({report['date']})", "",
         f"Gold `{report['gold_root']}` ; run `{report.get('run') or 'aucun'}`. "
         f"**{d['cases']} cas négatifs, {d['violated']} violés** "
         f"(précision négative {d['precision_negatifs']}). ANALYSE SEULE : aucun pipeline modifié.", "",
         "## Par contexte", "",
         "| contexte | cas | violés |", "|---|--:|--:|"]
    for ctx, c in sorted(d["par_contexte"].items()):
        L.append(f"| {ctx} | {c['cases']} | {c['violated']} |")
    L += ["", "## Violations par producteur", "",
          "| producteur | cas violés |", "|---|--:|"]
    for p, c in sorted(d["par_producteur_violes"].items()):
        L.append(f"| {p} | {c['violated']} |")
    L += ["", "## Par split (train = conception, dev = décision)", "",
          "| split | cas | violés |", "|---|--:|--:|"]
    for s, c in sorted(d["par_split"].items()):
        L.append(f"| {s} | {c['cases']} | {c['violated']} |")
    L += ["", "## Par document", "",
          "| document | cas | violés |", "|---|--:|--:|"]
    for doc, c in sorted(d["par_document"].items()):
        L.append(f"| {doc} | {c['cases']} | {c['violated']} |")
    L += ["", "## Détail des cas", "",
          "| document | split | kind | id/triple | why | contexte | violé | producteur |",
          "|---|---|---|---|---|---|---|---|"]
    for e in report["cases"]:
        ident = e["id"] or (" / ".join(e["triple"]) if e["triple"] else "")
        L.append(f"| {e['doc_id']} | {e['split']} | {e['kind']} | {ident} | {e['why']} | {e['context']} "
                 f"| {'oui' if e['violated'] else 'non'} | {e['producer'] or '—'} |")
    L += [""]
    return "\n".join(L)


def markdown_simulation(sim: dict) -> str:
    a, b = sim["avant"], sim["apres"]
    L = [f"# Simulation du protocole #670 — {sim['date']}", "",
         f"{sim['items']} items du banc (relations vraies + mutations), llm_fn scénarisé reproduisant la panne "
         "historique (verified=true + quote de la phrase négative).", "",
         "| mesure | avant (hold off) | après (hold on) |", "|---|--:|--:|",
         f"| cas négatifs retenus (violations) | {a['negatifs']['retenus']}/{a['negatifs']['cases']} "
         f"| {b['negatifs']['retenus']}/{b['negatifs']['cases']} |",
         f"| cas négatifs retenus comme AFFIRMÉS | {a['negatifs'].get('retenus_affirmes', 'n/a')} "
         f"| {b['negatifs'].get('retenus_affirmes', 'n/a')} |",
         f"| précision négative | {a['negatifs']['precision_negatifs']} | {b['negatifs']['precision_negatifs']} |",
         f"| relations vraies retenues (rappel) | {a['relations_vraies']['retenues']}/{a['relations_vraies']['total']} "
         f"| {b['relations_vraies']['retenues']}/{b['relations_vraies']['total']} |",
         f"| rappel relations vraies | {a['relations_vraies']['rappel']} | {b['relations_vraies']['rappel']} |", ""]
    return "\n".join(L)


# ── CLI ──────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m evaluation.negative_cases",
                                 description="Reclassement des cas négatifs du gold in-house (#670)")
    ap.add_argument("--gold-root", type=Path, default=None)
    ap.add_argument("--runs-root", type=Path, default=None,
                    help="dossier des runs in-house (défaut: data/eval/inhouse-runs)")
    ap.add_argument("--run", default=None, help="nom du run à lire (docs/ + score-bundle.json)")
    ap.add_argument("--out", type=Path, default=None, help="dossier où écrire .json/.md")
    ap.add_argument("--simulate", action="store_true", help="aussi mesurer le protocole (simulation)")
    ap.add_argument("--llm", choices=("off", "auto"), default="off",
                    help="auto : rejouer les cas négatifs avec le modèle configuré, et rien d'autre")
    ap.add_argument("--draws", type=int, default=1, help="nombre de passages du rejeu")
    args = ap.parse_args(argv)

    gold_root = args.gold_root or inhouse.ROOT
    if args.llm == "off" and args.draws != 1:
        ap.error("--draws demande --llm auto")
    if args.llm == "auto":
        from pipeline.stage3d_verify import min_rels
        if args.simulate or args.run:
            ap.error("--llm auto ne se combine ni avec --simulate ni avec --run")
        if args.draws < 1:
            ap.error("--draws doit valoir au moins 1")
        if min_rels() > 1:
            raise SystemExit("STIX_VERIFY_MIN_RELS dépasse 1 : 3d garderait des relations sans les juger")
        from evaluation.verifier_bench import modele_document
        result = replay(inhouse.load(gold_root), modele_document(), draws=args.draws)
        provider = os.environ.get("LLM_PROVIDER", "")
        result["llm"] = {"provider": provider, "model": os.environ.get(f"{provider.upper()}_MODEL"),
                         "temperature": os.environ.get("LLM_TEMPERATURE")}
        if args.out is not None:
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "negative-replay.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(markdown_replay(result))
        return 0
    runs_root = args.runs_root or (inhouse.ROOT.parent / "inhouse-runs")
    run_dir = (runs_root / args.run) if args.run else None
    if run_dir is not None and not run_dir.is_dir():
        raise SystemExit(f"run inconnu: {run_dir}")

    report = reclassify(gold_root, run_dir)
    sim = simulate(inhouse.load(gold_root)) if args.simulate else None
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        name = f"negative-cases-{run_dir.name if run_dir else 'gold-only'}-{report['date']}"
        (args.out / f"{name}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                                                 encoding="utf-8")
        (args.out / f"{name}.md").write_text(markdown(report), encoding="utf-8")
        if sim is not None:
            (args.out / f"{name}-simulation.json").write_text(json.dumps(sim, indent=2, ensure_ascii=False) + "\n",
                                                              encoding="utf-8")
            (args.out / f"{name}-simulation.md").write_text(markdown_simulation(sim), encoding="utf-8")
    print(markdown(report) if args.out is None else f"écrit sous {args.out}")
    if sim is not None:
        print(markdown_simulation(sim))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
