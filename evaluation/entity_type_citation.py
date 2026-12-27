"""Banc de mesure de la passe 3t — type des entités nommées vérifié avec une citation (issue #949). MESURE SEULE.

Ce module ne modifie aucun pipeline : il appelle la passe telle quelle
(`pipeline/stage3b_validate.verify_entity_types`) sur un jeu d'items construit
à partir du gold in-house, et publie ce qu'elle retient, retype ou retient
pour revue — avec son coût en appels / jetons / secondes / réponses coupées.

Un item est un candidat (nom, type revendiqué) :
  - les entités VRAIES du gold, avec leur type annoté (`type_vrai`) ;
  - des FAUX types fabriqués par règle déterministe : le même nom revendiqué
    avec un autre type de la liste fermée (`mauvais_type`) ;
  - des noms d'un AUTRE rapport du gold, absents de ce texte
    (`nom_hors_texte`), revendiqués avec leur type du gold.

Deux bras, même graine (LLM_SEED) :
  - `--llm auto` : la passe tourne, `llm_fn` est le vrai
    `pipeline.stage3_llm._entity_type_call` (point d'ancrage du banc) ;
  - `--llm off` : TEMOIN NEUTRE — la passe est désactivée, tout est retenu
    tel que revendiqué, `llm_fn` n'est jamais appelé.

Verdicts : `retenu` (type confirmé par une citation localisée dans le texte et
nommant l'entité en mot entier), `retypé` (citation valide établissant un
AUTRE type — le candidat part sous le type vérifié), `retenu_pour_revue` (held,
ADR-0082 : pas de citation valide).  `non_mesuré` est un état affiché, jamais
un score.

CRITÈRE D'ADOPTION FIXÉ AVANT LA MESURE (fiche #949, ADR-0121) : la passe
passe à défaut ON si, sur ce gold à graine fixée,
  (a) elle écarte au moins 50 % des mauvais types que le témoin retient
      (fausses_retenues_auto <= 50 % de fausses_retenues_off),
  (b) elle retient pour revue au plus 5 % des bons types
      (correctes_perdues <= 5 % des type_vrai),
  (c) elle coûte au plus 0,10 appel LLM par candidat en moyenne.

Sortie : JSON (schéma `entity-type-citation/1`) + rapport Markdown, avec les
dénominateurs par type demandés par la fiche : correctes retenues, correctes
perdues (retenues pour revue), fausses retenues, fausses écartées, retenues
pour revue au total, et le coût (appels, jetons, secondes, réponses coupées).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from evaluation import inhouse
from evaluation.verifier_bench import BenchError, safe_out_path, sanitize_run_name

FORMAT = "entity-type-citation/1"

CATEGORIE_VRAIE = "type_vrai"
CATEGORIE_MAUVAIS_TYPE = "mauvais_type"
CATEGORIE_HORS_TEXTE = "nom_hors_texte"
CATEGORIES = (CATEGORIE_VRAIE, CATEGORIE_MAUVAIS_TYPE, CATEGORIE_HORS_TEXTE)

RETENU = "retenu"
RETYPED = "retypé"
REVIEW = "retenu_pour_revue"
NON_MESURE = "non_mesuré"
MESURE = "mesuré"

#: Le critère d'adoption, fixé avant la mesure (voir le docstring) — lu par le
#: rapport et cité tel quel, jamais ajusté après coup.
ADOPTION_CRITERE = (
    "défaut ON si (a) fausses_retenues_auto <= 50 % de fausses_retenues_off, "
    "(b) correctes_perdues_auto <= 5 % des type_vrai, (c) appels/candidat <= 0,10"
)

# Cap d'items fabriqués par catégorie et par rapport, pour borner le banc.
_CAP_MUTATIONS_PAR_DOC = 10
_CAP_MAUVAIS_TYPE_PAR_DOC = 25


@dataclass(frozen=True)
class Item:
    doc_id: str
    name: str
    claimed_type: str
    categorie: str
    vrai: bool           # True quand claimed_type est le type du gold du nom
    gold_type: str | None


def _gold_entities(gold: dict) -> list[tuple[str, str]]:
    """(value, type) annotés du gold, types de la liste fermée de la passe."""
    out = []
    for e in gold.get("entities", []):
        t = e.get("type", "")
        if t in inhouse.ENTITY_LAYER_TYPES and e.get("value"):
            out.append((e["value"], t))
    return sorted(set(out))


def build_items(docs: list[inhouse.InhouseDoc]) -> list[Item]:
    """Le peuplement du banc : entités vraies du gold + mutations fausses par
    règles déterministes (rotation stable sur les types, noms des autres
    rapports).  Fonctions pures du gold ; même gold, mêmes items, même ordre."""
    types = sorted(inhouse.ENTITY_LAYER_TYPES)
    ents_par_doc = {d.doc_id: _gold_entities(d.gold) for d in docs if "entities" in d.layers}
    noms_tous = sorted({(n, t) for ents in ents_par_doc.values() for n, t in ents})
    items: list[Item] = []
    vus: set[tuple[str, str, str]] = set()

    def add(doc_id: str, name: str, claimed: str, categorie: str, vrai: bool, gold_type: str | None) -> None:
        key = (doc_id, name.lower(), claimed)
        if not name or key in vus:
            return
        vus.add(key)
        items.append(Item(doc_id, name, claimed, categorie, vrai, gold_type))

    for d in docs:
        if "entities" not in d.layers:
            continue
        ents = ents_par_doc[d.doc_id]
        for i, (name, gtype) in enumerate(ents):
            add(d.doc_id, name, gtype, CATEGORIE_VRAIE, True, gtype)
            if i < _CAP_MAUVAIS_TYPE_PAR_DOC:
                autres = [t for t in types if t != gtype]
                if autres:
                    add(d.doc_id, name, autres[i % len(autres)], CATEGORIE_MAUVAIS_TYPE, False, gtype)
        # Noms des autres rapports : absents de ce texte (le plus souvent), avec
        # leur type du gold — le profil d'un nom que 3b ne filtre pas s'il est
        # cité, et qu'aucun stage ne devrait revendiquer ici.
        hors = [(n, t) for n, t in noms_tous if (n, t) not in ents][:_CAP_MUTATIONS_PAR_DOC]
        for name, gtype in hors:
            add(d.doc_id, name, gtype, CATEGORIE_HORS_TEXTE, False, gtype)
    return items


def _texte_doc(doc: inhouse.InhouseDoc) -> str:
    from pipeline.stage1_ingestion import ingest

    try:
        return ingest(str(doc.source))
    except Exception as exc:
        raise BenchError(f"{doc.doc_id}: texte du source illisible ({type(exc).__name__}: {exc})") from exc


def _verdicts(items: list[Item], texte: str, llm_fn, llm_mode: str) -> tuple[dict, dict]:
    """La passe sur les items d'un rapport, exactement comme l'orchestrateur la
    lance (document entier, lots, exemption gazetteer).  Retourne
    (verdicts par item, compteurs de coût)."""
    from pipeline import llm_stats
    from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH
    from pipeline.stage3b_validate import TypeCandidate, unambiguous_gazetteer_keys, verify_entity_types

    cands = [TypeCandidate(name=i.name, entity_type=i.claimed_type, source="bench")
             for i in items]
    before = llm_stats.snapshot()
    t0 = time.monotonic()
    ver = verify_entity_types(
        texte, cands, llm_fn,
        enabled=(llm_mode == "auto"),
        max_prompt_chars=_DOC_MAX_PROMPT_LENGTH,
        exempt=unambiguous_gazetteer_keys(),
    )
    seconds = time.monotonic() - t0
    d = llm_stats.delta(before, llm_stats.snapshot())
    held = {(h.name.lower(), h.entity_type): h for h in ver.held}
    cited = {(c.name.lower(), c.claimed_type): c.quote for c in ver.checks}
    verdicts: dict[tuple[str, str, str], dict] = {}
    for i in items:
        key = (i.doc_id, i.name.lower(), i.claimed_type)
        item_key = (i.name.lower(), i.claimed_type)
        if item_key in held:
            verdicts[key] = {"verdict": REVIEW, "reason": held[item_key].reason,
                             "quote": held[item_key].quote}
        else:
            vtype = ver.verified.get((i.name.strip().lower(), i.claimed_type))
            verdicts[key] = ({"verdict": RETENU} if vtype == i.claimed_type
                             else {"verdict": RETYPED, "verified_type": vtype})
            verdicts[key]["quote"] = cited.get(item_key)
    cout = {
        "appels": d.get("provider_calls", 0),
        "appels_echoues": d.get("provider_failures", 0),
        "reponses_coupees": d.get("provider_at_ceiling", 0),
        "jetons_prompt": d.get("provider_prompt_tokens", 0),
        "jetons_sortie": d.get("provider_completion_tokens", 0),
        "secondes": round(seconds, 3),
        "candidats": len(cands),
        "exempt": ver.exempt,
        "ok": d.get("type_verification_ok", 0),
        "unparsed": d.get("type_verification_unparsed", 0),
        "failed": d.get("type_verification_failed", 0),
        "held": len(ver.held),
    }
    return verdicts, cout


def _published_root(gold_root: Path) -> str:
    """`gold_root` as a report names it: relative to the repository, else its
    folder name — a published report never names the machine that measured."""
    try:
        return gold_root.resolve().relative_to(Path(__file__).resolve().parent.parent).as_posix()
    except ValueError:
        return gold_root.name


def run_bench(*, gold_root: Path | None = None, llm_mode: str = "off", limit: int | None = None,
              out_path: str | Path | None = None, run_name: str | None = None,
              llm_fn=None, today: str | None = None, quotes_path: str | Path | None = None) -> dict:
    """Mesure la passe 3t sur le gold, témoin neutre compris.  `quotes_path`
    reçoit la citation de chaque verdict, pour les relire : elles viennent des
    rapports, donc le rapport publié ne les contient jamais.  Lève BenchError
    — jamais un zéro silencieux — quand le gold est vide/absent ou qu'un nom ou
    un chemin est invalide."""
    if llm_mode not in ("off", "auto"):
        raise BenchError(f"mode llm inconnu {llm_mode!r} (off|auto)")
    if llm_mode == "auto" and llm_fn is None:
        raise BenchError("--llm auto exige un llm_fn réel à injecter dans la passe 3t")
    if gold_root is None:
        gold_root = inhouse.ROOT
    all_docs = [d for d in inhouse.load(gold_root) if "entities" in d.layers]
    if not all_docs:
        raise BenchError(f"pas de gold avec couche entities sous {gold_root} : rien à mesurer")
    docs = all_docs[:limit] if limit else all_docs
    today = today or date.today().isoformat()
    run = sanitize_run_name(run_name or f"entity-type-citation-{today}")
    out = safe_out_path(out_path) if out_path is not None else None
    quotes = safe_out_path(quotes_path) if quotes_path is not None else None
    if quotes is not None and "docs" in quotes.resolve().relative_to(quotes.resolve().anchor).parts:
        raise BenchError("les citations viennent des rapports : pas de fichier --quotes sous docs/")

    items = build_items(docs)
    if not items:
        raise BenchError(f"le gold sous {gold_root} n'a aucune entité annotée : rien à mesurer")

    verdicts: dict[tuple[str, str, str], dict] = {}
    cout_total: dict[str, Any] = {k: 0 for k in ("appels", "appels_echoues", "reponses_coupees",
                                                 "jetons_prompt", "jetons_sortie", "candidats",
                                                 "exempt", "ok", "unparsed", "failed", "held",
                                                 "secondes")}
    # #949 point 4 — ce que l'exemption gazetteer (un id MITRE, un type)
    # épargne en production : les noms du gold que la passe ne verra jamais.
    from pipeline.stage3b_validate import unambiguous_gazetteer_keys
    exempt_keys = unambiguous_gazetteer_keys()
    exemptable: dict[str, int] = {}
    try:
        for d in docs:
            its = [i for i in items if i.doc_id == d.doc_id]
            if not its:
                continue
            v, c = _verdicts(its, _texte_doc(d), llm_fn, llm_mode)
            verdicts.update(v)
            for k in cout_total:
                cout_total[k] += c[k]
            exemptable[d.doc_id] = sum(
                1 for name, gtype in _gold_entities(d.gold)
                if (name.lower(), gtype) in exempt_keys)
    except BenchError:
        raise
    except Exception as exc:
        raise BenchError(f"banc interrompu avant l'écriture du rapport : "
                         f"{type(exc).__name__}: {exc}") from exc

    def v_of(i: Item) -> str:
        return verdicts[(i.doc_id, i.name.lower(), i.claimed_type)]["verdict"]

    if quotes is not None:
        quotes.parent.mkdir(parents=True, exist_ok=True)
        quotes.write_text(json.dumps([
            {"doc_id": i.doc_id, "name": i.name, "claimed_type": i.claimed_type, "gold_type": i.gold_type,
             "vrai": i.vrai, **verdicts[(i.doc_id, i.name.lower(), i.claimed_type)]}
            for i in items], indent=2, ensure_ascii=False), encoding="utf-8")
    for v in verdicts.values():
        v.pop("quote", None)

    # Dénominateurs par type revendiqué (fiche #949), plus le global.
    par_type: dict[str, dict] = {}
    for t in sorted(inhouse.ENTITY_LAYER_TYPES):
        its = [i for i in items if i.claimed_type == t]
        vrais = [i for i in its if i.vrai]
        fauxs = [i for i in its if not i.vrai]
        par_type[t] = {
            "items": len(its),
            "type_vrai": len(vrais),
            "faux": len(fauxs),
            "correctes_retenues": sum(1 for i in vrais if v_of(i) == RETENU),
            "correctes_perdues": sum(1 for i in vrais if v_of(i) == REVIEW),
            "correctes_retypees": sum(1 for i in vrais if v_of(i) == RETYPED),
            "fausses_retenues": sum(1 for i in fauxs if v_of(i) == RETENU),
            "fausses_ecartees": sum(1 for i in fauxs if v_of(i) in (REVIEW, RETYPED)),
            "retenues_pour_revue": sum(1 for i in its if v_of(i) == REVIEW),
        }
    glob = {
        "items": len(items),
        "type_vrai": sum(1 for i in items if i.vrai),
        "faux": sum(1 for i in items if not i.vrai),
        "correctes_retenues": sum(p["correctes_retenues"] for p in par_type.values()),
        "correctes_perdues": sum(p["correctes_perdues"] for p in par_type.values()),
        "correctes_retypees": sum(p["correctes_retypees"] for p in par_type.values()),
        "fausses_retenues": sum(p["fausses_retenues"] for p in par_type.values()),
        "fausses_ecartees": sum(p["fausses_ecartees"] for p in par_type.values()),
        "retenues_pour_revue": sum(p["retenues_pour_revue"] for p in par_type.values()),
    }
    cout_total["appels_par_candidat"] = (round(cout_total["appels"] / cout_total["candidats"], 4)
                                         if cout_total["candidats"] else None)

    report = {
        "format": FORMAT,
        "run": run,
        "date": today,
        "gold": {"source": "inhouse", "root": _published_root(gold_root), "documents": len(docs),
                 "items": len(items),
                 "type_vrai": glob["type_vrai"], "faux": glob["faux"]},
        "llm": {"mode": llm_mode, "seed": os.getenv("LLM_SEED", ""),
                "provider": os.getenv("LLM_PROVIDER", ""), "model": os.getenv("VLLM_MODEL", ""),
                "state": MESURE if llm_mode == "auto" else "témoin neutre (passe désactivée)"},
        "critere_adoption": ADOPTION_CRITERE,
        "par_type": par_type,
        "global": glob,
        "cout": cout_total,
        "exemption_gazetteer": {"candidats_exemptables_par_rapport": exemptable,
                                "total_exemptable": sum(exemptable.values()),
                                "part_des_vrais": (round(sum(exemptable.values()) / glob["type_vrai"], 4)
                                                   if glob["type_vrai"] else None)},
        "items": [{"doc_id": i.doc_id, "name": i.name, "claimed_type": i.claimed_type,
                   "categorie": i.categorie, "vrai": i.vrai, "gold_type": i.gold_type,
                   **verdicts[(i.doc_id, i.name.lower(), i.claimed_type)]}
                  for i in items],
    }
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown(report), encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(report, indent=2, ensure_ascii=False),
                                            encoding="utf-8")
    return report


def markdown(report: dict) -> str:
    """Le rapport Markdown du JSON : dénominateurs par type, coût, critère."""
    g = report["gold"]
    c = report["cout"]
    gl = report["global"]
    L = [f"# Banc de mesure — passe 3t, type des entités nommées vérifié avec citation — {report['run']}", "",
         f"Date : {report['date']}. Gold : {g['source']} sous `{g['root']}` — {g['documents']} rapports, "
         f"{g['items']} candidats ({g['type_vrai']} types vrais, {g['faux']} faux).", "",
         f"Bras LLM : `{report['llm']['mode']}` — {report['llm']['state']}. "
         f"Graine : LLM_SEED={report['llm']['seed'] or '(non fixée)'} ; "
         f"provider {report['llm']['provider'] or '-'} / modèle {report['llm']['model'] or '-'} "
         f"(une IP littérale, aucune résolution DNS).", "",
         "MESURE SEULE (issue #949) : aucun `pipeline/` modifié, aucun seuil changé. "
         "`non mesuré` est un état affiché, jamais un score.", "",
         f"**Critère d'adoption fixé avant la mesure** (ADR-0121) : {report['critere_adoption']}.", "",
         "## Dénominateurs par type revendiqué", "",
         "| Type | items | vrais | faux | correctes retenues | correctes perdues (revue) | correctes retypées | "
         "fausses retenues | fausses écartées | retenues pour revue |",
         "|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|"]
    for t, p in report["par_type"].items():
        L.append(f"| {t} | {p['items']} | {p['type_vrai']} | {p['faux']} | {p['correctes_retenues']} | "
                 f"{p['correctes_perdues']} | {p['correctes_retypees']} | {p['fausses_retenues']} | "
                 f"{p['fausses_ecartees']} | {p['retenues_pour_revue']} |")
    L += ["", "## Global", "",
          f"- candidats : {gl['items']} ({gl['type_vrai']} vrais, {gl['faux']} faux)",
          f"- correctes retenues : {gl['correctes_retenues']} ; perdues (retenues pour revue) : "
          f"{gl['correctes_perdues']} ; retypées : {gl['correctes_retypees']}",
          f"- fausses retenues : {gl['fausses_retenues']} ; fausses écartées (revue ou retypées) : "
          f"{gl['fausses_ecartees']}",
          f"- retenues pour revue au total : {gl['retenues_pour_revue']}", "",
          "## Coût", "",
          f"- appels LLM : {c['appels']} (échoués : {c['appels_echoues']}, réponses coupées : "
          f"{c['reponses_coupees']}) — {c['appels_par_candidat']} appel(s)/candidat",
          f"- jetons : {c['jetons_prompt']} prompt + {c['jetons_sortie']} sortie",
          f"- durée de la passe : {c['secondes']} s",
          f"- candidats : {c['candidats']} ; exemptés (gazetteer non ambigu, un id MITRE + un type) : "
          f"{c['exempt']} ; vérifications ok/unparsed/failed : {c['ok']}/{c['unparsed']}/{c['failed']} ; "
          f"held : {c['held']}", "",
          "## Exemption gazetteer (un id MITRE, un type — #949 point 4)", "",
          f"- candidats du gold que l'exemption épargnerait en production : "
          f"{report['exemption_gazetteer']['total_exemptable']} sur {g['type_vrai']} types vrais "
          f"({report['exemption_gazetteer']['part_des_vrais']})",
          "  par rapport : " + ", ".join(
              f"{k}={v}" for k, v in report["exemption_gazetteer"]["candidats_exemptables_par_rapport"].items()),
          "",
          "Les items détaillés (nom, type revendiqué, catégorie, verdict, raison) sont dans le JSON à côté."]
    return "\n".join(L)
