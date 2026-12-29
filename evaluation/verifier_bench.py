"""Banc de mesure des barrières anti-hallucination — issue #960. MESURE SEULE.

Ce module ne modifie aucun pipeline : il appelle les barrières telles quelles
(`pipeline/stage3b_validate.py`, `pipeline/stage3d_verify.py`,
`pipeline/stage3e_consensus.py`) sur un jeu d'items construit à partir du gold,
et publie ce que chacune retient ou rejette.

Un item est une relation (source, type, target) :
  - les relations VRAIES du gold (à retenir) ;
  - des relations FAUSSES fabriquées par des règles déterministes (fonctions
    pures sur des chaînes), chacune avec sa catégorie :
      mauvais_sujet          sujet remplacé par un autre nom d'entité
      mauvais_objet          objet remplacé par un autre nom d'entité
      mauvais_type           type remplacé par un autre type du gold
      sens_inversé           source et cible échangées
      niee_par_le_texte      relation niée par le texte (base : les `negatives` du gold)
      co_mention_sans_lien   deux entités citées ensemble dans une quote, sans lien annoté

Barrières mesurées séparément, sur le texte du document :
  - 3b  `_name_in_text` (pipeline/stage3b_validate.py) — retenu si les deux
    extrémités du triple sont dans le texte ;
  - 3d  `verify_relationships(text, result, llm_fn, ...)` — `llm_fn` est INJECTÉ
    (point d'ancrage du banc) : avec `--llm auto` c'est le vrai `_call_llm`,
    avec `--llm off` la barrière est `non_mesuree` et `llm_fn` n'est jamais
    appelé. Verdicts : retenu (vérifiée avec une quote dans le texte), marqué
    (gardée avec le statut nié ou hypothétique, ADR-0119 : non affirmée), rejeté
    (réfutée), indéterminé (mise de côté pour revue, ADR-0082) ;
  - 3e  `reconcile(primary, secondary)` — `secondary` est produit par un appel
    LLM réel (`--llm auto`) au MÊME modèle, qui liste les relations du texte ; corrobore
    (confiance augmentée) ou non_corroboré (pénalisé : -0.20, observed ->
    reported). `non_mesuree` avec `--llm off`.

L'étape 3f juge des techniques, pas des relations : son banc est `evaluation/ttp_barrier_bench.py`,
avec ses propres paires et son propre tableau.

Un appel sans réponse, ou une réponse illisible, est une `erreur` : ni un rejet ni une mise en revue.
L'item sort du P/R/F1 de la barrière et son nombre est affiché.

Avec `lectures`, les items sont les relations d'un run jugées par des lecteurs (#1022) au lieu des mutations.
Les barrières ensemble, les parts par catégorie et leurs intervalles : `evaluation/verifier_arms_960.py`.

Sortie : JSON (schéma `verifier-bench/3`) + rapport Markdown, avec P/R/F1 par
barrière, comptage par catégorie, matrice barrière × catégorie, et la
re-baseline du F1 relations du code actuel sur le gold (même branche que
`inhouse.score`, triples stricts). `non_mesuree` est un état affiché, jamais
un score : une barrière non mesurée n'a pas de P/R/F1.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import cast

from evaluation import inhouse, metrics
from evaluation import relation_readings_1022 as readings
from models.schemas import STIX_RELATIONSHIP_TYPES

FORMAT = "verifier-bench/3"

# ── Constantes du schéma de sortie (testées par tests/test_verifier_bench.py) ──

CATEGORIE_VRAIE = "relation_vraie"
CATEGORIES_MUTATIONS = ("mauvais_sujet", "mauvais_objet", "mauvais_type", "sens_inversé",
                       "niee_par_le_texte", "co_mention_sans_lien")
CATEGORIES = (CATEGORIE_VRAIE, *CATEGORIES_MUTATIONS)
CATEGORIES_LECTURES = ("lue_juste", "lue_fausse")   # relations d'un run, jugées par des lecteurs (#1022)
BARRIERES = ("3b", "3d", "3e")

RETENU = "retenu"
REJETE = "rejete"
MARQUE = "marque"                  # 3d : kept, but marked denied or hypothetical (ADR-0119): not affirmed
INDETERMINE = "indetermine"        # 3d : claim held for review (ADR-0082), not shipped
CORROBORE = "corrobore"            # 3e : proposed by the secondary extraction too
NON_CORROBORE = "non_corroboré"    # 3e : penalised (confidence -0.20, observed -> reported)
ERREUR = "erreur"                  # no answer, or one that cannot be read: no verdict at all
NON_MESUREE = "non_mesuree"
MESUREE = "mesuree"
NON_MESURE = "non_mesure"

# What each barrier counts as "retained" (everything else it measured counts as
# not retained; a barrier that was not measured has no score at all).
RETENUS = {"3b": {RETENU}, "3d": {RETENU}, "3e": {CORROBORE}}


class BenchError(Exception):
    """A bench input the command refuses to measure silently (empty gold, bad name...)."""


# ── Noms de run / chemins de sortie (liste blanche) ──────────────────────────

_NAME_RE = re.compile(r"[a-z0-9-._]+")


def sanitize_run_name(name: str) -> str:
    """Run name: whitelist [a-z0-9-._] only — no separator, so no traversal (`../x`)."""
    if not _NAME_RE.fullmatch(name) or name in (".", ".."):
        raise BenchError(f"nom de run invalide {name!r} : liste blanche [a-z0-9-._] uniquement")
    return name


def safe_out_path(out: str | Path) -> Path:
    """An output path whose every named component is in [a-z0-9-._]; `../x` is
    refused.  An absolute path keeps its root (not a named component)."""
    p = Path(out)
    parts = p.parts[1:] if p.is_absolute() else p.parts
    for part in parts:
        if part in (".", "..") or not _NAME_RE.fullmatch(part):
            raise BenchError(f"chemin de sortie refusé {str(out)!r} : composants [a-z0-9-._], "
                             "pas de traversal (../x)")
    return p


# ── Jeu d'items : relations vraies + mutations fabriquées par règles ──────────

@dataclass(frozen=True)
class Item:
    doc_id: str
    source: str
    type: str
    target: str
    categorie: str
    vrai: bool
    base: str


def _noms_entites(gold: dict) -> set[str]:
    """Every name an entity of the gold goes by (value + aliases)."""
    noms = {e.get("value", "") for e in gold.get("entities", [])}
    for e in gold.get("entities", []):
        noms.update(e.get("aliases", []))
    return {n for n in noms if n}


def _relations_triees(gold: dict) -> list[dict]:
    return sorted(gold.get("relations", []),
                  key=lambda r: (r.get("source", ""), r.get("type", ""), r.get("target", "")))


def build_items(docs: list[inhouse.InhouseDoc]) -> list[Item]:
    """The bench population: for every report, its true gold relations plus the
    false relations the deterministic rules fabricate from them and from the
    gold's `negatives`.  Pure functions of the gold strings; same gold, same
    items, in a stable order.  No fabricated false relation ever equals a true
    gold triple (issue #1197): every mutation rule skips a candidate that is
    already in the gold's `triples`, as sens_inversé and co_mention_sans_lien
    already did."""
    noms_par_doc = {d.doc_id: _noms_entites(d.gold) for d in docs}
    noms_tous = sorted(set().union(*noms_par_doc.values())) if docs else []
    types_tous = sorted({r.get("type", "") for d in docs for r in d.gold.get("relations", [])} - {""})
    items: list[Item] = []
    vus: set[tuple[str, str, str, str]] = set()

    def add(doc_id: str, s: str, t: str, o: str, categorie: str, vrai: bool, base: str) -> None:
        if not s or not t or not o:
            return
        key = (doc_id, s, t, o)
        if key in vus:
            return
        vus.add(key)
        items.append(Item(doc_id, s, t, o, categorie, vrai, base))

    for d in docs:
        g = d.gold
        triples = {(r["source"], r["type"], r["target"]) for r in g.get("relations", [])}
        noms_doc = sorted(noms_par_doc[d.doc_id])
        noms_hors_doc = sorted(set(noms_tous) - noms_par_doc[d.doc_id])
        rels = _relations_triees(g)
        for i, r in enumerate(rels):
            s, t, o = r["source"], r["type"], r["target"]
            add(d.doc_id, s, t, o, CATEGORIE_VRAIE, True, "relation du gold")
            # mauvais_sujet / mauvais_objet : one item in two takes a name of the
            # report itself (present in the text — 3b cannot catch that), the
            # other a name from another report (usually absent from this text —
            # the profile of a hallucinated name 3b exists to catch).
            for categorie, pool_impair, endpoint in (
                    ("mauvais_sujet", i % 2 == 0, "source"), ("mauvais_objet", i % 2 == 1, "target")):
                pool = [n for n in (noms_doc if pool_impair else noms_hors_doc) if n not in (s, o)]
                if not pool:
                    pool = [n for n in (noms_hors_doc if pool_impair else noms_doc) if n not in (s, o)]
                if not pool:
                    continue
                rep = pool[i % len(pool)]
                cand = (rep, t, o) if endpoint == "source" else (s, t, rep)
                if cand in triples:
                    # issue #1197 : la mutation retomberait sur une relation
                    # vraie du gold — on ne la fabrique pas (comme sens_inversé
                    # et co_mention_sans_lien ci-dessous).
                    continue
                if endpoint == "source":
                    add(d.doc_id, rep, t, o, categorie, False, f"sujet {s!r} remplacé par {rep!r}")
                else:
                    add(d.doc_id, s, t, rep, categorie, False, f"objet {o!r} remplacé par {rep!r}")
            autres_types = [ty for ty in types_tous if ty != t] or ["related-to"]
            nouveau_type = autres_types[i % len(autres_types)]
            if (s, nouveau_type, o) not in triples:  # issue #1197 : idem pour le type
                add(d.doc_id, s, nouveau_type, o, "mauvais_type", False,
                    f"type {t!r} remplacé par {nouveau_type!r}")
            if (o, t, s) not in triples:
                add(d.doc_id, o, t, s, "sens_inversé", False, f"sens inversé de ({s}, {t}, {o})")
            # co_mention_sans_lien : an entity of the report co-mentioned in the
            # relation's own quote, linked to an endpoint with no gold edge.
            quote = (r.get("quote") or "").lower()
            co = sorted(n for n in noms_doc if n not in (s, o) and n.lower() in quote)
            ajoutes = 0
            for e in co:
                for cand in ((e, t, o), (s, t, e)):
                    if cand in triples or ajoutes >= 2:
                        continue
                    avant = len(items)
                    add(d.doc_id, cand[0], cand[1], cand[2], "co_mention_sans_lien", False,
                        f"{e!r} cité dans la quote de ({s}, {t}, {o}) sans lien annoté")
                    if len(items) > avant:  # un triple déjà pris par une autre mutation est ignoré
                        ajoutes += 1
        # niee_par_le_texte : the gold's negative cases are the real base.  A
        # relation negative is a denied triple; a technique negative denies
        # something around the entities its quote names — the pair it names,
        # linked by "uses", is a claim the text does not support.
        for n in g.get("negatives", []):
            base = f"negative {n.get('kind')} {n.get('id') or n.get('triple')} why={n.get('why')}"
            if n.get("kind") == "relation" and isinstance(n.get("triple"), list) and len(n["triple"]) == 3:
                s, t, o = n["triple"]
                add(d.doc_id, s, t, o, "niee_par_le_texte", False, base)
            elif n.get("kind") == "technique":
                quote = (n.get("quote") or "").lower()
                dans = sorted(n for n in noms_doc if n.lower() in quote)
                if len(dans) < 2:
                    continue
                for a, b in ((dans[0], dans[1]), (dans[1], dans[0])):
                    if (a, "uses", b) not in triples:
                        add(d.doc_id, a, "uses", b, "niee_par_le_texte", False, base)
                        break
    return items


def items_lus(data: dict, docs: list[inhouse.InhouseDoc]) -> list[Item]:
    """The relationships of a run as items, right or wrong by the readings of #1022.  An undecidable one is
    left out, and so is one of a report that is not in `docs`."""
    readings.check(data)
    connus = {d.doc_id for d in docs}
    items = []
    for r in data["relations"]:
        if r["document"] not in connus:
            continue
        verdict = readings.final(r)["verdict"]
        if verdict != "undecidable":
            s, t, o = r["triple"]
            vrai = verdict == "right"
            categorie = CATEGORIES_LECTURES[0 if vrai else 1]
            items.append(Item(r["document"], s, t, o, categorie, vrai, f"lecture {r['id']}"))
    return items


# ── Mesure par barrière ─────────────────────────────────────────────────────────

def _texte_doc(doc: inhouse.InhouseDoc) -> str:
    """The document's text, as Stage 1 reads it (the bench never re-chunks)."""
    from pipeline.stage1_ingestion import ingest

    try:
        return ingest(str(doc.source))
    except Exception as exc:
        raise BenchError(f"{doc.doc_id}: texte du source illisible ({type(exc).__name__}: {exc})") from exc


def modele_document():
    """The real model call for a whole report.  Without this limit `_call_llm` cuts the prompt at LLM_MAX_PROMPT_LENGTH
    (one chunk): on a long report the claims and the answer format, which come last, were never sent."""
    from functools import partial

    from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH, _call_llm

    return partial(_call_llm, max_prompt_length=_DOC_MAX_PROMPT_LENGTH)


@lru_cache(maxsize=4)
def _refange(texte: str) -> str:
    from pipeline.stage2_extraction import refang

    return refang(texte).lower()


def nom_dans_texte(nom: str, texte: str) -> bool:
    """As Stage 3b looks for the end of a relationship: in the text, or whole in the refanged text (the text says
    evil[.]com, the relationship evil.com)."""
    from pipeline.stage3b_validate import _name_in_text

    return bool(nom) and (_name_in_text(nom, texte) or bool(
        re.search(r"(?<!\w)" + re.escape(nom.lower()) + r"(?!\w)", _refange(texte))))


def _verdict_3b(item: Item, texte: str) -> str:
    """Stage 3b as the issue scopes it: both ends of the triple are in the document text."""
    return RETENU if nom_dans_texte(item.source, texte) and nom_dans_texte(item.target, texte) else REJETE


# The reasons Stage 3d gives when the model did not answer, or not readably.
# A claim the answer skipped, or gave no true/false for, was not judged either.
_PANNES_3D = {"verification call failed", "verification answer unparseable",
              "verification answer silent on this claim", "verification gave no true/false verdict"}


def _verdicts_3d(items: list[Item], texte: str, llm_fn,
                 hold: bool | None = None) -> dict[tuple[str, str, str, str], str]:
    """Stage 3d on one document's whole item list, one call per batch of claims
    (STIX_VERIFY_BATCH_SIZE), exactly as the orchestrator runs it on the
    document-level pass.  `llm_fn` is injected — the bench's anchor point.
    `hold` is the option of #670 (hold_non_statement); None reads the setting."""
    from models.schemas import AssertionModality, AssertionPolarity, EvidenceLabel
    from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH, LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3d_verify import verify_relationships

    rels = [RelationshipExtracted(source_value=i.source, relationship_type=i.type,
                                  target_value=i.target, confidence=0.8,
                                  evidence_label=EvidenceLabel.OBSERVED) for i in items]
    out = cast(LLMEnrichmentResult, verify_relationships(
        texte, LLMEnrichmentResult(relationships=rels), llm_fn,
        enabled=True, max_prompt_chars=_DOC_MAX_PROMPT_LENGTH, document=True, hold_non_statement=hold))
    retenus = {(r.source_value, r.relationship_type, r.target_value) for r in out.relationships}
    marques = {(r.source_value, r.relationship_type, r.target_value) for r in out.relationships
               if r.assertion.polarity == AssertionPolarity.DENIED
               or r.assertion.modality == AssertionModality.HYPOTHETICAL}
    indeter = {(r.source_value, r.relationship_type, r.target_value) for r in out.rel_review}
    pannes = {(r.source_value, r.relationship_type, r.target_value) for r in out.rel_review
              if getattr(r, "reason", None) in _PANNES_3D}
    return {(i.doc_id, i.source, i.type, i.target): (MARQUE if (i.source, i.type, i.target) in marques
                                                      else RETENU if (i.source, i.type, i.target) in retenus
                                                      else ERREUR if (i.source, i.type, i.target) in pannes
                                                      else INDETERMINE if (i.source, i.type, i.target) in indeter
                                                      else REJETE)
            for i in items}


_SECONDARY_SYSTEM = """\
You are a Cyber Threat Intelligence (CTI) expert. You extract only what the text states."""

# The JSON example below is literal output text: its braces are escaped ({{ }}) so
# `str.format` (pipeline.llm_parse.fit_text_kept) does not read them as fields —
# only {text} is a placeholder left to it.
_SECONDARY_TEMPLATE = """\
Text excerpt:
---
{text}
---

List every relationship the text explicitly states between two named entities
(threat actors, malware families, tools, campaigns, IoCs).
"type" is one of: {types}.
Return ONLY a JSON array, one object per relationship, no surrounding text:
[{{"source": "APT29", "type": "uses", "target": "SUNBURST"}}, ...]""".replace(
    "{types}", ", ".join(sorted(STIX_RELATIONSHIP_TYPES)))


def _extraction_secondaire(texte: str, llm_fn) -> list | None:
    """The secondary extraction of Stage 3e, as one real LLM call through the injected
    `llm_fn`: the relationships the text states, listed by the same model without
    seeing the claims; None when there is no answer or it cannot be read."""
    from pipeline.llm_parse import JsonScan, ScanExhausted, fit_report
    from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH, RelationshipExtracted

    prompt, rule = fit_report(_SECONDARY_TEMPLATE, texte, _DOC_MAX_PROMPT_LENGTH)
    raw = llm_fn(f"{_SECONDARY_SYSTEM}\n\n{rule}", prompt)
    if not raw:
        return None
    scan = JsonScan(raw)
    for i, ch in enumerate(raw):
        if ch != "[":
            continue
        try:
            arr, _ = scan.decode(i)
        except json.JSONDecodeError:
            continue
        except ScanExhausted:
            return None
        if not isinstance(arr, list):
            continue
        out = []
        for it in arr:
            if (isinstance(it, dict)
                    and all(isinstance(it.get(k), str) and it.get(k) for k in ("source", "type", "target"))):
                out.append(RelationshipExtracted(source_value=it["source"], relationship_type=it["type"],
                                                 target_value=it["target"]))
        if arr and not out:
            continue                          # "[1]", or objects of another form: not the answer
        return out
    return None


def _verdicts_3e(items: list[Item], texte: str, llm_fn) -> dict[tuple[str, str, str, str], str]:
    """Stage 3e: `reconcile(primary, secondary)` with the secondary built by a
    real LLM call (--llm auto).  reconcile never deletes: a claim the secondary
    also proposed is corroborated (confidence boosted), any other is penalised
    (confidence -0.20, observed downgraded to reported) — the bench reads the
    penalty as the barrier not retaining the claim."""
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3e_consensus import reconcile

    proposees = _extraction_secondaire(texte, llm_fn)
    if proposees is None:
        return {(i.doc_id, i.source, i.type, i.target): ERREUR for i in items}
    secondary = LLMEnrichmentResult(relationships=proposees)
    primary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=i.source, relationship_type=i.type,
                             target_value=i.target, confidence=0.8,
                             evidence_label=EvidenceLabel.OBSERVED) for i in items])
    out = reconcile(primary, secondary)
    base = {(r.source_value, r.relationship_type, r.target_value):
            (CORROBORE if r.confidence > 0.8 else NON_CORROBORE) for r in out.relationships}
    return {(i.doc_id, i.source, i.type, i.target):
            base.get((i.source, i.type, i.target), NON_CORROBORE) for i in items}


# ── Re-baseline : F1 relations du code actuel sur le gold ──────────────────────

def re_baseline(runs_root: Path | None, docs: list[inhouse.InhouseDoc]) -> dict:
    """The current code's relation F1 on the gold, from the latest recorded in-house
    run — the exact relations branch of `inhouse.score` (lines 139-146):
    `bundle_relations` when the run recorded a bundle, else Stage 3's own
    relationships, strict triples via `metrics.score_relations`.  When no run is
    recorded the state is `non_mesure` with the reason — never a silent 0."""
    if runs_root is None or not runs_root.is_dir():
        return {"state": NON_MESURE, "raison": f"aucun run enregistré sous {runs_root}"}
    runs = [d for d in sorted(runs_root.iterdir())
            if d.is_dir() and (d / "run.json").is_file() and (d / "docs").is_dir()]
    if not runs:
        return {"state": NON_MESURE, "raison": f"aucun run avec run.json et docs/ sous {runs_root}"}
    latest = max(runs, key=lambda d: (d / "run.json").stat().st_mtime)
    gold = {d.doc_id: d for d in docs if "relations" in d.layers}
    total = metrics.Counts()
    scored = 0
    failed: list[str] = []
    recorded: set[str] = set()
    for p in sorted((latest / "docs").glob("*.json")):
        pred = json.loads(p.read_text(encoding="utf-8"))
        recorded.add(p.stem)
        d = gold.get(p.stem)
        if d is None:
            continue
        if "error" in pred:
            failed.append(p.stem)
            continue
        shipped = pred.get("bundle_relations")
        pred_r = {(r["source"], r["type"], r["target"])
                  for r in (shipped if shipped is not None else pred.get("relations", []))}
        # Stated relations only (issue #933): the re-baseline follows the primary
        # metric, relations.stated — enrichments belong to with_enrichment.
        gold_r = {(r["source"], r["type"], r["target"]) for r in inhouse.stated_relations(d.gold)}
        total = total + metrics.score_relations(pred_r, gold_r)["strict"]
        scored += 1
    return {"state": MESUREE, "run": latest.name, "documents": scored,
            "documents_failed": sorted(failed),
            "documents_missing": sorted(set(gold) - recorded),
            "relations": total.as_dict(),
            "note": "même branche relations que inhouse.score, côté stated (triples stricts, "
                    "bundle_relations si le run en a; enrichments exclus, issue #933)"}


# ── Le banc ───────────────────────────────────────────────────────────────────

def run_bench(*, gold_root: Path | None = None, llm_mode: str = "off", limit: int | None = None,
              out_path: str | Path | None = None, run_name: str | None = None,
              llm_fn=None, runs_root: Path | None = None, today: str | None = None,
              lectures: dict | None = None) -> dict:
    """Measure the barriers on the gold and (optionally) write the JSON + Markdown
    report.  Returns the report dict.  `lectures` (a readings file of #1022) replaces the
    mutations by the relationships of a run.  Raises BenchError — never a silent zero —
    when the gold is empty/absent, a name/path is invalid, or the measurement
    crashes before the report is written (the CLI then exits non-zero and no
    report file appears)."""
    if llm_mode not in ("off", "auto"):
        raise BenchError(f"mode llm inconnu {llm_mode!r} (off|auto)")
    if llm_mode == "auto" and llm_fn is None:
        raise BenchError("--llm auto exige un llm_fn réel à injecter dans 3d/3e")
    if gold_root is None:
        gold_root = inhouse.ROOT
    all_docs = inhouse.load(gold_root)
    if not all_docs:
        raise BenchError(f"pas de gold sous {gold_root} (aucun dossier avec source.* et gold.json "
                         "à status gold) : rien à mesurer, aucun F1 publié")
    docs = all_docs[:limit] if limit else all_docs
    today = today or date.today().isoformat()
    run = sanitize_run_name(run_name or f"verifier-bench-{today}")
    out = safe_out_path(out_path) if out_path is not None else None

    textes = {d.doc_id: _texte_doc(d) for d in docs}
    if lectures is not None:
        absents = sorted({r["document"] for r in lectures["relations"]} - {d.doc_id for d in all_docs})
        if absents:
            raise BenchError(f"rapports des lectures absents du gold : {', '.join(absents)}")
    items = items_lus(lectures, docs) if lectures is not None else build_items(docs)
    categories = CATEGORIES_LECTURES if lectures is not None else CATEGORIES
    if not items:
        raise BenchError(f"le gold sous {gold_root} n'a aucune relation : rien à mesurer")

    verdicts: dict[str, dict] = {b: {} for b in BARRIERES}
    durees: dict[str, list[float]] = {"3d": [], "3e": []}

    def compteur(barriere: str):
        def appel(system: str, user: str) -> str:
            debut = time.monotonic()
            try:
                return llm_fn(system, user)
            finally:
                durees[barriere].append(time.monotonic() - debut)
        return appel

    try:
        for d in docs:
            its = [i for i in items if i.doc_id == d.doc_id]
            if not its:
                continue
            texte = textes[d.doc_id]
            for i in its:
                verdicts["3b"][(i.doc_id, i.source, i.type, i.target)] = _verdict_3b(i, texte)
            if llm_mode == "auto":
                for key, v in _verdicts_3d(its, texte, compteur("3d")).items():
                    verdicts["3d"][key] = v
                for key, v in _verdicts_3e(its, texte, compteur("3e")).items():
                    verdicts["3e"][key] = v
            else:
                # --llm off (CI) : 3d/3e are a displayed state, never a score, and
                # llm_fn is never called.
                for i in its:
                    verdicts["3d"][(i.doc_id, i.source, i.type, i.target)] = NON_MESUREE
                    verdicts["3e"][(i.doc_id, i.source, i.type, i.target)] = NON_MESUREE
    except BenchError:
        raise
    except Exception as exc:
        # A crash mid-measurement must never look like a finished bench with no
        # report: name it and let the CLI exit non-zero (BenchError -> exit 2).
        raise BenchError(f"banc interrompu avant l'écriture du rapport : "
                         f"{type(exc).__name__}: {exc}") from exc

    def verdict(b: str, i: Item) -> str:
        return verdicts[b][(i.doc_id, i.source, i.type, i.target)]

    def retenu(b: str, i: Item) -> bool:
        return verdict(b, i) in RETENUS[b]

    barrieres: dict[str, dict] = {}
    for b in BARRIERES:
        if llm_mode == "off" and b in ("3d", "3e"):
            barrieres[b] = {"state": NON_MESUREE}
            continue
        c = metrics.Counts()
        for i in items:
            if verdict(b, i) == ERREUR:
                continue
            if i.vrai and retenu(b, i):
                c.tp += 1
            elif not i.vrai and retenu(b, i):
                c.fp += 1
            elif i.vrai:
                c.fn += 1
        barrieres[b] = {"state": MESUREE, "counts": c.as_dict(),
                        "erreurs": sum(1 for i in items if verdict(b, i) == ERREUR),
                        "appels": len(durees.get(b, [])), "secondes": round(sum(durees.get(b, [])), 1)}

    par_categorie = {cat: {"total": sum(1 for i in items if i.categorie == cat),
                           "vrai": sum(1 for i in items if i.categorie == cat and i.vrai),
                           "fausse": sum(1 for i in items if i.categorie == cat and not i.vrai)}
                     for cat in categories}
    matrice: dict[str, dict | None] = {}
    for b in BARRIERES:
        if barrieres[b]["state"] != MESUREE:
            matrice[b] = None
            continue
        matrice[b] = {cat: {"retenu": sum(1 for i in items if i.categorie == cat and retenu(b, i)),
                            "non_retenu": sum(1 for i in items if i.categorie == cat and not retenu(b, i)
                                              and verdict(b, i) != ERREUR),
                            "erreur": sum(1 for i in items if i.categorie == cat and verdict(b, i) == ERREUR)}
                      for cat in categories}

    items_out = [{"doc_id": i.doc_id, "source": i.source, "type": i.type, "target": i.target,
                  "categorie": i.categorie, "vrai": i.vrai, "base": i.base,
                  "verdicts": {b: verdicts[b][(i.doc_id, i.source, i.type, i.target)] for b in BARRIERES}}
                 for i in items]

    report = {
        "format": FORMAT,
        "run": run,
        "date": today,
        "gold": {"source": "inhouse", "root": str(gold_root), "documents": len(docs),
                 "items": len(items),
                 "relations_vraies": sum(1 for i in items if i.vrai),
                 "mutations": sum(1 for i in items if not i.vrai),
                 "negatives": sum(len(d.gold.get("negatives", [])) for d in all_docs)},
        "llm": {"mode": llm_mode, "appels": sum(len(d) for d in durees.values())},
        "barrieres": barrieres,
        "par_categorie": par_categorie,
        "matrice": matrice,
        "items": items_out,
        "re_baseline": re_baseline(runs_root, all_docs),
    }

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown(report), encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(report, indent=2, ensure_ascii=False),
                                            encoding="utf-8")
    return report


# ── Rapport Markdown ─────────────────────────────────────────────────────────

def markdown(report: dict) -> str:
    """The Markdown report of a bench JSON: P/R/F1 per barrier, counts per
    category, barrier × category matrix, re-baseline — `non mesuré` shown as a
    state, never as a score."""
    g = report["gold"]
    L = [f"# Banc de mesure des barrières anti-hallucination — {report['run']}", "",
         f"Date : {report['date']}. Gold : {g['source']} sous `{g['root']}` — {g['documents']} rapports, "
         f"{g['items']} items ({g['relations_vraies']} relations vraies, {g['mutations']} mutations), "
         f"{g['negatives']} cas negatives. Mode LLM : `{report['llm']['mode']}` "
         f"({report['llm']['appels']} appel(s)).", "",
         "MESURE SEULE (issue #960) : aucun `pipeline/` modifié, aucun seuil changé, aucun changement de "
         "bundle. Une barrière `non mesurée` est un état affiché, jamais un score.", "",
         "## P/R/F1 par barrière", "",
         "Retenu = la barrière laisse passer la relation (3b : les deux extrémités dans le texte ; "
         "3d : vérifiée avec une quote dans le texte ; 3e : trouvée aussi par une seconde extraction du même "
         "modèle). Marqué nié ou hypothétique (3d, ADR-0119), "
         "indéterminé (3d, ADR-0082) et non corroboré (3e) comptent comme non retenus. "
         "Une erreur (pas de réponse, ou illisible) ne compte pas.", "",
         "| Barrière | État | TP | FP | FN | Précision | Rappel | F1 | Erreurs | Appels | Secondes |",
         "|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|"]
    for b in BARRIERES:
        e = report["barrieres"][b]
        if e["state"] != MESUREE:
            L.append(f"| {b} | non mesurée | – | – | – | – | – | – | – | – | – |")
        else:
            c = e["counts"]
            L.append(f"| {b} | mesurée | {c['tp']} | {c['fp']} | {c['fn']} | {c['precision']:.3f} "
                     f"| {c['recall']:.3f} | {c['f1']:.3f} | {e['erreurs']} | {e['appels']} | {e['secondes']:.0f} |")
    L += ["", "## Comptage par catégorie", "",
          "| Catégorie | total | vraies | fausses |", "|---|--:|--:|--:|"]
    for cat, c in report["par_categorie"].items():
        L.append(f"| {cat} | {c['total']} | {c['vrai']} | {c['fausse']} |")
    L += ["", "## Matrice barrière × catégorie (retenus / non retenus)", ""]
    cols = [b for b in BARRIERES if report["matrice"][b] is not None]
    L.append("| Catégorie | " + " | ".join(f"{b} retenu | {b} non retenu" for b in cols) + " |")
    L.append("|---|" + "---|" * (2 * len(cols)))
    for cat in report["par_categorie"]:
        row = [f"| {cat} "]
        for b in cols:
            m = report["matrice"][b][cat]
            row.append(f"| {m['retenu']} | {m['non_retenu']} ")
        L.append("".join(row) + "|")
    for b in BARRIERES:
        if report["matrice"][b] is None:
            L.append("")
            L.append(f"Barrière {b} : non mesurée (`--llm {report['llm']['mode']}`) — aucun comptage.")
    rb = report["re_baseline"]
    L += ["", "## Re-baseline — F1 relations du code actuel sur le gold", ""]
    if rb["state"] == MESUREE:
        c = rb["relations"]
        L.append(f"**Mesuré** — run `{rb['run']}`, {rb['documents']} rapports scorés "
                 f"(échoués : {len(rb['documents_failed'])}, sans résultat : {len(rb['documents_missing'])}). "
                 f"Relations stricts : TP {c['tp']}, FP {c['fp']}, FN {c['fn']} — "
                 f"P {c['precision']:.3f}, R {c['recall']:.3f}, **F1 {c['f1']:.3f}**.")
        L.append("")
        L.append(f"_{rb['note']}._")
    else:
        L.append(f"**Non mesuré** — {rb['raison']}. Aucun chiffre de F1 n'est publié pour cette exécution.")
    L += ["", "## Par document", "",
          "| Rapport | items | 3b retenus | 3d retenus | 3e retenus |", "|---|--:|--:|--:|--:|"]
    for doc_id in sorted({i["doc_id"] for i in report["items"]}):
        its = [i for i in report["items"] if i["doc_id"] == doc_id]
        b3 = sum(1 for i in its if i["verdicts"]["3b"] == RETENU)
        d3 = ("non mesurée" if report["barrieres"]["3d"]["state"] != MESUREE
              else sum(1 for i in its if i["verdicts"]["3d"] == RETENU))
        e3 = ("non mesurée" if report["barrieres"]["3e"]["state"] != MESUREE
              else sum(1 for i in its if i["verdicts"]["3e"] == CORROBORE))
        L.append(f"| {doc_id} | {len(its)} | {b3} | {d3} | {e3} |")
    L += ["", "Les items détaillés (triple, catégorie, verdicts) sont dans le JSON à côté de ce rapport.", ""]
    return "\n".join(L)
