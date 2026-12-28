"""Banc de mesure des VARIANTES DE FORME de la vérification 3d — issue #962.

Chaque variante est mesurée UNE À LA FOIS, sur le même échantillon d'items
que le témoin neutre (mêmes items, même graine LLM, variante désactivée) :

  temoin            aucune variante (STIX_VERIFY_BATCH_SIZE seul, défaut)
  batch:<n>         taille de lot n (40/10/5/1) — coût en appels
  cite_first        citation + justification AVANT le verdict
  blind             question à l'aveugle, comparée par le code (non retrouvé → revue)
  multiclass        verdict à 4 classes (supported/denied/hypothetical/unsupported)
  paragraph_first   passage restreint au paragraphe de citation, puis élargissement
  temoin_3e         consensus 3e tel quel (-0.20 en cas de désaccord)
  consensus_review  3e : désaccord → revue (rel_review) au lieu de -0.20

Le banc réutilise le jeu d'items du banc du vérificateur (issue #960,
evaluation/verifier_bench.py) : relations vraies du gold + mutations
déterministes par catégorie de relation fausse.  Sous-échantillonnage
déterministe (seed) pour tenir le coût en appels : par document, au plus
`cap_vrai` relations vraies et `cap_mut` items par catégorie de mutation.

MESURE + variantes opt-in : aucun default changé ici.  `python -m
evaluation.verify3d_forms --llm auto` mesure avec le vrai `_call_llm`
(LLM_SEED fixé → même graine pour le témoin et chaque variante) ;
`--llm off` (défaut, CI) ne mesure rien et n'appelle jamais llm_fn.

Sortie : JSON (schéma `verify3d-forms/1`) + rapport Markdown publiés dans
`docs/eval/`, avec par variante et par catégorie de relation fausse ce qui
est arrêté (non retenu) et le coût en appels.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import cast

from evaluation import inhouse
from evaluation import verifier_bench as vb

FORMAT = "verify3d-forms/1"

# Repo root, to publish the gold root as a repo-relative path: a report written
# under docs/eval must never carry the machine's absolute path.
REPO_ROOT = Path(__file__).resolve().parent.parent


def _published_gold_root(gold_root: Path) -> str:
    """The gold root as the report publishes it: relative to the repo when it
    lives under it ("data/eval/inhouse"), "<hors du dépôt>" when it does not —
    never an absolute machine path.  Deliberately lexical (no resolve()): in a
    worktree `data/` is a symlink to the main checkout, and resolving it would
    publish that other machine path."""
    root = gold_root if gold_root.is_absolute() else REPO_ROOT / gold_root
    try:
        return root.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return "<hors du dépôt>"

MESUREE = vb.MESUREE
NON_MESUREE = vb.NON_MESUREE
RETENU = vb.RETENU
REJETE = vb.REJETE
INDETERMINE = vb.INDETERMINE

# 3d forms measured one at a time; the witness ("temoin") is always measured
# on the same sample with every form off.
FORMS_3D = ("cite_first", "blind", "multiclass", "paragraph_first")
# 3e forms: the witness is the current behaviour (-0.20), the variant sends a
# disagreement to review.
FORMS_3E = ("consensus_review",)


@dataclass(frozen=True)
class FormItem:
    """One bench item plus the gold quote of its base relation (the extraction
    citation paragraph_first restricts to), empty for fabricated mutations."""
    doc_id: str
    source: str
    type: str
    target: str
    categorie: str
    vrai: bool
    base: str
    quote: str


class FormsBenchError(Exception):
    """A bench input the command refuses to measure silently."""


def subsample(docs: list[inhouse.InhouseDoc], items: list[vb.Item], *,
              cap_vrai: int, cap_mut: int, seed: int) -> list[FormItem]:
    """The measured sample: per document, at most `cap_vrai` true relations and
    `cap_mut` items of each false category, drawn with `random.Random(seed)` —
    same gold + same seed, same sample (the witness shares it)."""
    quotes: dict[tuple[str, str, str, str], str] = {}
    for d in docs:
        for r in d.gold.get("relations", []):
            quotes[(d.doc_id, r.get("source", ""), r.get("type", ""), r.get("target", ""))] = r.get("quote", "") or ""
    # Deterministic subsample, not a security draw: the same seed must give the
    # same sample so the witness and every variant share it.
    rng = random.Random(seed)  # noqa: S311
    by_doc_cat: dict[tuple[str, str], list[vb.Item]] = {}
    for it in items:
        by_doc_cat.setdefault((it.doc_id, it.categorie), []).append(it)
    out: list[FormItem] = []
    for (_doc_id, cat), group in sorted(by_doc_cat.items()):
        cap = cap_vrai if cat == vb.CATEGORIE_VRAIE else cap_mut
        chosen = group if len(group) <= cap else rng.sample(group, cap)
        for it in sorted(chosen, key=lambda i: (i.source, i.type, i.target)):
            out.append(FormItem(it.doc_id, it.source, it.type, it.target, it.categorie, it.vrai,
                                it.base, quotes.get((it.doc_id, it.source, it.type, it.target), "")))
    return out


def _verdicts_3d(items: list[FormItem], texte: str, llm_fn, **form) -> tuple[dict, int]:
    """Stage 3d on one document's items, exactly as the orchestrator's
    document-level pass runs it, with one form variant switched on.  Returns
    (verdicts by item key, calls made)."""
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH, LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3d_verify import verify_relationships

    appels = 0

    def compteur(system: str, user: str) -> str:
        nonlocal appels
        appels += 1
        return llm_fn(system, user)

    rels = [RelationshipExtracted(source_value=i.source, relationship_type=i.type,
                                  target_value=i.target, confidence=0.8,
                                  evidence_label=EvidenceLabel.OBSERVED,
                                  evidence_text=i.quote or None) for i in items]
    out = cast(LLMEnrichmentResult, verify_relationships(
        texte, LLMEnrichmentResult(relationships=rels), compteur,
        enabled=True, max_prompt_chars=_DOC_MAX_PROMPT_LENGTH, document=True, **form))
    retenus = {(r.source_value, r.relationship_type, r.target_value) for r in out.relationships}
    indeter = {(r.source_value, r.relationship_type, r.target_value) for r in out.rel_review}
    verdicts = {(i.doc_id, i.source, i.type, i.target):
                (RETENU if (i.source, i.type, i.target) in retenus
                 else INDETERMINE if (i.source, i.type, i.target) in indeter
                 else REJETE)
                for i in items}
    return verdicts, appels


def _verdicts_3e(items: list[FormItem], texte: str, llm_fn, *, disagree_review: bool) -> tuple[dict, int]:
    """Stage 3e on one document's items: one real secondary extraction call,
    then `reconcile` with the variant on or off.  corrobore → retenu,
    non corroboré → rejete, envoyé en revue → indetermine."""
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3e_consensus import reconcile

    appels = 0

    def compteur(system: str, user: str) -> str:
        nonlocal appels
        appels += 1
        return llm_fn(system, user)

    secondary = LLMEnrichmentResult(relationships=vb._extraction_secondaire(texte, compteur) or [])
    primary = LLMEnrichmentResult(relationships=[
        RelationshipExtracted(source_value=i.source, relationship_type=i.type,
                              target_value=i.target, confidence=0.8,
                              evidence_label=EvidenceLabel.OBSERVED) for i in items])
    out = reconcile(primary, secondary, disagree_review=disagree_review)
    corrobores = {(r.source_value, r.relationship_type, r.target_value)
                  for r in out.relationships if r.confidence > 0.8}
    en_revue = {(r.source_value, r.relationship_type, r.target_value) for r in out.rel_review}
    return {(i.doc_id, i.source, i.type, i.target):
            (RETENU if (i.source, i.type, i.target) in corrobores
             else INDETERMINE if (i.source, i.type, i.target) in en_revue
             else REJETE)
            for i in items}, appels


def _aggregate(items: list[FormItem], verdicts: dict, appels: int) -> dict:
    par_categorie: dict[str, dict] = {}
    for cat in vb.CATEGORIES:
        its = [i for i in items if i.categorie == cat]
        par_categorie[cat] = {
            "total": len(its),
            "retenu": sum(1 for i in its if verdicts[(i.doc_id, i.source, i.type, i.target)] == RETENU),
            "indetermine": sum(1 for i in its if verdicts[(i.doc_id, i.source, i.type, i.target)] == INDETERMINE),
            "rejete": sum(1 for i in its if verdicts[(i.doc_id, i.source, i.type, i.target)] == REJETE),
        }
    fausses = [i for i in items if not i.vrai]
    return {
        "state": MESUREE,
        "appels": appels,
        "items_total": len(items),
        "par_categorie": par_categorie,
        "fp_arretees": sum(1 for i in fausses
                           if verdicts[(i.doc_id, i.source, i.type, i.target)] != RETENU),
        "fp_total": len(fausses),
        "vraies_retenues": sum(1 for i in items if i.vrai
                               and verdicts[(i.doc_id, i.source, i.type, i.target)] == RETENU),
        "vraies_total": sum(1 for i in items if i.vrai),
    }


def measure(*, gold_root: Path | None = None, docs: tuple[str, ...] | None = None,
            cap_vrai: int = 6, cap_mut: int = 4, seed: int = 962,
            batch_sizes: tuple[int, ...] = (40, 10, 5, 1),
            llm_mode: str = "off", llm_fn=None, run_name: str | None = None,
            today: str | None = None, out_path: str | Path | None = None,
            variants: tuple[str, ...] | None = None) -> dict:
    """Measure every form variant once, each against the witness on the same
    sample.  Returns the report dict; writes Markdown + JSON when `out_path`
    is given.  With llm_mode="off" nothing is measured and llm_fn is never
    called (CI)."""
    if llm_mode == "off":
        if llm_fn is not None and not callable(llm_fn):
            raise FormsBenchError("llm_fn non appelable")
    elif llm_mode not in ("auto", "stub"):
        raise FormsBenchError(f"mode llm inconnu {llm_mode!r} (off|auto|stub)")
    elif llm_fn is None:
        raise FormsBenchError(f"--llm {llm_mode} exige un llm_fn à injecter")
    gold_root = gold_root or inhouse.ROOT
    all_docs = inhouse.load(gold_root)
    if not all_docs:
        raise FormsBenchError(f"pas de gold sous {gold_root} : rien à mesurer")
    if docs:
        wanted = set(docs)
        all_docs = [d for d in all_docs if d.doc_id in wanted]
        missing = wanted - {d.doc_id for d in all_docs}
        if missing:
            raise FormsBenchError(f"documents inconnus du gold : {sorted(missing)}")
    if not all_docs:
        raise FormsBenchError("aucun document retenu pour l'échantillon")
    today = today or date.today().isoformat()
    run = vb.sanitize_run_name(run_name or f"verify3d-forms-{today}")

    items_all = vb.build_items(all_docs)
    sample = subsample(all_docs, items_all, cap_vrai=cap_vrai, cap_mut=cap_mut, seed=seed)
    if not sample:
        raise FormsBenchError("l'échantillon est vide : rien à mesurer")
    textes = {d.doc_id: vb._texte_doc(d) for d in all_docs}
    by_doc: dict[str, list[FormItem]] = {}
    for it in sample:
        by_doc.setdefault(it.doc_id, []).append(it)

    results: dict[str, dict] = {}
    item_verdicts: dict[str, dict] = {}
    total_appels = 0

    def run_variant(name: str, fn) -> None:
        nonlocal total_appels
        if llm_mode == "off":
            results[name] = {"state": NON_MESUREE, "appels": 0, "items_total": len(sample)}
            return
        verdicts: dict = {}
        appels = 0
        for doc_id in sorted(by_doc):
            v, n = fn(by_doc[doc_id], textes[doc_id])
            verdicts.update(v)
            appels += n
        total_appels += appels
        results[name] = _aggregate(sample, verdicts, appels)
        item_verdicts[name] = {f"{k[0]}|{k[1]}|{k[2]}|{k[3]}": val for k, val in verdicts.items()}

    def form_3d(**form):
        def fn(its, texte):
            return _verdicts_3d(its, texte, llm_fn, **form)
        return fn

    # The witness: every form off, default batch size.
    wanted_variants: set[str] | None = set(variants) if variants else None

    def wanted_or(name: str) -> bool:
        return wanted_variants is None or name in wanted_variants

    if wanted_or("temoin"):
        run_variant("temoin", form_3d(batch_size=batch_sizes[0] if batch_sizes else 40))
    for n in batch_sizes:
        if n == (batch_sizes[0] if batch_sizes else 40):
            continue  # the witness already measured it
        if wanted_or(f"batch:{n}"):
            run_variant(f"batch:{n}", form_3d(batch_size=n))
    if wanted_or("cite_first"):
        run_variant("cite_first", form_3d(cite_first=True))
    if wanted_or("blind"):
        run_variant("blind", form_3d(blind=True))
    if wanted_or("multiclass"):
        run_variant("multiclass", form_3d(multiclass=True))
    if wanted_or("paragraph_first"):
        run_variant("paragraph_first", form_3d(paragraph_first=True))
    if wanted_or("blind_paragraph"):
        # the retained combination candidate: blind question + restricted passage
        run_variant("blind_paragraph", form_3d(blind=True, paragraph_first=True))

    def form_3e(disagree_review: bool):
        def fn(its, texte):
            return _verdicts_3e(its, texte, llm_fn, disagree_review=disagree_review)
        return fn

    if wanted_or("temoin_3e"):
        run_variant("temoin_3e", form_3e(False))
    if wanted_or("consensus_review"):
        run_variant("consensus_review", form_3e(True))

    report = {
        "format": FORMAT,
        "run": run,
        "date": today,
        "llm": {"mode": llm_mode, "seed": seed, "appels": total_appels},
        "sample": {
            "gold_root": _published_gold_root(gold_root),
            "seed": seed,
            "cap_vrai": cap_vrai,
            "cap_mut": cap_mut,
            "documents": sorted(by_doc),
            "items": len(sample),
            "par_categorie": {cat: sum(1 for i in sample if i.categorie == cat) for cat in vb.CATEGORIES},
            "batch_sizes": list(batch_sizes),
        },
        "variants": results,
        "items": [{"doc_id": i.doc_id, "source": i.source, "type": i.type, "target": i.target,
                   "categorie": i.categorie, "vrai": i.vrai, "base": i.base,
                   "verdicts": {name: item_verdicts.get(name, {}).get(f"{i.doc_id}|{i.source}|{i.type}|{i.target}",
                                                                        NON_MESUREE)
                                for name in results}}
                  for i in sample],
    }
    if out_path is not None:
        out = vb.safe_out_path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown(report), encoding="utf-8")
        out.with_suffix(".json").write_text(json.dumps(report, indent=2, ensure_ascii=False),
                                            encoding="utf-8")
    return report


def markdown(report: dict) -> str:
    """The Markdown report: per variant, per false-relation category, what is
    stopped (not retained) and the cost in calls; the witness row included."""
    s = report["sample"]
    L = [f"# Variantes de forme de la vérification 3d — {report['run']}", "",
         f"Date : {report['date']}. Échantillon : {len(s['documents'])} rapports "
         f"({', '.join(s['documents'])}), {s['items']} items, seed {s['seed']}, "
         f"cap vrai={s['cap_vrai']} / mutation={s['cap_mut']} par catégorie et par document. "
         f"Mode LLM : `{report['llm']['mode']}` (seed {report['llm']['seed']}, "
         f"{report['llm']['appels']} appel(s) au total). Lots mesurés : {s['batch_sizes']}.", "",
         "Issue #962 — chaque variante est mesurée seule, le témoin neutre (même échantillon, "
         "même graine, variante désactivée) est la ligne `temoin`. Une relation fausse « arrêtée » "
         "est non retenue (rejetée ou en revue, ADR-0082).", ""]
    cats = list(vb.CATEGORIES_MUTATIONS)
    header = "| Variante | appels | FP arrêtées | vraies retenues |" + "|".join(cats) + "|"
    L += ["## Tableau des variantes (par catégorie de relation fausse : arrêtées/total)", "",
          header, "|---|--:|--:|--:|" + "---|" * len(cats)]
    for name, res in report["variants"].items():
        if res["state"] != MESUREE:
            L.append(f"| {name} | 0 | non mesurée | – |" + "|–|" * len(cats))
            continue
        row = [f"| {name} | {res['appels']} | {res['fp_arretees']}/{res['fp_total']} "
               f"| {res['vraies_retenues']}/{res['vraies_total']} "]
        for cat in cats:
            c = res["par_categorie"][cat]
            row.append(f"| {c['total'] - c['retenu']}/{c['total']} ")
        L.append("".join(row) + "|")
    L += ["", "## Détail par variante et catégorie (retenus / indéterminés / rejetés)", ""]
    for name, res in report["variants"].items():
        if res["state"] != MESUREE:
            continue
        L += ["", f"### {name} — {res['appels']} appel(s)", "",
              "| Catégorie | total | retenus | indéterminés | rejetés |", "|---|--:|--:|--:|--:|"]
        for cat in vb.CATEGORIES:
            c = res["par_categorie"][cat]
            L.append(f"| {cat} | {c['total']} | {c['retenu']} | {c['indetermine']} | {c['rejete']} |")
    L += ["", "Les verdicts item par item sont dans le JSON à côté de ce rapport.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="python -m evaluation.verify3d_forms",
        description="Banc des variantes de forme de la vérification 3d (issue #962). "
                    "--llm off (défaut, CI) : rien n'est mesuré, llm_fn jamais appelé ; "
                    "--llm auto : mesure avec le vrai _call_llm (fixer LLM_SEED).")
    p.add_argument("--llm", default="off", choices=("off", "auto"),
                   help="off (défaut, CI) : témoin neutre non mesuré ; auto : vrai llm_fn injecté")
    p.add_argument("--docs", default="",
                   help="liste de doc_id du gold séparés par des virgules (défaut : tous)")
    p.add_argument("--cap-vrai", type=int, default=6, help="relations vraies max par document")
    p.add_argument("--cap-mut", type=int, default=4, help="items max par catégorie de mutation et par document")
    p.add_argument("--seed", type=int, default=962, help="graine du sous-échantillon (témoin = même échantillon)")
    p.add_argument("--batch-sizes", default="40,10,5,1", help="tailles de lot mesurées, séparées par des virgules")
    p.add_argument("--gold-root", default=None, help="racine du gold (défaut : data/eval/inhouse)")
    p.add_argument("--out", default=None,
                   help="rapport Markdown (défaut docs/eval/verify3d-forms-<date>.md) ; le JSON va à côté")
    p.add_argument("--run-name", default=None)
    p.add_argument("--variants", default="",
                   help="liste de variantes à mesurer séparées par des virgules "
                        "(temoin, batch:<n>, cite_first, blind, multiclass, paragraph_first, "
                        "blind_paragraph, temoin_3e, consensus_review ; défaut : toutes)")
    args = p.parse_args(argv)

    llm_fn = None
    if args.llm == "auto":
        from pipeline.stage3_llm import _call_llm
        llm_fn = _call_llm
    docs = tuple(d for d in re.split(r"[,\s]+", args.docs.strip()) if d) or None
    try:
        batch_sizes = tuple(int(x) for x in args.batch_sizes.split(",") if x.strip())
    except ValueError:
        print("--batch-sizes : entiers séparés par des virgules", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else Path("docs/eval") / f"verify3d-forms-{date.today().isoformat()}.md"
    try:
        report = measure(gold_root=Path(args.gold_root) if args.gold_root else None,
                         docs=docs, cap_vrai=args.cap_vrai, cap_mut=args.cap_mut, seed=args.seed,
                         batch_sizes=batch_sizes or (40,), llm_mode=args.llm, llm_fn=llm_fn,
                         run_name=args.run_name, out_path=out,
                         variants=tuple(v for v in re.split(r"[,\s]+", args.variants.strip()) if v) or None)
    except (FormsBenchError, vb.BenchError) as exc:
        # vb.BenchError too: a refused run name or output path (traversal) must
        # exit 2 with the bench's message, not a traceback.
        print(f"banc refusé : {exc}", file=sys.stderr)
        return 2
    print(f"rapport : {out} ({report['llm']['appels']} appel(s), {len(report['variants'])} variantes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
