"""Diagnostic de l'issue #936 : campagnes à F1 nul et précision basse malware/acteurs.

Deux tableaux, sur un run du jeu interne enregistré sous `data/eval/inhouse-runs/` :

1. **les 12 campagnes du gold, étape par étape** — pour chaque campagne annotée,
   à quelle étape elle disparaît : jamais proposée, extraite mais typée autrement
   (CyNER/spaCy la voient « malware »), proposée comme campagne par le LLM puis
   retirée avant l'étape 4 par ADR-0092 (`outranked_type`, la campagne passe après
   tout autre type sous le même nom), perdue au mapping STIX, ou exportée ;
2. **les faux positifs malware / threat-actor du bundle exporté, par source de
   production** — gazetteer, CyNER, GLiNER, LLM, liste d'alias, ou nom présent
   seulement dans le bundle (fusion d'alias de l'étape 4b).  Le appariement
   reprend celui du score (`metrics.score_entity_forms` : paires exactes = TP,
   le reste = FP), pour que les compteurs coincident avec `inhouse-score`.

La correction proposée est mesurée hors ligne sur le run enregistré, par cause
dominante :

- `sweep_cyner_threshold` — CyNER produit la majorité des FP malware/acteurs :
  balayage d'un seuil de confiance, sous un plancher de rappel du malware fixé
  à l'avance (0,90) ;
- `simulate_campaign_rule` — les noms que le rapport marque comme campagne
  (mot « campaign »/« operation » dans la fenêtre de la mention) et qu'un
  détecteur a typés malware/acteur sont re-typés campagne, et le
  `campaign_name` du LLM survit à ADR-0092.

Commandes :

    python -m evaluation.campaign_fp_936 [--run inhouse-bundle-5aa3e32] [--json out.json] [--no-text]
    python -m evaluation.campaign_fp_936 --annoctr-run nerswap-e2e-base [--json out.json]

`--annoctr-run` applique les corrections choisies sur le jeu interne, sans les
réajuster, à un run enregistré sur AnnoCTR dev (`data/eval/runs/`).  Un run d'un
autre jeu, dont celui de test, est refusé.

`--no-text` saute l'ingestion des sources (règle de contexte non mesurée).
Les fonctions de classification sont pures et testées sans le jeu de données
(`tests/test_issue_936.py`).  Le run n'est lu que ; rien n'est réécrit sous
`data/eval/inhouse-runs/`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import annoctr, inhouse, metrics  # noqa: E402
from evaluation.bundle import project as project_bundle  # noqa: E402
from pipeline.base import DEFAULT_PRECEDENCE, TYPE_PRECEDENCE  # noqa: E402
from pipeline.funnel import stage_of_source  # noqa: E402
from pipeline.named_entities import ANALYST_RANK, CAMPAIGN_RANK  # noqa: E402

RUNS = _ROOT / "data" / "eval" / "inhouse-runs"
INHOUSE = _ROOT / "data" / "eval" / "inhouse"
DEFAULT_RUN = "inhouse-bundle-5aa3e32"
ANNOCTR_RUNS = _ROOT / "data" / "eval" / "runs"
#: Chosen on the in-house reports (docs/eval/campaign-fp-936.md).  Frozen: AnnoCTR checks it, and does
#: not choose another one.
CHOSEN_CYNER_THRESHOLD = 0.763

# The entity types of the second table (the issue's "malware / acteurs").
FP_TYPES = ("malware", "threat_actor")
# A name present in the bundle but in no run entity: an alias the Stage 4b
# merge added to an existing object.
ALIAS_4B = "alias_4b"

# ── Causes, campagne ─────────────────────────────────────────────────────────
CAUSE_JAMAIS = "jamais_proposée"
CAUSE_AUTRE_TYPE = "autre_type"
CAUSE_OUTRANKED = "retirée_adr0092"
CAUSE_MAPPING = "perdue_au_mappage"
CAUSE_BUNDLE = "dans_le_bundle"

# The campaign/operation wording looked for around a mention (issue #936's
# "Operation X" / "campaign" context rule).
_CONTEXT_KW = re.compile(r"campaign|operation")
_CONTEXT_WINDOW = 120


def _norm(v) -> str:
    return " ".join(str(v or "").lower().split())


def _rank(source: str | None) -> int:
    return TYPE_PRECEDENCE.get((source or "").lower(), DEFAULT_PRECEDENCE)


def _eff_rank(source: str | None, etype: str | None) -> int:
    """The rank ADR-0092 actually compares (mirrors `pipeline.named_entities._rank`):
    a campaign is demoted to CAMPAIGN_RANK unless its source is the analyst's."""
    rank = _rank(source)
    if etype == "campaign" and rank > ANALYST_RANK:
        return CAMPAIGN_RANK
    return rank


def _gold_forms(gold: dict) -> dict[str, list[set[str]]]:
    """Gold entities as {type: [normalised form sets]}, aliases included."""
    out: dict[str, list[set[str]]] = {}
    for e in gold.get("entities", []):
        t = e.get("type")
        if isinstance(t, str):
            out.setdefault(t, []).append(metrics.norm_forms([e.get("value", ""), *e.get("aliases", [])]))
    return out


def _pred_form_index(pred: dict) -> dict[str, dict]:
    """One run entity per normalised form (first wins), for source attribution."""
    return {f: ps[0] for f, ps in _pred_form_map(pred).items()}


def _pred_form_map(pred: dict) -> dict[str, list[dict]]:
    """Every run entity per normalised form — a name can be typed several ways."""
    idx: dict[str, list[dict]] = {}
    for p in pred.get("entities") or []:
        for f in metrics.norm_forms([p.get("value", "")]):
            idx.setdefault(f, []).append(p)
    return idx


# ── Tableau 1 : les campagnes du gold, étape par étape ───────────────────────


def campaign_rows(doc_id: str, pred: dict, gold: dict, projection: dict | None = None) -> list[dict]:
    """One row per gold campaign: the cause and the stage where it disappears.

    `pred` is the run's document record (its `entities` carry `type`, `value`,
    `source`, `confidence`); `projection` is the exported bundle's projection
    (`evaluation.bundle.project`), to tell a shipped campaign from one lost at
    the mapping.
    """
    by_form = _pred_form_map(pred)
    rows: list[dict] = []
    for g in gold.get("entities", []):
        if g.get("type") != "campaign":
            continue
        gforms = metrics.norm_forms([g.get("value", ""), *g.get("aliases", [])])
        matched: list[dict] = []
        seen: set[tuple] = set()
        for f in sorted(gforms):
            for p in by_form.get(f, []):
                if (p.get("type"), _norm(p.get("value"))) not in seen:
                    seen.add((p.get("type"), _norm(p.get("value"))))
                    matched.append(p)
        camp = [p for p in matched if p.get("type") == "campaign"]
        others = [p for p in matched if p.get("type") != "campaign"]
        base = {"doc_id": doc_id, "campagne": g.get("value"), "alias": ", ".join(g.get("aliases") or [])}
        # ADR-0092, as `pipeline.named_entities` applies it: per name, each type's
        # rank is the min over its sources, and every type whose rank is not the
        # best is outranked — a campaign only loses when another type ranks lower
        # than its own (effective) rank, not merely because another type exists.
        ranks: dict[str, int] = {}
        for p in matched:
            t = p.get("type")
            if not isinstance(t, str):
                continue
            r = _eff_rank(p.get("source"), t)
            ranks[t] = min(ranks[t], r) if t in ranks else r
        if camp and ranks["campaign"] != min(ranks.values()):
            # ADR-0092: a campaign ranks after every other type of the same name.
            kept = sorted({t for p in others if isinstance(t := p.get("type"), str)})
            best = min(others, key=lambda p: _rank(p.get("source")))
            rows.append(
                {
                    **base,
                    "cause": CAUSE_OUTRANKED,
                    "last_stage": "3",
                    "source": camp[0].get("source"),
                    "detail": f"outranked_type : proposée comme campagne par {camp[0].get('source')} "
                    f"(étape 3), le même nom est typé {', '.join(kept)} par {best.get('source')} "
                    f"(étape {stage_of_source(best.get('source'))}) ; ADR-0092 retire la campagne "
                    f"avant l'étape 4 et garde {', '.join(kept)}",
                }
            )
        elif camp:
            shipped = False
            if projection is not None:
                for e in projection.get("entities", []):
                    if e.get("type") == "campaign" and metrics.norm_forms(e.get("forms", [])) & gforms:
                        shipped = True
            if shipped:
                rows.append(
                    {
                        **base,
                        "cause": CAUSE_BUNDLE,
                        "last_stage": "4",
                        "source": camp[0].get("source"),
                        "detail": "proposée comme campagne (étape 3), objet Campaign exporté dans le bundle",
                    }
                )
            else:
                rows.append(
                    {
                        **base,
                        "cause": CAUSE_MAPPING,
                        "last_stage": "4",
                        "source": camp[0].get("source"),
                        "detail": "proposée comme campagne (étape 3), absente du bundle sans conflit de nom",
                    }
                )
        elif others:
            best = min(others, key=lambda p: _rank(p.get("source")))
            typed = ", ".join(
                sorted(
                    {
                        f"{p.get('type')} « {p.get('value')} » par {p.get('source')}"
                        + (f" (conf {p.get('confidence')})" if p.get("confidence") is not None else "")
                        for p in others
                    }
                )
            )
            rows.append(
                {
                    **base,
                    "cause": CAUSE_AUTRE_TYPE,
                    "last_stage": stage_of_source(best.get("source")),
                    "source": best.get("source"),
                    "detail": f"jamais proposée comme campagne ; extraite à l'étape "
                    f"{stage_of_source(best.get('source'))} et typée : {typed}",
                }
            )
        else:
            rows.append(
                {
                    **base,
                    "cause": CAUSE_JAMAIS,
                    "last_stage": None,
                    "source": None,
                    "detail": "aucune étape ne propose ce nom",
                }
            )
    return rows


# ── Tableau 2 : FP malware/acteurs du bundle, par source ─────────────────────


def _tp_indices(proj_ents: list[dict], gold_forms: dict[str, list[set[str]]], types: tuple[str, ...]) -> set[int]:
    """The projection entities that `metrics.score_entity_forms` pairs exactly
    with a gold entity (weight `big`): TP.  Everything else is FP."""
    tp: set[int] = set()
    for etype in types:
        idxs = [i for i, e in enumerate(proj_ents) if e.get("type") == etype]
        ps = [set(metrics.norm_forms(proj_ents[i].get("forms", []))) for i in idxs]
        gs = gold_forms.get(etype, [])
        if not ps or not gs:
            continue
        big = len(ps) + len(gs) + 1
        weight = [[metrics._pair_weight(p, g, big) for g in gs] for p in ps]
        for pi, _gi, w in metrics._best_pairs(weight):
            if w == big:
                tp.add(idxs[pi])
    return tp


def fp_entity_rows(doc_id: str, pred: dict, gold: dict, projection: dict) -> list[dict]:
    """The malware/threat-actor false positives of one document's exported
    bundle, each attributed to the source that produced it."""
    proj_ents = projection.get("entities", [])
    tp = _tp_indices(proj_ents, _gold_forms(gold), FP_TYPES)
    pred_idx = _pred_form_index(pred)
    rows: list[dict] = []
    for i, e in enumerate(proj_ents):
        if e.get("type") not in FP_TYPES or i in tp:
            continue
        forms = metrics.norm_forms(e.get("forms", []))
        # sorted: the attribution must not depend on the set's iteration order
        # (PYTHONHASHSEED) when several forms match different sources.
        src = next((pred_idx[f] for f in sorted(forms) if f in pred_idx), None)
        rows.append(
            {
                "doc_id": doc_id,
                "type": e.get("type"),
                "valeur": (e.get("forms") or [""])[0],
                "source": (src or {}).get("source") or ALIAS_4B,
                "étape": stage_of_source((src or {}).get("source")) if src is not None else "4b",
                "confiance": (src or {}).get("confidence"),
            }
        )
    return rows


def aggregate_by_source(rows: list[dict]) -> dict[str, dict[str, int]]:
    """{entity type: {source: FP count}} over all rows."""
    out: dict[str, dict[str, int]] = {t: {} for t in FP_TYPES}
    for r in rows:
        t = r.get("type")
        if t in out:
            out[t][r["source"]] = out[t].get(r["source"], 0) + 1
    return out


# ── Correction mesurée 1 : seuil de confiance CyNER ─────────────────────────


def _attribute(proj_ents: list[dict], pred: dict) -> list[dict | None]:
    """The run entity (source, confidence) behind each projection entity."""
    idx = _pred_form_index(pred)
    out: list[dict | None] = []
    for e in proj_ents:
        forms = metrics.norm_forms(e.get("forms", []))
        out.append(next((idx[f] for f in sorted(forms) if f in idx), None))
    return out


def _layer_counts(per_doc: list[dict], types: tuple[str, ...]) -> dict[str, metrics.Counts]:
    """Micro counts per type over the docs, on the bundle projection — the same
    basis as `inhouse-score --from bundle`."""
    out = {t: metrics.Counts() for t in types}
    for d in per_doc:
        pred_list = [
            (e.get("type"), set(metrics.norm_forms(e.get("forms", [])))) for e in d["proj"].get("entities", [])
        ]
        gold_forms = _gold_forms(d["gold"])
        gold_list = [(t, f) for t, forms in gold_forms.items() for f in forms]
        scored = metrics.score_entity_forms(pred_list, gold_list)
        for t in types:
            out[t] = out[t] + scored.get(t, metrics.Counts())
    return out


def _as_row(c: metrics.Counts) -> dict:
    return {
        "tp": c.tp,
        "fp": c.fp,
        "fn": c.fn,
        "precision": round(c.precision, 4),
        "recall": round(c.recall, 4),
        "f1": round(c.f1, 4),
    }


def apply_cyner_threshold(d: dict, threshold: float) -> dict:
    """The document without the malware/actor objects that come from a CyNER entity under `threshold`."""
    ents = d["proj"].get("entities", [])
    kept = [
        e
        for e, a in zip(ents, _attribute(ents, d["pred"]), strict=True)
        if not (
            e.get("type") in FP_TYPES
            and a is not None
            and a.get("source") == "cyner"
            and a.get("confidence") is not None
            and a["confidence"] < threshold
        )
    ]
    return {"proj": {"entities": kept}, "gold": d["gold"]}


def sweep_cyner_threshold(per_doc: list[dict], recall_floor: float = 0.90) -> dict:
    """Sweep a confidence threshold on CyNER's malware/actor entities, on the
    bundle basis, and pick the threshold that maximises malware precision under
    a malware recall floor fixed in advance (`recall_floor`).

    `per_doc`: [{"pred", "proj", "gold"}].  Dropping a CyNER entity with
    confidence < t removes the corresponding bundle object.
    """
    # Only CyNER entities behind a malware/actor bundle object are thresholded.
    cyner_confs = []
    for d in per_doc:
        attr = _attribute(d["proj"].get("entities", []), d["pred"])
        for e, a in zip(d["proj"].get("entities", []), attr, strict=True):
            if (
                e.get("type") in FP_TYPES
                and a is not None
                and a.get("source") == "cyner"
                and a.get("confidence") is not None
            ):
                cyner_confs.append(a["confidence"])
    s = sorted(set(cyner_confs))
    candidates = sorted({0.0, 1.0} | set(s) | {(a + b) / 2 for a, b in zip(s, s[1:], strict=False)})

    def _run(t: float) -> dict[str, dict]:
        counts = _layer_counts([apply_cyner_threshold(d, t) for d in per_doc], FP_TYPES)
        return {t2: _as_row(counts[t2]) for t2 in FP_TYPES}

    table: list[dict[str, Any]] = [{"threshold": t, **_run(t)} for t in candidates]
    before = table[0]
    eligible = [row for row in table if row["malware"]["recall"] >= recall_floor]
    if eligible:
        chosen = max(eligible, key=lambda r: (r["malware"]["precision"], r["malware"]["recall"], -r["threshold"]))
        floor_met = True
    else:
        # Even the baseline is under the floor: no threshold can satisfy it.
        chosen, floor_met = before, False
    return {
        "recall_floor": recall_floor,
        "floor_met": floor_met,
        "thresholds": table,
        "before": {t: before[t] for t in FP_TYPES},
        "chosen": {"threshold": chosen["threshold"], **{t: chosen[t] for t in FP_TYPES}},
    }


# ── Correction mesurée 2 : règle de contexte « campaign » ────────────────────


def campaign_context_names(text: str, names, window: int = _CONTEXT_WINDOW) -> set[str]:
    """The normalised names among `names` with a « campaign »/« operation »
    wording within `window` characters of one of their mentions.  The text is
    whitespace-collapsed like the forms (`metrics.norm_forms`), so a mention
    split by a line break in the source still matches."""
    low = " ".join(text.lower().split())
    out: set[str] = set()
    for n in names:
        for f in metrics.norm_forms([n]):
            if not f:
                continue
            for m in re.finditer(re.escape(f), low):
                a, b = max(0, m.start() - window), min(len(low), m.end() + window)
                if _CONTEXT_KW.search(low[a:b]):
                    out.add(f)
                    break
    return out


def simulate_campaign_rule(per_doc: list[dict]) -> dict:
    """Measure the campaign correction on the recorded run: a malware/actor
    name the report marks as a campaign (in `context`) is re-typed campaign,
    and the LLM's campaign entries are kept (the ADR-0092 exception).  Returns
    the per-layer micro counts before and after, on the bundle basis."""
    types = ("campaign", "malware", "threat_actor")

    def _after(d: dict) -> dict:
        ents = [dict(e) for e in d["proj"].get("entities", [])]
        ctx = d.get("context") or set()
        for e in ents:
            if e.get("type") in FP_TYPES and metrics.norm_forms(e.get("forms", [])) & ctx:
                e["type"] = "campaign"
        # the LLM's campaign_name survives ADR-0092: re-add it when the bundle lost it
        shipped = {f for e in ents if e.get("type") == "campaign" for f in metrics.norm_forms(e.get("forms", []))}
        for p in d["pred"].get("entities", []):
            if p.get("type") == "campaign":
                for f in metrics.norm_forms([p.get("value", "")]):
                    if f and f not in shipped:
                        ents.append({"type": "campaign", "forms": [p.get("value")]})
                        shipped.add(f)
        return {"proj": {"entities": ents}, "gold": d["gold"]}

    before = _layer_counts(per_doc, types)
    after = _layer_counts([_after(d) for d in per_doc], types)
    return {"before": {t: _as_row(before[t]) for t in types}, "after": {t: _as_row(after[t]) for t in types}}


def drop_unconfirmed_spacy(d: dict) -> dict:
    """The document without spaCy's malware/actor entities that no other source
    corroborates (the same normalised name under another source), on the bundle
    basis.  spaCy types any capitalised token; its unconfirmed hits are the
    second FP source (org names, hex fragments, code identifiers)."""
    pred = d["pred"]
    corroborated: set[str] = set()
    for p in pred.get("entities", []):
        if (p.get("source") or "").lower() != "spacy":
            corroborated.update(metrics.norm_forms([p.get("value", "")]))
    ents = []
    for e in d["proj"].get("entities", []):
        if e.get("type") in FP_TYPES:
            eforms = metrics.norm_forms(e.get("forms", []))
            attr = next(
                (p for p in pred.get("entities", []) if metrics.norm_forms([p.get("value", "")]) & eforms), None
            )
            if attr is not None and (attr.get("source") or "").lower() == "spacy" and not (eforms & corroborated):
                continue  # dropped: unconfirmed spaCy hit
        ents.append(e)
    return {"proj": {"entities": ents}, "gold": d["gold"]}


def simulate_unconfirmed_spacy(per_doc: list[dict]) -> dict:
    """Measure `drop_unconfirmed_spacy` on the recorded run, on the bundle basis."""
    types = ("campaign", "malware", "threat_actor")
    before = _layer_counts(per_doc, types)
    after = _layer_counts([drop_unconfirmed_spacy(d) for d in per_doc], types)
    return {"before": {t: _as_row(before[t]) for t in types}, "after": {t: _as_row(after[t]) for t in types}}


# ── AnnoCTR dev : les mêmes corrections, sans réajustement ───────────────────


def annoctr_per_doc(docs: list, preds: dict[str, dict]) -> list[dict]:
    """The same shape as the in-house documents.  These runs stop before Stage 4, so the entities of the
    run stand for the bundle: one object per (type, normalised value)."""
    out = []
    for doc in docs:
        pred = preds[doc.doc_id]
        objects = {
            (e.get("type"), _norm(e.get("value"))): {"type": e.get("type"), "forms": [e.get("value")]}
            for e in pred.get("entities") or []
        }
        gold = [{"type": g.etype, "value": g.label, "aliases": sorted(g.surfaces)} for g in doc.entities.values()]
        out.append({"doc_id": doc.doc_id, "pred": pred, "proj": {"entities": list(objects.values())},
                    "gold": {"entities": gold}})
    return out


def check_on_annoctr(per_doc: list[dict], threshold: float = CHOSEN_CYNER_THRESHOLD) -> dict:
    """Each correction chosen on the in-house reports against no correction, with paired intervals."""
    def counts(docs: list[dict]) -> list[dict[str, metrics.Counts]]:
        return [_layer_counts([d], FP_TYPES) for d in docs]

    base = counts(per_doc)
    out: dict[str, Any] = {"documents": len(per_doc), "threshold": threshold,
                           "before": {t: _as_row(metrics.micro(c[t] for c in base)) for t in FP_TYPES}}
    changes = {"cyner_threshold": [apply_cyner_threshold(d, threshold) for d in per_doc],
               "unconfirmed_spacy": [drop_unconfirmed_spacy(d) for d in per_doc]}
    for name, docs in changes.items():
        after = counts(docs)
        out[name] = {
            t: {**_as_row(metrics.micro(c[t] for c in after)),
                "diff": {m: metrics.paired_bootstrap([c[t] for c in base], [c[t] for c in after], metric=m)
                         for m in ("precision", "recall", "f1")}}
            for t in FP_TYPES
        }
    return out


def _annoctr_main(name: str, json_path: str | None) -> int:
    run_dir = _run_dir(name, ANNOCTR_RUNS)
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    if meta.get("split") != "dev":
        sys.exit(f"{name}: split {meta.get('split')!r}; only an AnnoCTR dev run is read here")
    preds = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (run_dir / "docs").glob("*.json")}
    gold = {d.doc_id: d for d in annoctr.load(splits=("dev",))}
    if missing := sorted(set(gold) - set(preds)):
        sys.exit(f"{name}: {len(missing)} dev document(s) without a result: {', '.join(missing)}")
    if foreign := sorted(set(preds) - set(gold)):
        sys.exit(f"{name}: {len(foreign)} document(s) outside AnnoCTR dev: {', '.join(foreign)}")
    result = {"run": name, "split": "dev", "campaign": "not annotated in AnnoCTR",
              **check_on_annoctr(annoctr_per_doc([gold[d] for d in sorted(gold)], preds))}
    print(f"# {name}: AnnoCTR dev, {result['documents']} documents\n")
    print("| Correction | Type | P | R | F1 | FP | Diff. P [IC 95 %] | Diff. R [IC 95 %] | Diff. F1 [IC 95 %] |")
    print("|---|---|---:|---:|---:|---:|---|---|---|")
    for change in ("before", "cyner_threshold", "unconfirmed_spacy"):
        for t in FP_TYPES:
            row = result[change][t]
            diffs = [f"{d['observed_diff']:+.4f} [{d['ci95'][0]:+.4f} ; {d['ci95'][1]:+.4f}]"
                     for d in row.get("diff", {}).values()] or ["—"] * 3
            print(f"| {change} | {t} | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} | {row['fp']} | "
                  + " | ".join(diffs) + " |")
    print("\nCampagnes : non mesurable, AnnoCTR n'annote pas ce type.")
    if json_path:
        Path(json_path).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


# ── Commande ─────────────────────────────────────────────────────────────────


def campaign_contexts(docs: list[str], preds: dict, golds: dict) -> tuple[dict[str, set[str]], list[str]]:
    """The campaign-context names of each document, and the documents whose source
    is missing or unreadable: their context is empty, so they are named and
    counted, not measured silently without context (#1646)."""
    from pipeline.stage1_ingestion import ingest

    ctx_by_doc: dict[str, set[str]] = {}
    unreadable: list[str] = []
    for d in docs:
        src = next((INHOUSE / d).glob("source.*"), None)
        if src is None:
            unreadable.append(d)
            continue
        names = [e.get("value", "") for e in preds[d].get("entities", [])] + [
            e.get("value", "") for e in golds[d].get("entities", [])
        ]
        try:
            ctx_by_doc[d] = campaign_context_names(ingest(str(src)), names)
        except Exception as exc:  # noqa: BLE001 — named and counted below: no context rule for this doc
            print(f"avertissement : source illisible, contexte vide pour {d} ({type(exc).__name__})",
                  file=sys.stderr)
            unreadable.append(d)
            ctx_by_doc[d] = set()
    return ctx_by_doc, unreadable


def _run_dir(name: str, runs: Path | None = None) -> Path:
    """The resolved directory of a recorded run.  A name that escapes `runs` (RUNS by default)
    (`..`, `.`, a symlink pointing out, ...) is refused — resolve, then
    `is_relative_to`, as `evaluation.__main__._bundle_projection` does for the
    bundle files — so nothing outside it is ever read."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name in (".", ".."):
        sys.exit(f"bad run name: {name!r}")
    runs = RUNS if runs is None else runs
    root = runs.resolve()
    run_dir = (runs / name).resolve()
    if run_dir == root or not run_dir.is_relative_to(root) or not run_dir.is_dir():
        sys.exit(f"no run {name!r} under {runs}")
    return run_dir


def _load_run(name: str) -> tuple[dict, dict, dict, dict]:
    run_dir = _run_dir(name)
    preds = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (run_dir / "docs").glob("*.json")}
    golds = {d.doc_id: d.gold for d in inhouse.load()}
    bundles, projections = {}, {}
    for doc in preds:
        bf = run_dir / "bundles" / f"{doc}.json"
        if bf.exists():
            bundles[doc] = json.loads(bf.read_text(encoding="utf-8"))
            projections[doc] = project_bundle(bundles[doc])
    return preds, golds, bundles, projections


def _md_table(rows: list[dict], columns: list[tuple[str, str]]) -> list[str]:
    if not rows:
        return ["_Aucun._", ""]
    head = "| " + " | ".join(h for _, h in columns) + " |"
    sep = "| " + " | ".join("---" for _ in columns) + " |"
    lines = [head, sep]
    for r in rows:
        lines.append(
            "| "
            + " | ".join(str(r.get(k) if r.get(k) is not None else "—").replace("|", "\\|") for k, _ in columns)
            + " |"
        )
    return lines + [""]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=DEFAULT_RUN, help=f"run under data/eval/inhouse-runs/ (default {DEFAULT_RUN})")
    ap.add_argument("--annoctr-run", default=None, metavar="NAME",
                    help="check the chosen corrections on an AnnoCTR dev run under data/eval/runs/ instead")
    ap.add_argument("--json", default=None, help="write the full report as JSON to this path")
    ap.add_argument(
        "--no-text", action="store_true", help="do not ingest the sources (the campaign context rule is not measured)"
    )
    args = ap.parse_args(argv)
    if args.annoctr_run is not None:
        return _annoctr_main(args.annoctr_run, args.json)

    preds, golds, _bundles, projections = _load_run(args.run)
    docs = sorted(d for d in preds if d in golds)

    # Tableau 1 : campagnes du gold, étape par étape.
    camp_rows = [r for d in docs for r in campaign_rows(d, preds[d], golds[d], projections.get(d))]
    causes: Counter = Counter(r["cause"] for r in camp_rows)
    print(f"# {args.run} — {len(camp_rows)} campagnes du gold")
    print("\n## Campagnes, étape par étape\n")
    print(
        "\n".join(
            _md_table(
                camp_rows,
                [
                    ("doc_id", "rapport"),
                    ("campagne", "campagne"),
                    ("alias", "alias"),
                    ("last_stage", "disparaît à"),
                    ("cause", "cause"),
                    ("source", "source"),
                    ("detail", "détail"),
                ],
            )
        )
    )
    print("Causes : " + ", ".join(f"{k}={v}" for k, v in causes.most_common()))

    # Tableau 2 : FP malware/acteurs du bundle, par source.
    fp_rows = [r for d in docs for r in fp_entity_rows(d, preds[d], golds[d], projections.get(d, {"entities": []}))]
    agg = aggregate_by_source(fp_rows)
    print("\n## FP malware/acteurs du bundle, par source de production\n")
    src_rows = [{"type": t, "source": s, "fp": n} for t in FP_TYPES for s, n in sorted(agg[t].items())]
    print("\n".join(_md_table(src_rows, [("type", "type"), ("source", "source"), ("fp", "FP")])))
    print("\nDétail par rapport :\n")
    per_doc_rows = [
        {
            "rapport": r["doc_id"],
            "type": r["type"],
            "valeur": r["valeur"],
            "source": r["source"],
            "étape": r["étape"],
            "confiance": r["confiance"],
        }
        for r in fp_rows
    ]
    print(
        "\n".join(
            _md_table(
                per_doc_rows,
                [
                    ("rapport", "rapport"),
                    ("type", "type"),
                    ("valeur", "valeur"),
                    ("source", "source"),
                    ("étape", "étape"),
                    ("confiance", "conf"),
                ],
            )
        )
    )

    # Cross-check with the published score, when present.
    score_path = _run_dir(args.run) / "score-bundle.json"
    if score_path.exists():
        micro = json.loads(score_path.read_text(encoding="utf-8")).get("micro", {})
        mine = {
            t: _as_row(_layer_counts([{"proj": projections[d], "gold": golds[d]} for d in docs], (t,))[t])
            for t in FP_TYPES
        }
        for t in FP_TYPES:
            key = f"entity:{t}"
            if key in micro:
                print(
                    f"cross-check {key}: score tp={micro[key]['tp']} fp={micro[key]['fp']} "
                    f"fn={micro[key]['fn']} | recomputed tp={mine[t]['tp']} fp={mine[t]['fp']} fn={mine[t]['fn']}"
                )

    # Corrections mesurées.
    per_doc = [{"pred": preds[d], "proj": projections.get(d, {"entities": []}), "gold": golds[d]} for d in docs]
    sweep = sweep_cyner_threshold(per_doc, recall_floor=0.90)
    print("\n## Seuil de confiance CyNER (plancher de rappel malware 0,90)\n")
    print(f"avant : {sweep['before']}")
    print(f"choisi : seuil {sweep['chosen']['threshold']} -> { {t: sweep['chosen'][t] for t in FP_TYPES} }")

    spacy = simulate_unconfirmed_spacy(per_doc)
    print("\n## spaCy non confirmé par une autre source (retiré)\n")
    print(f"avant : {spacy['before']}")
    print(f"après : {spacy['after']}")

    rule = None
    unreadable_ctx: list[str] = []
    if not args.no_text:
        ctx_by_doc, unreadable_ctx = campaign_contexts(docs, preds, golds)
        rule = simulate_campaign_rule(
            [{**d, "context": ctx_by_doc.get(doc, set())} for d, doc in zip(per_doc, docs, strict=True)]
        )
        print("\n## Règle de contexte « campaign » (re-typage + campaign_name du LLM gardé)\n")
        print(f"avant : {rule['before']}")
        print(f"après : {rule['after']}")

    if args.json:
        Path(args.json).write_text(
            json.dumps(
                {
                    "run": args.run,
                    "campaign_rows": camp_rows,
                    "campaign_causes": dict(causes),
                    "fp_rows": fp_rows,
                    "fp_by_source": agg,
                    "cyner_threshold_sweep": {
                        "recall_floor": sweep["recall_floor"],
                        "floor_met": sweep["floor_met"],
                        "before": sweep["before"],
                        "chosen": sweep["chosen"],
                        "thresholds": sweep["thresholds"],
                    },
                    "campaign_rule": rule,
                    "campaign_context_unreadable": unreadable_ctx,
                    "unconfirmed_spacy": spacy,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"\njson -> {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
