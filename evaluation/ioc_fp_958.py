"""Diagnostic de l'issue #958 : répartir les faux positifs IoC du jeu interne par cause.

L'issue #958 demande de commencer par là : avant de décider du rôle d'un
observable d'après sa phrase, répartir les faux positifs (FP) IoC du jeu
interne par cause — la suite dépend de la cause dominante.

    python -m evaluation.ioc_fp_958 [--run qualified-vllm-inhouse-1] [--no-write]

Pour chaque rapport du run, le FP est un (type, valeur refangée) prédit, absent
du gold `iocs`, et non listé en `observables` du gold — la même règle que
`evaluation/inhouse.py::score`.  Chaque FP est ensuite classé par cause, dans
cet ordre :

1. `ecart_gold`          — la valeur est un fragment d'une valeur gold de même
                           type (cellule tronquée, défang incomplet) : un écart
                           de normalisation, pas une erreur de lecture ;
2. `figure_table_ocr`    — la valeur n'est pas localisable dans le texte
                           ingéré : elle a été lue en figure, tableau ou page
                           OCR (le texte des figures est injecté par le stage
                           1f, il n'est pas dans `stage1_ingestion.ingest`) ;
3. `liste_benigne:<r>`   — `pipeline.benign.benign_reason` écarte déjà la valeur ;
4. `role:<role>`        — une règle de rôle #958 (`pipeline.ioc_role`) la
                           retient comme non malveillante ; `role:malicious`
                           quand la règle ne change rien (c'est le défaut) ;
5. `texte:<famille>`    — localisée dans le texte, aucune règle ne tranche :
                           famille lue à l'œil sur la fenêtre de la mention
                           (règles YARA / chaînes de code, lien de référence,
                           service légitime, version de firmware, contact,
                           chemin victime, nom d'outil mal typé, autre).

La mesure jointe donne la précision/le rappel de la couche IoC (entités du
run) et de la couche Indicator (valeurs indiquées du bundle exporté),
séparément, avant et après les règles de rôle rejouées sur le texte du source.

Sorties : le tableau est imprimé, écrit en JSON sous
`data/eval/ioc-fp-causes-958.json` (git-ignoré) et publié en Markdown sous
`docs/eval/ioc-fp-causes-958.md` (sauf `--no-write`).

La classification est une fonction pure (`classify_fp`) pour être testée sans
le jeu de données (`tests/test_issue_958.py`).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import bundle as bundle_eval  # noqa: E402
from evaluation import inhouse  # noqa: E402
from models.schemas import EntityType, RawEntity  # noqa: E402
from pipeline import benign, ioc_role  # noqa: E402

RUNS = _ROOT / "data" / "eval" / "inhouse-runs"
INHOUSE = _ROOT / "data" / "eval" / "inhouse"
DEFAULT_RUN = "qualified-vllm-inhouse-1"

# ── Causes ───────────────────────────────────────────────────────────────────
ECART_GOLD = "ecart_gold"
FIGURE = "figure_table_ocr"
BENIGN = "liste_benigne"
ROLE = "role"
TEXTE = "texte"

# Familles de la cause `texte` (fenêtre de la mention, en minuscules).
_FAMILY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("yara_code", re.compile(r"\brule\s+[\w.]+\s*\{|\bstrings\s*:|\bcondition\s*:"
                              r"|^[a-z_][\w]*\.[a-z_][\w.]*$")),
    ("lien_reference", re.compile(r"https?://|\bsee\b|\breference|\bbibliograph|\bdoi\b")),
    ("service_legitime", re.compile(r"such as|for example|pastebin|dpaste|connectivity|resolver"
                                    r"|public dns|ipify")),
    ("version_firmware", re.compile(r"firmware|version|release\s+\d")),
    ("contact", re.compile(r"contact|mail to|write to|@\w+\.(com|org|net)\b")),
    ("chemin_victime", re.compile(r"^([a-z]:\\\\|/usr/|/dev/|/etc/|hklm|hkcu|hkcr|\\\\)", re.IGNORECASE)),
    ("outil_mistype", re.compile(r"meterpreter|cobalt|brute.?ratel|\.(smb|py|pl|rb)\b")),
)


def _entity_type(t: str) -> EntityType | None:
    try:
        return EntityType(t)
    except ValueError:
        return None


def _pred_set(pred: dict) -> set[tuple[str, str]]:
    """Les (type, valeur) prédits, normalisés comme `inhouse.score` le fait."""
    out = set()
    for e in pred["entities"]:
        t, v = inhouse._ioc_norm(e["type"], e["value"])
        if t in inhouse.IOC_TYPES - inhouse.HOST_ARTIFACT_IOC_TYPES:
            out.add((t, v))
    return out


def false_positives(pred: dict, gold: dict) -> list[tuple[str, str]]:
    """Les FP IoC d'un document du run : prédit, hors gold, hors `observables`."""
    gold_i = {inhouse._ioc_norm(i["type"], i["value"]) for i in gold.get("iocs", [])}
    scored_types = (inhouse.IOC_TYPES - inhouse.HOST_ARTIFACT_IOC_TYPES) | {t for t, _ in gold_i}
    observable = {inhouse._obs_key(o["type"], o["value"]) for o in gold.get("observables", [])}
    pred_i = {(t, v) for t, v in _pred_set(pred) if t in scored_types}
    pred_i = {p for p in pred_i if p in gold_i or inhouse._obs_key(*p) not in observable}
    return sorted(pred_i - gold_i)


def classify_fp(ctx: ioc_role.ReportContext, t: str, value: str,
                gold: dict) -> dict:
    """La cause d'un faux positif, dans l'ordre documenté en tête de module.

    `ctx` est le `ReportContext` du texte ingéré du source.  Retourne un dict
    {cause, famille?, raison?, localisé, fenêtre} — `fenêtre` est la phrase de
    la mention quand elle est localisée, pour la lecture à l'œil.
    """
    et = _entity_type(t)
    gold_same = [inhouse._ioc_norm(i["type"], i["value"])[1]
                 for i in gold.get("iocs", []) if i["type"] == t]
    v = value.strip()
    # 1. écart gold : fragment d'une valeur gold de même type (cellule tronquée…)
    for g in gold_same:
        if v != g and (v in g or g in v) and min(len(v), len(g)) >= 4:
            return {"cause": ECART_GOLD, "detail": g, "located": None}
    entity = RawEntity(value=value, entity_type=et or EntityType.DOMAIN)
    positions = ctx.mention_positions(value)
    # 2. non localisé dans le texte ingéré : lu en figure / tableau / OCR
    if not positions:
        return {"cause": FIGURE, "located": False}
    # 3. déjà écarté par les listes bénignes
    if et is not None:
        why = benign.benign_reason(et, value)
        if why:
            return {"cause": BENIGN, "detail": why, "located": True}
    # 4. retenu (ou confirmé) par les règles de rôle #958
    decision = ioc_role.role_for_entity(entity, ctx)
    window = ctx.mention_window(positions[0])
    if decision is not None:
        return {"cause": ROLE, "detail": decision.role, "located": True,
                "reason": decision.reason, "sentence": window.strip()[:200]}
    # 5. localisé, aucune règle : famille lue sur la fenêtre
    low = window.lower()
    famille = "autre"
    for name, pat in _FAMILY_RULES:
        if pat.search(low) or pat.search(v.lower()):
            famille = name
            break
    return {"cause": TEXTE, "detail": famille, "located": True,
            "sentence": window.strip()[:200]}


def _source_text(doc_id: str, gold: dict) -> str:
    from pipeline.stage1_ingestion import ingest
    src = INHOUSE / doc_id / gold.get("source_file", "source.pdf")
    if not src.exists():
        for cand in (INHOUSE / doc_id).glob("source.*"):
            src = cand
            break
    return ingest(str(src))


def diagnose_run(run: str = DEFAULT_RUN) -> dict:
    """Le diagnostic complet d'un run : FP classés par cause, et mesures."""
    run_dir = RUNS / run
    docs = {}
    for p in sorted((run_dir / "docs").glob("*.json")):
        docs[p.stem] = json.loads(p.read_text(encoding="utf-8"))
    rows: list[dict] = []
    ctx_by_doc: dict[str, ioc_role.ReportContext] = {}
    unreadable: list[dict] = []
    for doc_id, pred in sorted(docs.items()):
        gold_path = INHOUSE / doc_id / "gold.json"
        if not gold_path.exists():
            continue
        gold = json.loads(gold_path.read_text(encoding="utf-8"))
        if "iocs" not in gold.get("layers", []):
            continue
        try:
            text = _source_text(doc_id, gold)
        except Exception as exc:  # noqa: BLE001 — named in the report, never a silent empty text
            unreadable.append({"doc": doc_id, "error": f"{type(exc).__name__}: {exc}"})
            continue
        ctx = ioc_role.ReportContext(text)
        ctx_by_doc[doc_id] = ctx
        fp = false_positives(pred, gold)
        gold_i = {inhouse._ioc_norm(i["type"], i["value"]) for i in gold.get("iocs", [])}
        for t, v in fp:
            cls = classify_fp(ctx, t, v, gold)
            rows.append({"doc": doc_id, "type": t, "value": v,
                         "in_gold_fragment": (t, v) in gold_i, **cls})

    # ── mesures : couche IoC (entités et SCO du bundle) et couche Indicator ──
    ioc_counts = {"tp": 0, "fp": 0, "fn": 0}
    sco_counts = {"tp": 0, "fp": 0, "fn": 0}
    ind_before = {"tp": 0, "fp": 0, "fn": 0}
    ind_after = {"tp": 0, "fp": 0, "fn": 0}
    held_by_role: list[dict] = []
    lost_gold: list[dict] = []
    for doc_id, pred in sorted(docs.items()):
        gold_path = INHOUSE / doc_id / "gold.json"
        if not gold_path.exists():
            continue
        gold = json.loads(gold_path.read_text(encoding="utf-8"))
        if "iocs" not in gold.get("layers", []):
            continue
        gold_i = {inhouse._ioc_norm(i["type"], i["value"]) for i in gold.get("iocs", [])}
        scored_types = (inhouse.IOC_TYPES - inhouse.HOST_ARTIFACT_IOC_TYPES) | {t for t, _ in gold_i}
        observable = {inhouse._obs_key(o["type"], o["value"]) for o in gold.get("observables", [])}
        pred_i = {(t, v) for t, v in _pred_set(pred) if t in scored_types}
        pred_i = {p for p in pred_i if p in gold_i or inhouse._obs_key(*p) not in observable}
        cnt = inhouse.metrics.set_counts(pred_i, gold_i)
        ioc_counts["tp"] += cnt.tp
        ioc_counts["fp"] += cnt.fp
        ioc_counts["fn"] += cnt.fn
        # La couche Indicator se mesure sur la projection du bundle exporté
        # (types gold), comme `inhouse-score` — pas sur le `bundle_indicated`
        # brut dont les types sont les noms STIX.
        bundle_path = run_dir / "bundles" / f"{doc_id}.json"
        if bundle_path.exists():
            projection = bundle_eval.project(json.loads(bundle_path.read_text(encoding="utf-8")))
            indicated = {inhouse._ioc_norm(i["type"], i["value"])
                         for i in projection.get("indicated", [])}
            sco_pred = {inhouse._ioc_norm(i["type"], i["value"])
                        for i in projection.get("iocs", []) if i["type"] in scored_types}
            sco_pred = {p for p in sco_pred if p in gold_i or inhouse._obs_key(*p) not in observable}
            cnt = inhouse.metrics.set_counts(sco_pred, gold_i)
            sco_counts["tp"] += cnt.tp
            sco_counts["fp"] += cnt.fp
            sco_counts["fn"] += cnt.fn
        else:
            # None: the run record was written without a bundle, so no Indicator is measured (as inhouse.score)
            listed = pred.get("bundle_indicated", [])
            if listed is None:
                continue
            indicated = {inhouse._ioc_norm(i["type"], i["value"]) for i in listed}
        rctx: ioc_role.ReportContext | None = ctx_by_doc.get(doc_id)
        after = set()
        for t, v in indicated:
            et = _entity_type(t)
            dec = None
            if rctx is not None and et is not None:
                dec = ioc_role.role_for_entity(RawEntity(value=v, entity_type=et), rctx)
            if dec is not None and dec.role != ioc_role.MALICIOUS:
                held_by_role.append({"doc": doc_id, "type": t, "value": v,
                                     "role": dec.role, "reason": dec.reason})
                if (t, v) in gold_i:
                    lost_gold.append({"doc": doc_id, "type": t, "value": v,
                                      "role": dec.role, "reason": dec.reason})
            else:
                after.add((t, v))
        for name, pred_set in (("before", indicated), ("after", after)):
            cnt = inhouse.metrics.set_counts(pred_set, gold_i)
            d = ind_before if name == "before" else ind_after
            d["tp"] += cnt.tp
            d["fp"] += cnt.fp
            d["fn"] += cnt.fn

    def pr(d: dict) -> dict:
        tp, fp, fn = d["tp"], d["fp"], d["fn"]
        return {"tp": tp, "fp": fp, "fn": fn,
                "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
                "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0}

    # ── tableau par cause ──
    by_cause: dict[str, list[dict]] = {}
    for r in rows:
        key = r["cause"] if r["cause"] in (ECART_GOLD, FIGURE) else f'{r["cause"]}:{r.get("detail", "")}'
        by_cause.setdefault(key, []).append(r)
    table = [{"cause": k, "fp": len(v),
              "exemples": [f'{r["doc"]} · {r["value"]}' for r in v[:5]]}
             for k, v in sorted(by_cause.items(), key=lambda kv: -len(kv[1]))]
    return {"run": run, "fp_total": len(rows), "table": table, "rows": rows,
            "unreadable_sources": unreadable,
            "ioc_layer_entities": pr(ioc_counts),
            "ioc_layer_bundle_sco": pr(sco_counts),
            "indicator_before_role": pr(ind_before),
            "indicator_after_role": pr(ind_after),
            "held_by_role": held_by_role, "gold_lost_by_role": lost_gold}


def render_markdown(rep: dict) -> str:
    L: list[str] = []
    L.append(f"# Diagnostic des faux positifs IoC — issue #958 (run `{rep['run']}`)")
    L.append("")
    L.append(f"{rep['fp_total']} faux positifs IoC. La cause dominante décide de la suite.")
    L.append("")
    if rep["unreadable_sources"]:
        names = ", ".join(f"`{u['doc']}` ({u['error']})" for u in rep["unreadable_sources"])
        L.append(f"**{len(rep['unreadable_sources'])} source(s) illisible(s), exclues de la table des causes "
                 f"et sans règle de rôle rejouée** : {names}.")
        L.append("")
    L.append("| Cause | FP | Exemples |")
    L.append("|---|--:|---|")
    for row in rep["table"]:
        ex = "<br>".join(row["exemples"])
        L.append(f"| `{row['cause']}` | {row['fp']} | {ex} |")
    L.append("")
    L.append("## Mesures (couches séparées)")
    L.append("")
    L.append("| Couche | P | R | TP | FP | FN |")
    L.append("|---|--:|--:|--:|--:|--:|")
    for label, key in (("IoC, couche extraction (entités du run)", "ioc_layer_entities"),
                     ("IoC, couche SCO du bundle exporté", "ioc_layer_bundle_sco"),
                     ("Indicator, avant rôle", "indicator_before_role"),
                     ("Indicator, après règles de rôle #958", "indicator_after_role")):
        m = rep[key]
        L.append(f"| {label} | {m['precision']:.3f} | {m['recall']:.3f} | {m['tp']} | {m['fp']} | {m['fn']} |")
    L.append("")
    held = rep["held_by_role"]
    L.append(f"**{len(held)} valeurs indiquées retenues par une règle de rôle** "
             f"(rôles non malveillants), **{len(rep['gold_lost_by_role'])} IoC gold perdus** "
             f"(la plus grave des erreurs) :")
    L.append("")
    for h in held:
        L.append(f"- `{h['value']}` ({h['doc']}) — rôle `{h['role']}`, raison `{h['reason']}`"
                 + (" — **GOLD PERDU**" if any(g["value"] == h["value"] and g["doc"] == h["doc"]
                                             for g in rep["gold_lost_by_role"]) else ""))
    L.append("")
    L.append("## Question LLM avec citation (partie 2 de #958)")
    L.append("")
    n_role = sum(1 for r in rep["rows"] if r["cause"] == ROLE and r.get("detail") != "malicious")
    n_undet = sum(1 for r in rep["rows"] if r.get("detail") == "undetermined")
    L.append(f"Sur ce run, {n_role} FP sont retenus par les règles de rôle et "
             f"{n_undet} tombent en `undetermined` (aucune règle ne renvoie ce rôle : "
             f"les règles ne tranchent que quand elles lisent une tournure sûre). "
             f"La question LLM ne servirait qu'aux cas `undetermined`. Mesure exécutée avec `SKIP_HEAVY_MODELS=1` "
             f"(aucun modèle lourd : règles et listes seules).")
    L.append("")
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=DEFAULT_RUN)
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)
    rep = diagnose_run(args.run)
    md = render_markdown(rep)
    print(md)
    if not args.no_write:
        out_json = _ROOT / "data" / "eval" / "ioc-fp-causes-958.json"
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        out_md = _ROOT / "docs" / "eval" / "ioc-fp-causes-958.md"
        out_md.write_text(md + "\n", encoding="utf-8")
        print(f"\nécrit : {out_json.relative_to(_ROOT)}\nécrit : {out_md.relative_to(_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
