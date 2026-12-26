"""Mesure initiale de l'effort de revue d'un rapport (issue #946, tranche 1.2).

    python -m evaluation review-effort --db postgresql://user:pass@host/db
        [--gold data/eval/inhouse] [--pause-threshold 300] [--job <id>]
        [--json PATH] [--markdown PATH]

Lecture seule de la base du magasin de jobs : la connexion est ouverte avec
`default_transaction_read_only`, aucune donnée ne sort de l'installation.  Le
tableau produit, un rapport (job) par ligne, vient du journal des décisions
(`review_decisions`, ADR-0058) et des lignes `entities`/`relationships` :

- durée de revue : span entre la première et la dernière décision humaine
  (`origin` human/human_bulk), découpée en temps actif et pauses — un écart
  entre deux décisions supérieur à `--pause-threshold` secondes (300 par
  défaut) est une pause ;
- actions par type : acceptations, refus, remises à zéro (`accepted` 1/0/NULL
  dans le journal), et part des lignes décidées en lot (`human_bulk`) ;
- ajouts manuels et modifications : comptés dans `audit_events` quand la
  table existe (les ajouts manuels d'entités sinon, via `entities.source =
  'manual'`) — le journal des décisions ne les enregistre pas ;
- précision/rappel du bundle APRÈS revue (`accepted = 1`), contre le gold
  in-house quand le nom du fichier du rapport correspond à un document du
  gold (`--gold`, défaut data/eval/inhouse).

Horodatage (constat de la tranche 1.2) : chaque décision écrite par
`decisions.record()` est journalisée avec `review_decisions.created_at` (UTC
ISO, `api.db.now_iso()`) et estampée sur la ligne (`decided_at`), donc la
durée d'une session de revue se reconstitue depuis le journal — aucune
migration n'est nécessaire pour cette mesure.  En revanche les ajouts
manuels et les simples corrections (type/valeur) ne passent pas par
`record()` : ils ne sont horodatés que par `audit_events`, quand elle existe.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import inhouse, metrics  # noqa: E402
from pipeline import decisions  # noqa: E402

#: écart entre deux décisions compté comme une pause (secondes)
DEFAULT_PAUSE_THRESHOLD = 300.0

#: routes auditées comptées comme ajout manuel (POST) ou modification (PATCH)
_AUDIT_POST_ROUTES = ("/api/jobs/{job_id}/entities", "/api/jobs/{job_id}/relationships")
_AUDIT_PATCH_ROUTES = ("/api/jobs/{job_id}/entities/{entity_id}",
                       "/api/jobs/{job_id}/relationships/{rel_id}")

_ACTION_LABELS = ((1, "accept"), (0, "refus"))


def parse_ts(value: str) -> datetime:
    """One journal/audit timestamp (UTC ISO 8601, as api.db.now_iso writes it)."""
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"timestamp illisible: {value!r}") from exc


def session_stats(times: list[datetime], pause_threshold: float = DEFAULT_PAUSE_THRESHOLD) -> dict:
    """Span, active time and pauses of one review session: the sorted decision
    times of one job; a gap above `pause_threshold` seconds is a pause."""
    times = sorted(times)
    if len(times) < 2:
        return {"decisions": len(times), "span_s": 0.0, "active_s": 0.0,
                "pauses": 0, "pause_s": 0.0}
    span = (times[-1] - times[0]).total_seconds()
    pause_s = 0.0
    pauses = 0
    for a, b in zip(times, times[1:], strict=False):
        gap = (b - a).total_seconds()
        if gap > pause_threshold:
            pauses += 1
            pause_s += gap
    return {"decisions": len(times), "span_s": span, "active_s": span - pause_s,
            "pauses": pauses, "pause_s": pause_s}


def has_table(conn, name: str) -> bool:
    """Does the current schema have `name`?  to_regclass respects search_path."""
    return conn.execute(f"SELECT to_regclass('{name}')").fetchone()[0] is not None


def _key(name: str) -> str:
    return " ".join(name.lower().split())


def load_gold_index(gold_root) -> dict[str, inhouse.InhouseDoc]:
    """The in-house gold documents indexed by normalised doc_id and source file
    name; empty when `gold_root` is missing — then no job is scored."""
    if not gold_root:
        return {}
    root = Path(gold_root)
    if not root.is_dir():
        return {}
    index: dict[str, inhouse.InhouseDoc] = {}
    for d in inhouse.load(root=root):
        index[_key(d.doc_id)] = d
        index[_key(d.source.name)] = d
        index[_key(d.source.stem)] = d
    return index


def match_gold(index: dict[str, inhouse.InhouseDoc], filename: str) -> inhouse.InhouseDoc | None:
    """The gold document of a job's `original_filename`: the normalised file
    stem equals a doc_id / source name, or is its prefix up to a separator
    ("industroyer2.txt" -> doc "industroyer2-eset-2022").  First match in
    sorted key order, so the result does not depend on the directory order."""
    stem = _key(Path(filename).stem)
    if not stem:
        return None
    if stem in index:
        return index[stem]
    for key in sorted(index):
        if key.startswith(stem + "-") or key.startswith(stem + " ") or stem.startswith(key + "-"):
            return index[key]
    return None


def _audit_count(conn, job_id: str, method: str, routes: tuple[str, ...]) -> int:
    """Rows of audit_events for one job and one HTTP method on the given route
    templates (target carries the path params, job_id among them)."""
    marks = ",".join("?" for _ in routes)
    row = conn.execute(
        f"SELECT count(*) FROM audit_events WHERE outcome='ok' AND method=? AND route IN ({marks}) "
        "AND target::json ->> 'job_id' = ?",
        (method, *routes, job_id),
    ).fetchone()
    return int(row[0])


def score_after_review(conn, job_id: str, doc: inhouse.InhouseDoc) -> dict:
    """Precision/recall of the bundle AFTER review (`accepted = 1`) against the
    document's gold, on the annotated layers only: entities per type (micro), and
    the stated relations as strict (source, type, target) triples."""
    g = doc.gold
    out: dict[str, metrics.Counts] = {}
    if "entities" in doc.layers:
        # only the types the layer annotates, as inhouse.score: an accepted IoC is not a FP here
        pred_ent: list[tuple[str, str]] = [(r["entity_type"], r["value"]) for r in conn.execute(
            "SELECT entity_type, value FROM entities WHERE job_id=? AND accepted=1", (job_id,),
        ).fetchall() if r["entity_type"] in inhouse.ENTITY_LAYER_TYPES]
        gold_ent: list[tuple[str, str, set[str]]] = [
            (e["type"], e["value"], set(e.get("aliases") or [])) for e in g.get("entities", [])
        ]
        out["entities"] = metrics.micro(metrics.score_entities(pred_ent, gold_ent).values())
    if "relations" in doc.layers:
        pred_rel: set[tuple[str, str, str]] = {
            (r["source_value"], r["relationship_type"], r["target_value"]) for r in conn.execute(
                "SELECT source_value, relationship_type, target_value FROM relationships "
                "WHERE job_id=? AND accepted=1", (job_id,),
            ).fetchall()
        }
        gold_rel: set[tuple[str, str, str]] = {
            (r["source"], r["type"], r["target"]) for r in inhouse.stated_relations(g)
        }
        out["relations"] = metrics.score_relations(pred_rel, gold_rel)["strict"]
    return out


def job_report(conn, job, gold_index, pause_threshold: float, audit: bool) -> dict:
    """One row of the report: the review effort of one job, from its journal."""
    job_id = job["id"]
    rows = conn.execute(
        "SELECT origin, accepted, target_kind, previous, created_at FROM review_decisions "
        "WHERE job_id=? ORDER BY created_at, id", (job_id,),
    ).fetchall()
    actions = {"accept": 0, "refus": 0, "reset": 0}
    origins: dict[str, int] = {}
    human = bulk = 0
    human_times: list[datetime] = []
    for r in rows:
        label = next((lab for val, lab in _ACTION_LABELS if r["accepted"] == val), "reset")
        actions[label] += 1
        origins[r["origin"]] = origins.get(r["origin"], 0) + 1
        if r["origin"] in decisions.HUMAN_ORIGINS:
            human += 1
            bulk += r["origin"] == decisions.HUMAN_BULK
            human_times.append(parse_ts(r["created_at"]))
    sess = session_stats(human_times, pause_threshold)
    manual_entities = int(conn.execute(
        "SELECT count(*) FROM entities WHERE job_id=? AND source='manual'", (job_id,),
    ).fetchone()[0])
    if audit:
        ajouts = _audit_count(conn, job_id, "POST", _AUDIT_POST_ROUTES)
        modifications: int | None = _audit_count(conn, job_id, "PATCH", _AUDIT_PATCH_ROUTES)
    else:
        ajouts = manual_entities
        modifications = None
    doc = match_gold(gold_index, job["original_filename"])
    scores = score_after_review(conn, job_id, doc) if doc is not None else {}
    return {
        "job_id": job_id,
        "rapport": job["original_filename"],
        "status": job["status"],
        "job_created_at": job["created_at"],
        "decisions": len(rows),
        "accept": actions["accept"],
        "refus": actions["refus"],
        "reset": actions["reset"],
        "origins": origins,
        "human": human,
        "bulk": bulk,
        "part_lot": round(bulk / human, 4) if human else None,
        "ajouts_manuels": ajouts,
        "ajouts_manuels_source": "audit_events" if audit else "entities.source",
        "modifications": modifications,
        "span_s": round(sess["span_s"], 1),
        "active_s": round(sess["active_s"], 1),
        "pauses": sess["pauses"],
        "pause_s": round(sess["pause_s"], 1),
        "gold": doc.doc_id if doc else None,
        "ent_counts": scores.get("entities"),
        "rel_counts": scores.get("relations"),
    }


def build_report(conn, *, gold_root=None, pause_threshold: float = DEFAULT_PAUSE_THRESHOLD,
                 job_id: str | None = None) -> dict:
    """The whole report: one row per job, plus totals and the micro P/R of the
    after-review bundle over the jobs that matched a gold document."""
    if not has_table(conn, "review_decisions"):
        raise RuntimeError("table review_decisions absente : aucune décision journalisée "
                           "(schéma >= v0006 requis, ADR-0058)")
    gold_index = load_gold_index(gold_root)
    audit = has_table(conn, "audit_events")
    if job_id:
        jobs = conn.execute(
            "SELECT id, original_filename, status, created_at FROM jobs WHERE id=?", (job_id,),
        ).fetchall()
        if not jobs:
            raise RuntimeError(f"job {job_id!r} inconnu")
    else:
        jobs = conn.execute(
            "SELECT id, original_filename, status, created_at FROM jobs ORDER BY created_at, id",
        ).fetchall()
    rows = [job_report(conn, j, gold_index, pause_threshold, audit) for j in jobs]
    ent_counts = [r.pop("ent_counts") for r in rows]
    rel_counts = [r.pop("rel_counts") for r in rows]
    for r, e, rel in zip(rows, ent_counts, rel_counts, strict=True):
        if e is not None:
            r["entities"] = e.as_dict()
        if rel is not None:
            r["relations"] = rel.as_dict()
    human = sum(r["human"] for r in rows)
    totals = {
        "jobs": len(rows),
        "decisions": sum(r["decisions"] for r in rows),
        "accept": sum(r["accept"] for r in rows),
        "refus": sum(r["refus"] for r in rows),
        "reset": sum(r["reset"] for r in rows),
        "human": human,
        "part_lot": round(sum(r["bulk"] for r in rows) / human, 4) if human else None,
        "ajouts_manuels": sum(r["ajouts_manuels"] for r in rows),
        "span_s": round(sum(r["span_s"] for r in rows), 1),
        "active_s": round(sum(r["active_s"] for r in rows), 1),
        "pauses": sum(r["pauses"] for r in rows),
        "pause_s": round(sum(r["pause_s"] for r in rows), 1),
        "jobs_avec_gold": sum(1 for r in rows if r["gold"]),
    }
    ents = [c for c in ent_counts if c is not None]
    rels = [c for c in rel_counts if c is not None]
    if ents:
        totals["entities_apres_revue"] = metrics.micro(ents).as_dict()
    if rels:
        totals["relations_apres_revue"] = metrics.micro(rels).as_dict()
    return {
        "commande": "python -m evaluation review-effort",
        "pause_threshold_s": pause_threshold,
        "audit_events": audit,
        "gold_root": str(gold_root) if gold_root else None,
        "jobs": rows,
        "totals": totals,
        "notes": [
            "durée de revue reconstituée depuis review_decisions.created_at (décisions human/human_bulk)",
            "ajouts manuels et modifications horodatés par audit_events seulement quand la table existe",
            "précision/rappel calculés sur accepted=1 (bundle après revue), gold in-house seulement",
        ],
    }


def _fmt_pct(x) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def _fmt_min(seconds: float) -> str:
    return f"{seconds / 60:.1f}"


def format_table(report: dict) -> str:
    """The report as aligned text columns: one line per job, a totals line."""
    head = (f"{'rapport':<34} {'déc':>4} {'acc':>4} {'ref':>4} {'reset':>5} {'lot':>6} "
            f"{'ajout':>5} {'modif':>5} {'span_min':>8} {'actif_min':>9} {'pauses':>6} {'gold'}")
    lines = [head, "-" * len(head)]
    for r in report["jobs"]:
        lines.append(
            f"{r['rapport'][:34]:<34} {r['decisions']:>4} {r['accept']:>4} {r['refus']:>4} "
            f"{r['reset']:>5} {_fmt_pct(r['part_lot']):>6} {r['ajouts_manuels']:>5} "
            f"{'-' if r['modifications'] is None else r['modifications']:>5} "
            f"{_fmt_min(r['span_s']):>8} {_fmt_min(r['active_s']):>9} {r['pauses']:>6} "
            f"{r['gold'] or '-'}")
    t = report["totals"]
    lines.append("-" * len(head))
    lines.append(
        f"{'TOTAL (' + str(t['jobs']) + ' rapports)':<34} {t['decisions']:>4} {t['accept']:>4} "
        f"{t['refus']:>4} {t['reset']:>5} {_fmt_pct(t['part_lot']):>6} {t['ajouts_manuels']:>5} "
        f"{'-':>5} {_fmt_min(t['span_s']):>8} {_fmt_min(t['active_s']):>9} {t['pauses']:>6} "
        f"{t['jobs_avec_gold']} gold")
    if "entities_apres_revue" in t:
        e, rel = t["entities_apres_revue"], t.get("relations_apres_revue")
        lines.append("")
        lines.append(f"bundle après revue (accepted=1), {t['jobs_avec_gold']} rapport(s) avec gold :")
        lines.append(f"  entités    P {e['precision']:.4f}  R {e['recall']:.4f}  F1 {e['f1']:.4f}  "
                     f"(tp {e['tp']}, fp {e['fp']}, fn {e['fn']})")
        if rel:
            lines.append(f"  relations  P {rel['precision']:.4f}  R {rel['recall']:.4f}  F1 {rel['f1']:.4f}  "
                         f"(tp {rel['tp']}, fp {rel['fp']}, fn {rel['fn']})")
    for n in report["notes"]:
        lines.append(f"note: {n}")
    return "\n".join(lines)


def format_markdown(report: dict) -> str:
    """The same report as Markdown tables, for docs/eval/."""
    lines = ["| rapport | job | décisions | accept | refus | reset | part en lot | ajouts manuels | "
             "modifications | span (min) | actif (min) | pauses | gold |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    for r in report["jobs"]:
        lines.append(
            f"| {r['rapport']} | `{r['job_id'][:8]}` | {r['decisions']} | {r['accept']} | {r['refus']} "
            f"| {r['reset']} | {_fmt_pct(r['part_lot'])} | {r['ajouts_manuels']} "
            f"| {'-' if r['modifications'] is None else r['modifications']} "
            f"| {_fmt_min(r['span_s'])} | {_fmt_min(r['active_s'])} | {r['pauses']} | {r['gold'] or '-'} |")
    t = report["totals"]
    lines += ["", "| TOTAL | rapports | décisions | accept | refus | reset | part en lot | ajouts | modifs | "
              "span (min) | actif (min) | pauses | gold |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
              f"| **{t['jobs']}** | | {t['decisions']} | {t['accept']} | {t['refus']} | {t['reset']} "
              f"| {_fmt_pct(t['part_lot'])} | {t['ajouts_manuels']} | - | {_fmt_min(t['span_s'])} "
              f"| {_fmt_min(t['active_s'])} | {t['pauses']} | {t['jobs_avec_gold']} |"]
    if "entities_apres_revue" in t:
        e, rel = t["entities_apres_revue"], t.get("relations_apres_revue")
        lines += ["", "| couche après revue | P | R | F1 | tp | fp | fn |",
                  "|---|---:|---:|---:|---:|---:|---:|",
                  f"| entités | {e['precision']:.4f} | {e['recall']:.4f} | {e['f1']:.4f} "
                  f"| {e['tp']} | {e['fp']} | {e['fn']} |"]
        if rel:
            lines.append(f"| relations | {rel['precision']:.4f} | {rel['recall']:.4f} | {rel['f1']:.4f} "
                         f"| {rel['tp']} | {rel['fp']} | {rel['fn']} |")
    return "\n".join(lines) + "\n"


def connect(url: str):
    """A read-only connection to the job store: `default_transaction_read_only`
    is set for the session, so the command cannot write even by mistake."""
    from api.db_backend import PgConnection
    conn = PgConnection(url, application_name="ctiparsor-review-effort")
    conn.execute("SET default_transaction_read_only = on")
    return conn


def cmd(args) -> None:
    """`python -m evaluation review-effort`: print the per-report table of the
    review effort recorded in a job store, and optionally write it as JSON
    (--json) or Markdown (--markdown)."""
    url = args.db or (os.getenv("DATABASE_URL") or "").strip() or None
    if not url:
        sys.exit("review-effort a besoin de --db postgresql://... (ou de DATABASE_URL)")
    gold_root = args.gold or (_ROOT / "data" / "eval" / "inhouse")
    conn = connect(url)
    try:
        report = build_report(conn, gold_root=gold_root,
                              pause_threshold=args.pause_threshold, job_id=args.job)
    except RuntimeError as exc:
        sys.exit(str(exc))
    finally:
        conn.close()
    print(format_table(report))
    if args.json_path:
        path = Path(args.json_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        print(f"json -> {path}")
    if args.markdown:
        path = Path(args.markdown)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(format_markdown(report), encoding="utf-8")
        print(f"markdown -> {path}")
