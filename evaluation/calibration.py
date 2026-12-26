"""Reliability curve of the confidence a run ships (issue #934, ADR-0134).

    python -m evaluation calibration --name <run>       # AnnoCTR run under data/eval/runs/<run>/
    python -m evaluation calibration --inhouse <run>     # in-house run under data/eval/inhouse-runs/<run>/
    ... --json <path>  --markdown docs/eval/confidence-calibration-<run>.md

Reads an EXISTING run — no extraction is relaunched.  The per-document records
under `docs/` carry every entity with its production source and its confidence;
the exported bundles under `bundles/` (in-house runs, ADR-0096) are the only
place a relationship's confidence is recorded, so the relations layer is
measured on bundle runs only.  Each item is labelled correct or not against
the gold of its set (AnnoCTR split, or the in-house gold), then bucketed by
confidence tranche: the table, the ECE and the auto-accept count at 0.90 come
out, before and after the score policy of `pipeline.calibration` (the cap by
production mode) is applied to the recorded scores.

Correctness rules, kept identical to the scorers: an entity is correct when it
is an exact, one-to-one pair with a gold entity of its type (the strict pair of
`metrics.score_entities`); an IoC when its refanged, normalised
(type, value) is in the gold `iocs` (minus the gold `observables`, as
`evaluation.inhouse.score` does); a technique when the canonical parent of its
id is a gold technique (the parent level of `metrics.score_ttps`); a relation
when its normalised (source, type, target) — endpoints resolved to gold names
as `evaluation.inhouse.score_bundle` does — is a stated gold triple.  A
distinct relation triple is counted once, with the attributes of its first
bundle relationship, in bundle order.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import annoctr, attack, inhouse, metrics  # noqa: E402
from evaluation import bundle as bundle_eval  # noqa: E402
from pipeline import attack_data  # noqa: E402
from pipeline.calibration import (  # noqa: E402
    MODE_CONFIDENCE_CAP,
    apply_score_table,
    cap_confidence,
    isotonic_blocks,
)
from pipeline.decisions import AUTO_ACCEPT_LEVEL  # noqa: E402

DATA = _ROOT / "data"
OUT = DATA / "eval"

#: confidence tranches, in report order; "none" = the item carries no score
BUCKET_ORDER = ("0-9", "10-19", "20-29", "30-39", "40-49",
                "50-59", "60-69", "70-79", "80-89", "90-100", "none")


# ── tranches ─────────────────────────────────────────────────────────────────

def normalize_confidence(c) -> float | None:
    """A confidence on either scale (0-1 in run records, 0-100 in bundles) as
    0-100; None (or non-finite) when the item carries no score."""
    if c is None:
        return None
    c = float(c)
    if not math.isfinite(c):
        return None
    return c * 100.0 if c <= 1.0 else c


def bundle_confidence(c) -> float | None:
    """A bundle relationship's confidence as 0-100, verbatim: STIX 2.1 carries
    0-100 there, so a recorded `1` is 1% and must NOT be rescaled to 100 (the
    0-1 scale is the run records', read with `normalize_confidence`).  None or
    non-finite is None; out-of-range is clamped, never rescaled."""
    if c is None:
        return None
    c = float(c)
    if not math.isfinite(c):
        return None
    return min(100.0, max(0.0, c))


def bucket_label(conf) -> str:
    """The tranche of a confidence on the 0-100 scale (as every `Item` carries
    it, after `normalize_confidence` for run records or `bundle_confidence` for
    bundle relationships): "90-100" at or above 90, ten-point tranches below,
    "none" without a score.  Never rescaled here: a bundle score of 1 is 1%."""
    if conf is None:
        return "none"
    pct = float(conf)
    if not math.isfinite(pct):
        return "none"
    pct = min(100.0, max(0.0, pct))
    if pct >= 90:
        return "90-100"
    lo = int(pct // 10) * 10
    return f"{lo}-{lo + 9}"


@dataclass(frozen=True)
class Item:
    """One scored element of a run: what the run shipped, and whether it was right."""
    layer: str                 # iocs, techniques, relations, or the entity type
    source: str                # production source: entity source, or the relation's mode
    confidence: float | None   # 0-100, None = no score recorded
    correct: bool
    doc_id: str
    key: str                   # dedup key (normalised value / id / triple)


# ── the table, the ECE, the auto-accept ──────────────────────────────────────

def table(items: list[Item]) -> list[dict]:
    """Rows of (layer, production source, tranche): n, correct, precision and
    the mean confidence — every row with its denominator."""
    groups: dict[tuple[str, str, str], dict] = {}
    for it in items:
        b = bucket_label(it.confidence)
        g = groups.setdefault((it.layer, it.source, b),
                              {"n": 0, "correct": 0, "conf_sum": 0.0, "conf_n": 0})
        g["n"] += 1
        g["correct"] += 1 if it.correct else 0
        if it.confidence is not None:
            g["conf_sum"] += it.confidence
            g["conf_n"] += 1
    rows = [{"layer": layer, "source": source, "bucket": b, "n": g["n"],
             "correct": g["correct"], "precision": round(g["correct"] / g["n"], 4),
             "mean_confidence": round(g["conf_sum"] / g["conf_n"], 2) if g["conf_n"] else None}
            for (layer, source, b), g in groups.items()]
    order = {b: i for i, b in enumerate(BUCKET_ORDER)}
    rows.sort(key=lambda r: (r["layer"], r["source"], order.get(r["bucket"], 99)))
    return rows


def layer_summary(items: list[Item], layer: str) -> dict:
    """One layer's totals and its ECE: the confidence-weighted gap between the
    observed precision and the mean score, over the items that carry a score."""
    rows = [r for r in table(items) if r["layer"] == layer]
    n = sum(r["n"] for r in rows)
    correct = sum(r["correct"] for r in rows)
    scored = [r for r in rows if r["bucket"] != "none"]
    total = sum(r["n"] for r in scored)
    ece = (sum(r["n"] / total * abs(r["precision"] - (r["mean_confidence"] or 0.0) / 100.0)
               for r in scored) if total else None)
    return {"layer": layer, "n": n, "correct": correct,
            "precision": round(correct / n, 4) if n else None,
            "ece": round(ece, 4) if ece is not None else None}


def auto_accept(items: list[Item], level: float = AUTO_ACCEPT_LEVEL * 100) -> dict:
    """What passes the auto-accept tier: the items at or above `level` (0-100),
    their count and their precision, overall and per layer / per tranche."""
    sel = [it for it in items if it.confidence is not None and it.confidence >= level]
    n = len(sel)
    correct = sum(1 for it in sel if it.correct)

    def group_by(attr: str) -> dict:
        out: dict[str, dict] = {}
        for it in sel:
            d = out.setdefault(getattr(it, attr) if attr != "bucket" else bucket_label(it.confidence),
                               {"n": 0, "correct": 0})
            d["n"] += 1
            d["correct"] += 1 if it.correct else 0
        return out

    return {"level": level, "n": n, "correct": correct,
            "precision": round(correct / n, 4) if n else None,
            "by_layer": group_by("layer"), "by_bucket": group_by("bucket")}


def apply_correction(items: list[Item],
                     mode_caps: dict[str, float] | None = None,
                     score_tables: dict[tuple[str, str], list] | None = None) -> list[Item]:
    """The same items with the corrected score: the cap of their production
    mode (`pipeline.calibration.cap_confidence`), then the isotonic table of
    their (layer, source) when one is given.  An item without a score keeps
    none.  Used to measure a correction before/after on the same run."""
    mode_caps = MODE_CONFIDENCE_CAP if mode_caps is None else mode_caps
    out = []
    for it in items:
        conf = it.confidence
        if conf is not None:
            if it.source in mode_caps:
                conf = cap_confidence(conf / 100.0, it.source) * 100.0
            if score_tables and (it.layer, it.source) in score_tables:
                conf = apply_score_table(score_tables[(it.layer, it.source)], conf / 100.0) * 100.0
        out.append(replace(it, confidence=conf))
    return out


def fit_score_tables(items: list[Item]) -> dict[tuple[str, str], list]:
    """One isotonic fit per (layer, production source) over (score, correct)
    pairs — the table `apply_correction` maps scores through.  Sources with no
    scored item get no table."""
    points: dict[tuple[str, str], list[tuple[float, bool]]] = {}
    for it in items:
        if it.confidence is None:
            continue
        points.setdefault((it.layer, it.source), []).append((it.confidence / 100.0, it.correct))
    return {k: isotonic_blocks(v) for k, v in points.items() if v}


# ── production mode of a bundle relationship ────────────────────────────────

def relation_mode(rel: dict) -> str:
    """How a bundle relationship was produced, from its own provenance
    properties: the inference rule, the policy pin, a quoted sentence (the
    report states it), else the Why line of its description."""
    rule = rel.get("x_inference_rule")
    if isinstance(rule, str) and rule:
        return rule.split(":", 1)[0]
    if rel.get("x_policy_rule"):
        return "policy_pin"
    if rel.get("x_evidence_text"):
        return "stated"
    desc = rel.get("description") or ""
    if "states this link in the sentence quoted above" in desc:
        return "stated"
    if "as a threat actor and" in desc and "every target" in desc:
        return "co_mention_targets"
    if "associates the indicator value" in desc:
        return "indicator_association"
    if "in its title" in desc:
        return "rule_title"
    if "policy rule" in desc:
        return "policy_pin"
    return "other"


# ── run reading (no extraction) ──────────────────────────────────────────────
# The bound of evaluation.__main__.MAX_SCORE_BYTES, repeated here: __main__ imports this module.
MAX_BUNDLE_BYTES = 50 * 1024 * 1024

_RUN_NAME = re.compile(r"[\w.-]+")


def _run_dir(base: Path, name: str) -> Path:
    """The folder of a run under `base`; a run name is a folder name, never a
    path — checked before any read or write."""
    if not _RUN_NAME.fullmatch(name or "") or ".." in name or name == ".":
        sys.exit(f"invalid run name {name!r}: expected [A-Za-z0-9_.-]+ without '..'")
    d = (base / name).resolve()
    if not d.is_relative_to(base.resolve()):
        sys.exit(f"invalid run name {name!r}: escapes {base}")
    return d


def run_release(meta: dict) -> str:
    """The ATT&CK release a run's pipeline ran on (its manifest; the default
    track for a run from before the manifest recorded it)."""
    recorded = ((meta.get("manifest") or {}).get("attack") or {}).get("release")
    return str(recorded) if recorded else attack.default_release()


def _canonical_fn(release: str | None = None):
    cat = attack.Catalogue.for_release(release or attack_data.current().version, data_dir=DATA)
    cache: dict[str, str | None] = {}

    def canonical(tid: str) -> str | None:
        if tid not in cache:
            r = cat.resolve(tid)
            cache[tid] = r.canonical if r.in_pipeline else None
        return cache[tid]
    return canonical, cat


def _docs(split: str) -> list[annoctr.AnnoctrDoc]:
    return [d for d in annoctr.load(splits=(split,)) if "cyber" in d.layers]


def _layer_of_type(etype: str) -> str:
    if etype == "ttp":
        return "techniques"
    if etype in inhouse.IOC_TYPES:
        return "iocs"
    return etype


def _entity_items(pred: dict, correct, doc_id: str,
                  types: set[str] | None = None) -> list[Item]:
    """The entity rows of one run record, deduplicated on (type, normalised
    value) — first occurrence wins for the source and the score, as the
    scorers deduplicate too.  `types`: the gold's entity types; a prediction of
    a type the gold does not annotate is not scored (it would be a false
    positive by construction)."""
    seen: set[tuple[str, str]] = set()
    out = []
    for e in pred.get("entities", []):
        t, v = e.get("type"), e.get("value")
        if not t or not v or t == "ttp":
            continue
        if types is not None and t not in types:
            continue
        # An IoC is the same one under the rule of inhouse.score, which refangs and keeps the case of a path.
        key = inhouse._ioc_norm(t, v) if t in inhouse.IOC_TYPES else (t, next(iter(metrics.norm_forms([v]))))
        if key in seen:
            continue
        seen.add(key)
        out.append(Item(layer=_layer_of_type(t), source=str(e.get("source") or "unknown"),
                        confidence=normalize_confidence(e.get("confidence")),
                        correct=bool(correct(t, v)), doc_id=doc_id, key=f"{t}|{key[1]}"))
    return out


def _matched_entities(pred: dict, types: set[str], gold_entities: list) -> set[tuple[str, str]]:
    """The predicted entities of `types` that `metrics.score_entities` pairs with
    a gold entity, one-to-one (#1581): a second prediction of the same entity is wrong."""
    preds = [(e["type"], e["value"]) for e in pred.get("entities", [])
             if e.get("type") in types and e.get("value") and e.get("type") != "ttp"]
    return metrics.exact_entity_predictions(preds, gold_entities)


def _technique_items(pred: dict, canonical, gold_parents: set[str], doc_id: str) -> list[Item]:
    """The predicted technique ids of one run record.  A selected technique the
    run recorded no entity row for carries no score ("none" tranche)."""
    conf_by_id: dict[str, float | None] = {}
    src_by_id: dict[str, str] = {}
    for e in pred.get("entities", []):
        if e.get("type") == "ttp" and e.get("mitre_id"):
            conf_by_id[e["mitre_id"].upper()] = e.get("confidence")
            src_by_id[e["mitre_id"].upper()] = str(e.get("source") or "unknown")
    out = []
    for tid in pred.get("ttp_ids", []):
        tid_u = str(tid).upper()
        c = canonical(tid_u)
        correct = bool(c and c.split(".", 1)[0] in gold_parents)
        out.append(Item(layer="techniques", source=src_by_id.get(tid_u, "unrecorded"),
                        confidence=normalize_confidence(conf_by_id.get(tid_u)),
                        correct=correct, doc_id=doc_id, key=tid_u))
    return out


def annoctr_items(run_dir: Path, name: str) -> tuple[list[Item], list[str]]:
    """Entity and technique items of an AnnoCTR run, against its split's gold.
    AnnoCTR annotates no IoC layer and no relationship, and run records carry
    no relation confidence — both are noted, not guessed."""
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    split = meta["split"]
    canonical, _cat = _canonical_fn(run_release(meta))
    docs = {d.doc_id: d for d in _docs(split)}
    items: list[Item] = []
    scored_docs = 0
    for p in sorted((run_dir / "docs").glob("*.json")):
        pred = json.loads(p.read_text(encoding="utf-8"))
        if "error" in pred:
            continue
        d = docs.get(p.stem)
        if d is None:
            continue
        scored_docs += 1
        types = set(d.evaluable()["entity_types"])
        gold_entities = [(ge.etype, ge.label, ge.surfaces) for ge in d.entities.values() if ge.etype in types]
        matched = _matched_entities(pred, types, gold_entities)

        def correct(t, v, _m=matched):
            return (t, next(iter(metrics.norm_forms([v])))) in _m

        items += _entity_items(pred, correct, p.stem, types=types)
        gold_parents = {c.split(".", 1)[0] for t in d.technique_kinds() if (c := canonical(t))}
        items += _technique_items(pred, canonical, gold_parents, p.stem)
    notes = [
        f"{scored_docs} documents of split {split} scored against the AnnoCTR gold",
        "relations: an AnnoCTR run record carries no relationship confidence (no bundle is "
        "written) — the relations layer is measured on in-house bundle runs only",
        "iocs: AnnoCTR annotates no IoC layer — the iocs layer is measured on the in-house gold only",
    ]
    return items, notes


def _relation_items(run_dir: Path, pred: dict, doc, doc_id: str) -> tuple[list[Item], str | None]:
    """The shipped relationships of one in-house run document, read from its
    exported bundle (the only place the confidence is recorded), labelled
    against the stated gold triples, endpoints resolved to gold names as
    `evaluation.inhouse.score_bundle` does."""
    bf = pred.get("bundle_file")
    if not isinstance(bf, str) or not bf:
        return [], "no bundle recorded for this document"
    # The run record is data, not a trusted path: the bundle must resolve
    # inside the run folder and match the hash the run recorded — the same
    # checks evaluation.__main__._bundle_projection applies (secrev-934).
    root = run_dir.resolve()
    path = (root / bf).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return [], f"bundle refused, outside the run folder: {bf}"
    # read bounded, as a score report (#1659): the size is checked before the read
    if path.stat().st_size > MAX_BUNDLE_BYTES:
        return [], "bundle too large"
    raw = path.read_bytes()[: MAX_BUNDLE_BYTES + 1]
    if len(raw) > MAX_BUNDLE_BYTES:
        return [], "bundle too large"
    expected = pred.get("bundle_sha256")
    if isinstance(expected, str) and expected and hashlib.sha256(raw).hexdigest() != expected:
        return [], "bundle changed since the run (sha256)"
    try:
        bundle = json.loads(raw)
    except (ValueError, RecursionError):
        return [], "bundle is not JSON"
    proj = bundle_eval.project(bundle)
    objs = [o for o in bundle.get("objects", []) if isinstance(o, dict)]
    by_id = {o["id"]: o for o in objs if isinstance(o.get("id"), str)}
    rel_objs = [o for o in objs if o.get("type") == "relationship"
                and o.get("relationship_type") != "based-on"
                and isinstance(o.get("source_ref"), str) and o["source_ref"] in by_id
                and isinstance(o.get("target_ref"), str) and o["target_ref"] in by_id]
    if len(rel_objs) != len(proj["relations"]):
        return [], "bundle projection and relationship objects do not align"

    g = doc.gold
    names: dict[str, str] = {}
    for e in g.get("entities", []):
        for f in metrics.norm_forms([e["value"], *e.get("aliases", [])]):
            names.setdefault(f, e["value"])
    for i in g.get("iocs", []):
        names.setdefault(next(iter(metrics.norm_forms([i["value"]]))), i["value"])

    def one(v: str) -> str:
        return next(iter(metrics.norm_forms([v])))

    def end(forms: list[str]) -> str:
        for f in forms:
            if one(f) in names:
                return names[one(f)]
        return forms[0]

    def gold_end(v: str) -> str:
        return names.get(one(v), v)

    gold_stated = {metrics.norm_triple((gold_end(r["source"]), r["type"], gold_end(r["target"])))
                   for r in inhouse.stated_relations(g)}
    items: list[Item] = []
    seen: set[tuple[str, str, str]] = set()
    for obj, rel in zip(rel_objs, proj["relations"], strict=True):
        triple = metrics.norm_triple((end(rel["source"]), rel["type"], end(rel["target"])))
        if triple in seen:      # a distinct triple counts once, first occurrence wins
            continue
        seen.add(triple)
        items.append(Item(layer="relations", source=relation_mode(obj),
                          confidence=bundle_confidence(obj.get("confidence")),
                          correct=triple in gold_stated, doc_id=doc_id, key=str(triple)))
    return items, None


def inhouse_items(run_dir: Path, name: str) -> tuple[list[Item], list[str]]:
    """Every layer of an in-house run: entities, IoCs and techniques from the
    run record, relations from the exported bundles — against the in-house gold."""
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    canonical, _cat = _canonical_fn(run_release(meta))
    golds = {d.doc_id: d for d in inhouse.load()}
    items: list[Item] = []
    notes: list[str] = []
    scored_docs = 0
    for p in sorted((run_dir / "docs").glob("*.json")):
        pred = json.loads(p.read_text(encoding="utf-8"))
        if "error" in pred:
            continue
        doc = golds.get(p.stem)
        if doc is None:
            notes.append(f"{p.stem}: no gold in the in-house set, skipped")
            continue
        scored_docs += 1
        g = doc.gold
        gold_entities = [(e["type"], e["value"], set(e.get("aliases", [])) | {e["value"]})
                         for e in g.get("entities", [])]
        gold_iocs = {inhouse._ioc_norm(i["type"], i["value"]) for i in g.get("iocs", [])}
        observable = {inhouse._obs_key(o["type"], o["value"]) for o in g.get("observables", [])}

        def neither(e, _gi=gold_iocs, _obs=observable) -> bool:
            # a gold observable the pipeline extracted is neither a hit nor a FP (inhouse.score)
            t, v = e.get("type"), e.get("value")
            if t not in inhouse.IOC_TYPES or not v:
                return False
            pair = inhouse._ioc_norm(t, v)
            return pair not in _gi and inhouse._obs_key(*pair) in _obs

        kept = {**pred, "entities": [e for e in pred.get("entities", []) if not neither(e)]}
        matched = _matched_entities(kept, inhouse.ENTITY_LAYER_TYPES, gold_entities)

        def correct(t, v, _gi=gold_iocs, _m=matched):
            if t in inhouse.IOC_TYPES:
                return inhouse._ioc_norm(t, v) in _gi
            return (t, next(iter(metrics.norm_forms([v])))) in _m

        # the types inhouse.score scores: the IoC types minus the host artifacts the gold does not annotate
        scored_types = ((inhouse.IOC_TYPES - inhouse.HOST_ARTIFACT_IOC_TYPES)
                        | {t for t, _ in gold_iocs} | inhouse.ENTITY_LAYER_TYPES)
        items += _entity_items(kept, correct, p.stem, types=scored_types)
        gold_parents = {c.split(".", 1)[0] for t in g.get("techniques", [])
                        if (c := canonical(str(t.get("id", "")).upper()))}
        items += _technique_items(pred, canonical, gold_parents, p.stem)
        rel_items, problem = _relation_items(run_dir, pred, doc, p.stem)
        if problem:
            notes.append(f"{p.stem}: relations not measured ({problem})")
        items += rel_items
    notes.insert(0, f"{scored_docs} documents scored against the in-house gold")
    return items, notes


# ── report ───────────────────────────────────────────────────────────────────

def build_report(name: str, set_kind: str, items: list[Item], notes: list[str]) -> dict:
    """The full report: the table with denominators, the per-layer ECE, and the
    auto-accept at 0.90 before and after the mode caps are applied to the
    recorded scores."""
    rows = table(items)
    layers = {layer: layer_summary(items, layer)
              for layer in sorted({r["layer"] for r in rows})}
    after = apply_correction(items)
    return {
        "run": name, "set": set_kind, "auto_accept_level": AUTO_ACCEPT_LEVEL,
        "buckets": list(BUCKET_ORDER), "notes": notes,
        "rows": rows, "layers": layers,
        "auto_accept_before": auto_accept(items, AUTO_ACCEPT_LEVEL * 100),
        "rows_after_correction": table(after),
        "auto_accept_after": auto_accept(after, AUTO_ACCEPT_LEVEL * 100),
    }


def _print_rows(rows: list[dict]) -> None:
    print(f"  {'layer':<14} {'source':<22} {'tranche':<8} {'n':>5} {'correct':>7} "
          f"{'précision':>9} {'conf moy':>8}")
    for r in rows:
        print(f"  {r['layer']:<14} {r['source']:<22} {r['bucket']:<8} {r['n']:>5} "
              f"{r['correct']:>7} {r['precision']:>9.3f} "
              f"{'' if r['mean_confidence'] is None else format(r['mean_confidence'], '>8.1f')}")


def print_report(report: dict) -> None:
    print(f"{report['run']} [{report['set']}] — courbe de fiabilité de la confiance")
    for note in report["notes"]:
        print(f"  note: {note}")
    for layer, s in report["layers"].items():
        print(f"  couche {layer:<14} n={s['n']:>4} correct={s['correct']:>4} "
              f"précision={s['precision']} ECE={s['ece']}")
    print("  avant correction:")
    _print_rows(report["rows"])
    print("  après correction (plafond par mode de production):")
    _print_rows(report["rows_after_correction"])
    for side in ("before", "after"):
        aa = report[f"auto_accept_{side}"]
        print(f"  auto-accept à {report['auto_accept_level']} ({side}): n={aa['n']} "
              f"correct={aa['correct']} précision={aa['precision']} par couche={aa['by_layer']}")


def markdown(report: dict) -> str:
    """The report as a Markdown page for docs/eval/."""
    lines = [
        f"# Courbe de fiabilité de la confiance — run `{report['run']}` ({report['set']})",
        "",
        "Issue #934, ADR-0134. Mesurée par `python -m evaluation calibration` depuis un run "
        "existant (aucune extraction relancée). Chaque ligne a son dénominateur `n` ; "
        "`précision` = correct/n ; `conf moy` = confiance moyenne de la tranche (0-100).",
        "",
    ]
    for note in report["notes"]:
        lines.append(f"> {note}")
    if report["notes"]:
        lines.append("")
    lines += ["## Par couche", "",
              "| couche | n | correct | précision | ECE |", "|---|---:|---:|---:|---:|"]
    for s in report["layers"].values():
        lines.append(f"| {s['layer']} | {s['n']} | {s['correct']} | {s['precision']} | {s['ece']} |")
    lines += ["", "## Table par couche, source de production et tranche de confiance", "",
              "| couche | source | tranche | n | correct | précision | conf moy |",
              "|---|---|---|---:|---:|---:|---:|"]
    for r in report["rows"]:
        mc = "" if r["mean_confidence"] is None else f"{r['mean_confidence']:.1f}"
        lines.append(f"| {r['layer']} | {r['source']} | {r['bucket']} | {r['n']} | {r['correct']} "
                     f"| {r['precision']:.3f} | {mc} |")
    lines += ["", "## Après correction (plafond par mode de production, ADR-0134)", "",
              "| couche | source | tranche | n | correct | précision | conf moy |",
              "|---|---|---|---:|---:|---:|---:|"]
    for r in report["rows_after_correction"]:
        mc = "" if r["mean_confidence"] is None else f"{r['mean_confidence']:.1f}"
        lines.append(f"| {r['layer']} | {r['source']} | {r['bucket']} | {r['n']} | {r['correct']} "
                     f"| {r['precision']:.3f} | {mc} |")
    lines += ["", "## Auto-accept à 0,90", "",
              "| | n | correct | précision |", "|---|---:|---:|---:|"]
    for side in ("before", "after"):
        aa = report[f"auto_accept_{side}"]
        lines.append(f"| {side} | {aa['n']} | {aa['correct']} | "
                     f"{'' if aa['precision'] is None else format(aa['precision'], '.3f')} |")
    lines += ["", "Par couche (avant): " + json.dumps(report["auto_accept_before"]["by_layer"],
                                                      ensure_ascii=False), ""]
    return "\n".join(lines)


def cmd_calibration_for_paths(run_dir: Path, set_name: str, *, inhouse: bool,
                              json_path: str | None, markdown_path: str | None) -> dict:
    """Measure one run folder and write its report; returns the report."""
    docs_dir = run_dir / "docs"
    if not docs_dir.is_dir() or not any(docs_dir.iterdir()):
        sys.exit(f"no document recorded under {docs_dir} — nothing to measure")
    if inhouse:
        items, notes = inhouse_items(run_dir, set_name)
        set_kind = "inhouse"
    else:
        items, notes = annoctr_items(run_dir, set_name)
        set_kind = "annoctr"
    if not items:
        sys.exit(f"no document recorded under {run_dir}/docs — nothing to measure")
    report = build_report(set_name, set_kind, items, notes)
    out = Path(json_path) if json_path else OUT / f"calibration-{set_name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print_report(report)
    print(f"written to {out}")
    if markdown_path:
        md = Path(markdown_path)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(markdown(report), encoding="utf-8")
        print(f"markdown -> {md}")
    return report


def cmd(args) -> None:
    """`python -m evaluation calibration`: the reliability table of one existing
    run — --name for an AnnoCTR run, --inhouse for an in-house bundle run."""
    if args.inhouse:
        run_dir = _run_dir(OUT / "inhouse-runs", args.inhouse)
        name, inhouse = args.inhouse, True
    elif args.name:
        run_dir = _run_dir(OUT / "runs", args.name)
        name, inhouse = args.name, False
    else:
        sys.exit("calibration needs --name <run> (AnnoCTR) or --inhouse <run> (in-house set)")
    cmd_calibration_for_paths(run_dir, name, inhouse=inhouse,
                              json_path=args.json_path, markdown_path=args.markdown)
