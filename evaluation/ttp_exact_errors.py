"""Classify a run's exact-id (sub-technique) errors, with denominators (#935, #981).

`python -m evaluation ttp-errors` splits a run's errors at the PARENT level
(never retrieved / retrieved not selected / FP origin, ADR-0072).  This module
splits the same errors at the EXACT id level — the id a Navigator layer or an
OpenCTI bundle carries — and answers the questions #935 and #981 ask:

  * bonne parente, mauvaise sous-technique (the parent was found, the sub was not) ;
  * sous-technique prédite alors que le gold n'a que le parent, and the inverse ;
  * sous-technique jamais retrouvée (perdue au 2c) ou présente mais écartée au 3f ;
  * convention d'annotation du gold (AnnoCTR annote-t-il au niveau parent ?) ;
  * #981: parmi les erreurs de sous-technique, combien opposent deux techniques
    dont les 180 premiers caractères de définition ne permettent pas de trancher ;
  * #981: avec --budget-replay, combien de candidats le budget de l'invite (3f)
    retire par morceau, et combien étaient du gold.

Reads a run under data/eval/runs/<name>/ (read-only) plus the AnnoCTR gold.
With --budget-replay it recomputes the retrieval candidates per chunk
(deterministic: same corpus, method and encoder as the run) and replays
`_fit_candidates` — no LLM call is made.

  python -m evaluation.ttp_exact_errors --run sel-dev-dcd685e --budget-replay

Writes data/eval/ttp-exact-errors-<run>.json and prints the tables.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import annoctr, attack, metrics  # noqa: E402

DATA = _ROOT / "data"
OUT = DATA / "eval"

# The exact-id error classes of a gold technique.
EXACT_FOUND = "exact_found"
PARENT_FOUND_SUB_NOT_SELECTED = "parent_found__sub_candidate_not_selected"   # écartée au 3f
PARENT_FOUND_SUB_NEVER_RETRIEVED = "parent_found__sub_never_retrieved"        # perdue au 2c
PARENT_NOT_SELECTED = "parent_candidate_not_selected"                         # 3f, niveau parent
PARENT_NEVER_RETRIEVED = "parent_never_retrieved"                             # 2c
# ...and what the run predicted for that parent instead.
PRED_SIBLING_SUB = "pred_sibling_sub"
PRED_PARENT_ONLY = "pred_parent_only"
# False positives at the exact level.
FP_SUB_GOLD_PARENT_ONLY = "fp_sub__gold_parent_only"       # convention d'annotation
FP_WRONG_SIBLING_SUB = "fp_wrong_sibling_sub"
FP_NEW_PARENT = "fp_new_parent"


def _parent(tid: str) -> str:
    return tid.split(".", 1)[0].upper()


def _canon_fn(release: str | None, run_release: str):
    cat = attack.Catalogue.for_release(release, data_dir=DATA)
    cache: dict[str, str | None] = {}

    def canonical(tid: str) -> str | None:
        if tid not in cache:
            r = cat.resolve(tid)
            cache[tid] = r.canonical if r.in_pipeline else None
        return cache[tid]
    return canonical, cat


_RUN_NAME = re.compile(r"[\w.-]+")


def _run_dir(name: str) -> Path:
    """The folder of a run under OUT/runs.  A run name is a folder name, never
    a path: word characters, dots and hyphens only, no "..", and the resolved
    path must stay under OUT/runs — the same contract as
    evaluation.__main__._run_dir, checked before any read or write, so
    `--run ../../x` cannot read a run.json outside the runs directory and the
    report file names built from the name cannot leave OUT."""
    if not _RUN_NAME.fullmatch(name or "") or ".." in name or name == ".":
        sys.exit(f"invalid run name {name!r}: expected [A-Za-z0-9_.-]+ without '..'")
    base = (OUT / "runs").resolve()
    d = (base / name).resolve()
    if not d.is_relative_to(base):
        sys.exit(f"invalid run name {name!r}: escapes {base}")
    return d


# A run file is read bounded, the same contract as evaluation.__main__'s
# MAX_SCORE_BYTES on a score report: stat first, then at most cap+1 bytes —
# never json.loads an unbounded read of a run file (secrev-935).
MAX_RUN_FILE_BYTES = 50 * 1024 * 1024


def _read_json_bounded(path: Path):
    size = path.stat().st_size
    if size > MAX_RUN_FILE_BYTES:
        sys.exit(f"{path}: too large: {size} bytes > MAX_RUN_FILE_BYTES ({MAX_RUN_FILE_BYTES})")
    raw = path.read_bytes()[: MAX_RUN_FILE_BYTES + 1]
    if len(raw) > MAX_RUN_FILE_BYTES:
        sys.exit(f"{path}: too large: more than {MAX_RUN_FILE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        sys.exit(f"{path}: unparsable JSON: {exc}")


def _load_run(name: str) -> tuple[dict, dict[str, dict]]:
    run_dir = _run_dir(name)
    meta = _read_json_bounded(run_dir / "run.json")
    preds = {p.stem: _read_json_bounded(p)
             for p in sorted((run_dir / "docs").glob("*.json"))}
    return meta, preds


def _run_release(meta: dict) -> str:
    recorded = ((meta.get("manifest") or {}).get("attack") or {}).get("release")
    return str(recorded) if recorded else attack.default_release()


def classify_run(name: str, split: str, release: str | None = None) -> dict:
    """The exact-id error classification of one run on one split."""
    meta, preds = _load_run(name)
    canonical, cat = _canon_fn(release or _run_release(meta), _run_release(meta))
    docs = {d.doc_id: d for d in (lambda ds: [d for d in ds if "cyber" in d.layers])(
        annoctr.load(splits=(split,)))}

    from pipeline import mitre_db
    defs = {t["id"].upper(): " ".join((t.get("description") or "").split())
            for t in mitre_db.get_techniques()}

    def clip180(tid: str) -> str:
        s = defs.get(tid.upper(), "")
        return s if len(s) <= 180 else s[:179].rstrip() + "…"

    per_doc: dict[str, dict] = {}
    tallies: Counter = Counter()
    pred_for: Counter = Counter()
    fp_tallies: Counter = Counter()
    indiscernable: Counter = Counter()  # (gold sub, what was predicted instead) -> 180 chars cannot tell
    examples: dict[str, list[str]] = {k: [] for k in (
        PARENT_FOUND_SUB_NOT_SELECTED, PARENT_FOUND_SUB_NEVER_RETRIEVED,
        PARENT_NOT_SELECTED, PARENT_NEVER_RETRIEVED,
        FP_SUB_GOLD_PARENT_ONLY, FP_WRONG_SIBLING_SUB, FP_NEW_PARENT)}
    doc_scores = []

    for doc_id, p in sorted(preds.items()):
        d = docs.get(doc_id)
        if d is None or "error" in p:
            continue
        gold_kinds = d.technique_kinds()
        gold = {}
        dropped_gold = []
        for gid, kinds in gold_kinds.items():
            c = canonical(gid)
            if c is None:
                dropped_gold.append(gid)
            else:
                gold[c] = kinds
        pred = {c for x in p["ttp_ids"] if (c := canonical(x)) is not None}
        cands = {c for x in (p.get("ttp_candidates") or []) if (c := canonical(x)) is not None}
        review = {}
        for rv in p.get("ttp_review") or []:
            c = canonical(rv.get("mitre_id", ""))
            if c:
                review[c] = rv.get("reason") or ""
        gold_parents = {_parent(g) for g in gold}
        pred_parents = {_parent(x) for x in pred}

        row = metrics.score_ttps(set(p["ttp_ids"]), gold_kinds, canonical)
        doc_scores.append(row)
        doc_rows: dict[str, list[str]] = {}

        for g in sorted(gold):
            p_g = _parent(g)
            if g in pred:
                tallies[EXACT_FOUND] += 1
                continue
            in_cands, in_review = g in cands, g in review
            if p_g in pred_parents:
                preds_for_p = sorted(x for x in pred if _parent(x) == p_g)
                if p_g in preds_for_p:
                    pred_for[PRED_PARENT_ONLY] += 1
                for x in preds_for_p:
                    if x != p_g:
                        pred_for[PRED_SIBLING_SUB] += 1
                        if clip180(g) == clip180(x):
                            indiscernable[f"{g} vs {x}"] += 1
                # The gold sub was given as the parent only: the 180 chars of the
                # sub vs the parent's tell nothing apart either.
                if p_g in preds_for_p and clip180(g) == clip180(p_g):
                    indiscernable[f"{g} vs parent {p_g}"] += 1
                if in_cands:
                    cat_key = PARENT_FOUND_SUB_NOT_SELECTED
                    if in_review:
                        tallies[f"review_reason::{review[g]}"] += 1
                else:
                    cat_key = PARENT_FOUND_SUB_NEVER_RETRIEVED
                tallies[cat_key] += 1
                doc_rows.setdefault(cat_key, []).append(g)
                if len(examples[cat_key]) < 12:
                    examples[cat_key].append(f"{doc_id}: {g} (pred {preds_for_p or '—'}, "
                                             f"review: {review.get(g, '—')})")
            else:
                if p_g in cands or p_g in {_parent(r) for r in review}:
                    cat_key = PARENT_NOT_SELECTED
                else:
                    cat_key = PARENT_NEVER_RETRIEVED
                tallies[cat_key] += 1
                doc_rows.setdefault(cat_key, []).append(g)
                if len(examples[cat_key]) < 12:
                    examples[cat_key].append(f"{doc_id}: {g}")
        for f in sorted(pred - set(gold)):
            p_f = _parent(f)
            if p_f in gold_parents:
                gold_subs_of_p = [g for g in gold if _parent(g) == p_f]
                if gold_subs_of_p:
                    fp_tallies[FP_WRONG_SIBLING_SUB] += 1
                    for g in gold_subs_of_p:
                        if clip180(g) == clip180(f):
                            indiscernable[f"gold {g} vs fp {f}"] += 1
                    if len(examples[FP_WRONG_SIBLING_SUB]) < 12:
                        examples[FP_WRONG_SIBLING_SUB].append(f"{doc_id}: {f} (gold {gold_subs_of_p})")
                else:
                    fp_tallies[FP_SUB_GOLD_PARENT_ONLY] += 1
                    if len(examples[FP_SUB_GOLD_PARENT_ONLY]) < 12:
                        examples[FP_SUB_GOLD_PARENT_ONLY].append(f"{doc_id}: {f} (gold parent {p_f} only)")
            else:
                fp_tallies[FP_NEW_PARENT] += 1
                if len(examples[FP_NEW_PARENT]) < 12:
                    examples[FP_NEW_PARENT].append(f"{doc_id}: {f}")
        per_doc[doc_id] = {"gold_exact": sorted(gold), "pred_exact": sorted(pred),
                           "categories": doc_rows,
                           "parent": row.technique.as_dict(), "exact": row.subtechnique.as_dict()}

    tech = metrics.micro([metrics.Counts(**{k: v for k, v in r.technique.as_dict().items()
                                             if k in ("tp", "fp", "fn")}) for r in doc_scores])
    sub = metrics.micro([metrics.Counts(**{k: v for k, v in r.subtechnique.as_dict().items()
                                           if k in ("tp", "fp", "fn")}) for r in doc_scores])
    gold_levels = Counter("sub" if "." in g else "parent"
                          for d in docs.values() for g in d.technique_ids)
    return {
        "run": name, "split": split, "documents": len(per_doc),
        "attack_mapping": cat.summary(),
        "f1": {"parent_micro": round(tech.f1, 4), "exact_micro": round(sub.f1, 4),
               "parent_counts": tech.as_dict(), "exact_counts": sub.as_dict()},
        "gold_exact_total": tallies[EXACT_FOUND] + sum(tallies[k] for k in (
            PARENT_FOUND_SUB_NOT_SELECTED, PARENT_FOUND_SUB_NEVER_RETRIEVED,
            PARENT_NOT_SELECTED, PARENT_NEVER_RETRIEVED)),
        "pred_exact_total": sum(1 for d in per_doc.values() for _ in d["pred_exact"]),
        "tallies": dict(tallies), "pred_for_parent": dict(pred_for),
        "fp_tallies": dict(fp_tallies),
        "indiscernable_180": {"pairs": dict(indiscernable),
                              "n_pairs": sum(indiscernable.values()),
                              # Every wrong-sub prediction the pairs come from: a sibling
                              # sub emitted for a found parent, the bare parent emitted
                              # for a gold sub, and an exact-level FP sibling sub.  Those
                              # live in pred_for/fp_tallies, not in tallies.
                              "n_wrong_sub_pairs": (pred_for[PRED_SIBLING_SUB] + pred_for[PRED_PARENT_ONLY]
                                                    + fp_tallies[FP_WRONG_SIBLING_SUB])},
        "gold_annotation_levels": dict(gold_levels),
        "examples": examples,
        "per_document": per_doc,
    }


def budget_replay(split: str, run: str | None = None, limit: int | None = None) -> dict:
    """Recompute the per-chunk candidates and replay the 3f prompt budget.

    Retrieval is deterministic (same corpus, method, encoder and exclusions as
    a production run), so the candidate lists match the run's; `_fit_candidates`
    then says which ones the prompt budget of `_MAX_PROMPT_LENGTH` dropped, chunk
    by chunk.  No LLM call.  Needs the embedding model (no SKIP_HEAVY_MODELS).

    Also measures #981's first question: within each chunk's offered candidates,
    how many sibling pairs (same parent) have identical 180-character definition
    clips — the pairs the prompt cannot tell apart — and, for the subs the run
    actually selected, whether a sibling with the same 180 chars was offered.
    """
    from pipeline import mitre_db
    from pipeline.orchestrator import chunk_size_for
    from pipeline.stage1_ingestion import chunk_text
    from pipeline.stage3_llm import _MAX_PROMPT_LENGTH
    from pipeline.stage3f_ttp_select import _fit_candidates
    from pipeline.ttp_retrieval import candidates_for_chunks

    if not os.environ.get("TTP_RETRIEVAL_EXCLUDE_CITED"):
        excl = OUT / "annoctr-cited-exclude.txt"
        if excl.exists():
            os.environ["TTP_RETRIEVAL_EXCLUDE_CITED"] = str(excl)
    docs = [d for d in annoctr.load(splits=(split,)) if "cyber" in d.layers]
    if limit:
        docs = docs[:limit]
    canonical, cat = _canon_fn(None, "")
    defs = {t["id"].upper(): " ".join((t.get("description") or "").split())
            for t in mitre_db.get_techniques()}

    def clip180(tid: str) -> str:
        s = defs.get(tid.upper(), "")
        return s if len(s) <= 180 else s[:179].rstrip() + "…"

    selected_subs: dict[str, set[str]] = {}
    if run:
        _, preds = _load_run(run)
        for doc_id, p in preds.items():
            selected_subs[doc_id] = {c for x in p.get("ttp_ids", [])
                                     if "." in x and (c := canonical(x)) is not None}

    chunks_total = chunks_with_drops = 0
    dropped_total = dropped_gold = 0
    dropped_examples: list[str] = []
    sibling_pairs_total = sibling_pairs_indiscernable = 0
    chunks_with_sibling_pairs = 0
    selected_sub_had_indiscernable_sibling = 0
    selected_subs_total = 0
    per_doc = []
    for d in docs:
        chunks = chunk_text(d.text, max_chars=chunk_size_for(len(d.text)))
        cands_per_chunk = candidates_for_chunks(chunks)
        gold = {c for m in d.techniques if (c := canonical(m.label)) is not None}
        doc_dropped = doc_dropped_gold = 0
        for chunk, cands in zip(chunks, cands_per_chunk, strict=True):
            chunks_total += 1
            offered = _fit_candidates(chunk, list(cands), _MAX_PROMPT_LENGTH)
            offered_ids = [c.attack_id.upper() for c in offered]
            dropped = [c for c in cands if c.attack_id.upper() not in set(offered_ids)]
            if dropped:
                chunks_with_drops += 1
                dropped_total += len(dropped)
                gold_here = [c.attack_id for c in dropped if canonical(c.attack_id) in gold]
                dropped_gold += len(gold_here)
                doc_dropped += len(dropped)
                doc_dropped_gold += len(gold_here)
                if len(dropped_examples) < 20:
                    dropped_examples.append(f"{d.doc_id}: {sorted(c.attack_id for c in dropped)}"
                                            + (f" dont gold {gold_here}" if gold_here else ""))
            # Sibling pairs within the offered list, by 180-char clip.
            by_parent: dict[str, list[str]] = {}
            for tid in offered_ids:
                by_parent.setdefault(_parent(tid), []).append(tid)
            pairs = 0
            for members in by_parent.values():
                if len(members) < 2:
                    continue
                clips = [clip180(t) for t in members]
                for i in range(len(members)):
                    for j in range(i + 1, len(members)):
                        pairs += 1
                        if clips[i] == clips[j]:
                            sibling_pairs_indiscernable += 1
            if pairs:
                chunks_with_sibling_pairs += 1
                sibling_pairs_total += pairs
            # A sub the run selected for this document: was a sibling with the
            # same 180 chars offered in the same chunk?
            for s in selected_subs.get(d.doc_id, ()):
                if s in offered_ids:
                    selected_subs_total += 1
                    sib = [t for t in by_parent.get(_parent(s), []) if t != s]
                    if any(clip180(t) == clip180(s) for t in sib):
                        selected_sub_had_indiscernable_sibling += 1
        per_doc.append({"doc_id": d.doc_id, "chunks": len(chunks),
                        "candidates": sum(len(c) for c in cands_per_chunk),
                        "dropped_by_budget": doc_dropped, "dropped_gold": doc_dropped_gold})
    return {"split": split, "documents": len(docs), "chunks": chunks_total,
            "chunks_with_drops": chunks_with_drops, "candidates_dropped": dropped_total,
            "dropped_were_gold": dropped_gold, "examples": dropped_examples,
            "chunks_with_sibling_pairs": chunks_with_sibling_pairs,
            "sibling_pairs_in_offered": sibling_pairs_total,
            "sibling_pairs_indiscernable_180": sibling_pairs_indiscernable,
            "selected_subs_seen_in_offered": selected_subs_total,
            "selected_subs_with_indiscernable_sibling_offered": selected_sub_had_indiscernable_sibling,
            "per_document": per_doc,
            "attack_mapping": cat.summary()}


def compare_runs(a: str, b: str, split: str, resamples: int = 2000) -> dict:
    """Paired bootstrap, b − a, of one run against another on the same split —
    at BOTH levels, parent (technique) and exact (subtechnique), unlike
    `evaluation compare --task ttp` which reads the parent level only."""
    ra, rb = classify_run(a, split), classify_run(b, split)
    common = sorted(set(ra["per_document"]) & set(rb["per_document"]))

    def series(rep, level):
        out = []
        for d in common:
            c = rep["per_document"][d][level]
            out.append(metrics.Counts(c["tp"], c["fp"], c["fn"]))
        return out

    results = {}
    for level in ("parent", "exact"):
        sa, sb = series(ra, level), series(rb, level)
        results[level] = {m: metrics.paired_bootstrap(sa, sb, metric=m, n=resamples)
                          for m in ("f1", "precision", "recall")}
    return {"a": a, "b": b, "split": split, "documents": len(common),
            "f1": {"parent": {"a": ra["f1"]["parent_micro"], "b": rb["f1"]["parent_micro"]},
                   "exact": {"a": ra["f1"]["exact_micro"], "b": rb["f1"]["exact_micro"]}},
            "paired": results}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", help="run name under data/eval/runs/ (default: sel-dev-dcd685e)")
    ap.add_argument("--split", default="dev")
    ap.add_argument("--attack-release", default=None)
    ap.add_argument("--budget-replay", action="store_true",
                    help="also replay the 3f prompt budget per chunk (needs the embedding model)")
    ap.add_argument("--compare", nargs=2, metavar=("RUN_A", "RUN_B"),
                    help="paired bootstrap of two runs on --split, at both levels")
    args = ap.parse_args()
    if args.compare:
        _run_dir(args.compare[0])          # a run name is validated before any read
        _run_dir(args.compare[1])          # or write, here and inside compare_runs
        rep = compare_runs(args.compare[0], args.compare[1], args.split)
        path = OUT / f"ttp-exact-compare-{args.compare[0]}__vs__{args.compare[1]}.json"
        path.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"{rep['b']} − {rep['a']} on {rep['documents']} documents:")
        print(f"  F1 parent {rep['f1']['parent']['a']} -> {rep['f1']['parent']['b']}   "
              f"F1 exact {rep['f1']['exact']['a']} -> {rep['f1']['exact']['b']}")
        for level in ("parent", "exact"):
            for m, r in rep["paired"][level].items():
                print(f"  {level:<7} {m:<9} {r['observed_diff']:+.4f}  95% CI [{r['ci95'][0]:+.4f}, "
                      f"{r['ci95'][1]:+.4f}]  P(not better) {r['p_not_better']}")
        print(f"written to {path}")
        return
    run = args.run or "sel-dev-dcd685e"
    _run_dir(run)                      # validated before the report is written too
    report = classify_run(run, args.split, args.attack_release)
    if args.budget_replay:
        report["budget_replay"] = budget_replay(args.split, run)
    path = OUT / f"ttp-exact-errors-{run}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    f = report["f1"]
    print(f"{run} [{args.split}] {report['documents']} documents — F1 parent {f['parent_micro']} "
          f"(TP {f['parent_counts']['tp']} FP {f['parent_counts']['fp']} FN {f['parent_counts']['fn']}), "
          f"F1 exact {f['exact_micro']} "
          f"(TP {f['exact_counts']['tp']} FP {f['exact_counts']['fp']} FN {f['exact_counts']['fn']})")
    print(f"gold exact ids scored: {report['gold_exact_total']} "
          f"(annotation levels: {report['gold_annotation_levels']}), "
          f"pred exact ids: {report['pred_exact_total']}")
    print("gold exact errors, by class (denominator = gold exact ids not found exactly):")
    missed = report["gold_exact_total"] - report["tallies"][EXACT_FOUND]
    for k in (PARENT_FOUND_SUB_NOT_SELECTED, PARENT_FOUND_SUB_NEVER_RETRIEVED,
              PARENT_NOT_SELECTED, PARENT_NEVER_RETRIEVED):
        n = report["tallies"].get(k, 0)
        print(f"  {k:<44} {n:>3}   ({n / max(1, missed):.0%} of missed)")
    print(f"  total missed at exact level: {missed}")
    print("what was predicted for a found parent instead of the gold sub:")
    for k, v in report["pred_for_parent"].items():
        print(f"  {k:<44} {v:>3}")
    print("exact-level false positives:")
    for k, v in report["fp_tallies"].items():
        print(f"  {k:<44} {v:>3}")
    ind = report["indiscernable_180"]
    print(f"wrong-sub pairs whose 180 first definition chars are identical: "
          f"{ind['n_pairs']} over {ind['n_wrong_sub_pairs']} wrong-sub predictions")
    for pair, n in sorted(ind["pairs"].items(), key=lambda kv: -kv[1])[:12]:
        print(f"    {n}x {pair}")
    for k, ex in report["examples"].items():
        if ex:
            print(f"  examples {k}:")
            for e in ex[:6]:
                print(f"    {e}")
    if "budget_replay" in report:
        b = report["budget_replay"]
        print(f"budget replay [{b['split']}]: {b['chunks']} chunks, {b['chunks_with_drops']} with drops, "
              f"{b['candidates_dropped']} candidates dropped by the prompt budget, "
              f"{b['dropped_were_gold']} of them gold")
        print(f"  sibling pairs among offered candidates: {b['sibling_pairs_in_offered']} in "
              f"{b['chunks_with_sibling_pairs']} chunks, {b['sibling_pairs_indiscernable_180']} with identical "
              f"180-char definition clips")
        print(f"  selected subs seen offered: {b['selected_subs_seen_in_offered']}, of which "
              f"{b['selected_subs_with_indiscernable_sibling_offered']} had an indiscernable sibling offered")
        for e in b["examples"][:10]:
            print(f"    {e}")
    print(f"written to {path}")


if __name__ == "__main__":
    main()
