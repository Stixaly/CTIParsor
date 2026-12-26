"""Issue #964 — measurement harness for the two-pass relation extraction (ADR-0140).

The issue's protocol: AnnoCTR dev to TUNE (cost model, caps), the in-house set
to MEASURE (AnnoCTR annotates no relationships — `evaluation/annoctr.py` says
so; the in-house gold does).  Three commands:

  cost   candidate-pair cost model, no LLM call: run Stages 1-2 only, then
         count `candidate_relationship_pairs` per chunk.  Reports pairs per
         chunk/document, the distribution, the estimated step-C calls
         (pairs / TWO_PASS_GROUP_SIZE) and prompt chars, per document.
  run    full pipeline on the in-house reports in one mode
         (--mode free|two_pass, the latter sets TWO_PASS_RELATIONS=true), with
         the configured provider.  Per document: wall seconds, the
         llm_stats delta (provider calls, prompt/completion tokens, pair_*),
         the Stage 3 report entry (incl. the two_pass block, egress host redacted)
         and the predicted relations.  Resumable: a document already recorded
         is skipped.
  score  compare a `free` and a `two_pass` run dir against the in-house gold:
         relation precision/recall (strict and undirected-untyped, micro),
         invented relations (predicted, in no gold), cost per document and
         totals (calls, tokens, seconds) against WORKER_JOB_TIMEOUT, and the
         equal-budget note (both arms make the same per-chunk extraction
         calls; the two-pass arm adds the pair calls — that delta is the cost).

Outputs go to data/eval/two-pass-964/ (git-ignored).  The `cost` command's
pair universe is the pre-LLM entities (regex + gazetteer + CyNER + semantic
TTPs of the document, as enrich_chunk receives them); the LLM's novel
entities add a few pairs on top, counted exactly in `run` via pair_candidates.

Examples:
  python -m evaluation.two_pass_964 cost --split dev
  python -m evaluation.two_pass_964 cost --inhouse
  LLM_PROVIDER=vllm VLLM_BASE_URL=http://<vllm-host>:8000 VLLM_MODEL=qwen4-35b-a3b \
    python -m evaluation.two_pass_964 run --mode free
  ... same with --mode two_pass
  python -m evaluation.two_pass_964 score
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import annoctr, inhouse  # noqa: E402

OUT = _ROOT / "data" / "eval" / "two-pass-964"

# Stages off for the `cost` command: everything that needs no LLM and no bundle.
_COST_DISABLED = frozenset({"1f", "3", "3d", "3f", "3e", "3doc", "3t", "4", "5", "2f"})

#: A run/split/doc name used as a path component: one component, no separator,
#: no "..", no drive letter, no absolute form.  Anything else is REFUSED, not
#: sanitized — a name must never aim a read or a write outside OUT.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _safe_name(name: str, what: str) -> str:
    if not _SAFE_NAME.match(name):
        sys.exit(f"unsafe {what} {name!r}: only single-component [A-Za-z0-9._-] names are "
                 f"accepted — refusing to touch a path outside {OUT}")
    return name


def _under_out(path: Path) -> Path:
    """`path` resolved, refused unless it stays under OUT — the last line of
    defense behind _safe_name, on every write and every read of a recording."""
    root = OUT.resolve()
    resolved = path.resolve()
    if resolved != root and root not in resolved.parents:
        sys.exit(f"refusing path outside {OUT}: {path}")
    return resolved


#: Ceiling on one recorded run/score file, same protocol as MAX_SCORE_BYTES in
#: evaluation/__main__.py: stat first, then read at most cap+1 bytes — a
#: corrupted or huge recording is a named refusal, not an unbounded read.
MAX_RUN_BYTES = 50 * 1024 * 1024


def _read_json_bounded(path: Path) -> Any:
    try:
        size = path.stat().st_size
    except OSError as exc:
        sys.exit(f"cannot stat {path.name}: {exc}")
    if size > MAX_RUN_BYTES:
        sys.exit(f"{path.name} is too large to load: {size} bytes > MAX_RUN_BYTES ({MAX_RUN_BYTES})")
    raw = path.read_bytes()[: MAX_RUN_BYTES + 1]
    if len(raw) > MAX_RUN_BYTES:
        sys.exit(f"{path.name} is too large to load: more than {MAX_RUN_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.exit(f"{path.name} is not valid JSON: {exc}")


def _write(path: Path, data) -> None:
    path = _under_out(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _annoctr_docs(split: str, limit: int | None) -> list[tuple[str, Path]]:
    """AnnoCTR documents of `split` (cyber layer only), as (doc_id, temp text file)."""
    tmp = _under_out(OUT / "cost-text" / _safe_name(split, "split"))
    tmp.mkdir(parents=True, exist_ok=True)
    docs = [d for d in annoctr.load(splits=(split,)) if "cyber" in d.layers]
    if limit:
        docs = docs[:limit]
    out = []
    for d in docs:
        p = _under_out(tmp / f"{_safe_name(d.doc_id, 'doc id')}.txt")
        if not p.exists():
            p.write_text(d.text, encoding="utf-8")
        out.append((d.doc_id, p))
    return out


def _inhouse_docs(limit: int | None) -> list[tuple[str, Path]]:
    docs = inhouse.load()
    if limit:
        docs = docs[:limit]
    return [(d.doc_id, Path(d.source)) for d in docs]


# ── cost ─────────────────────────────────────────────────────────────────────

def cmd_cost(args) -> None:
    """Pair-cost model per document: run Stages 1-2, count candidate pairs per
    chunk exactly as enrich_chunk would (chunk regex entities + the
    document's gazetteer/CyNER/semantic lists)."""
    from pipeline.orchestrator import Document, RunOptions, run_document
    from pipeline.stage3_llm import _pair_cap, _pair_group_size, candidate_relationship_pairs

    docs: list[tuple[str, Path]] = []
    if args.inhouse:
        docs += _inhouse_docs(args.limit)
    if args.split:
        docs += _annoctr_docs(args.split, args.limit)
    if not docs:
        sys.exit("nothing to measure: pass --split and/or --inhouse")

    cap, gs = _pair_cap(), _pair_group_size()
    per_doc: list[dict[str, Any]] = []
    for doc_id, path in docs:
        t0 = time.monotonic()
        res = run_document(Document(file_path=str(path), original_filename=path.name),
                           RunOptions.from_env(disabled=_COST_DISABLED))
        chunks = res.chunks
        pair_counts = []
        uncapped_counts = []
        for chunk, ents in zip(chunks, res.entities_per_chunk, strict=True):
            universe = list(ents) + list(res.gazetteer) + list(res.cyner) + list(res.semantic_ttps)
            pair_counts.append(len(candidate_relationship_pairs(chunk, universe, cap=cap)))
            uncapped_counts.append(len(candidate_relationship_pairs(chunk, universe, cap=10**9)))
        total_pairs = sum(pair_counts)
        n_chunks = len(chunks)
        per_doc.append({
            # the file NAME only — a published report never carries the
            # machine's absolute path to the source
            "doc_id": doc_id, "source": path.name,
            "chars": len(res.text), "chunks": n_chunks,
            "pairs_per_chunk": pair_counts,
            "pairs_uncapped_per_chunk": uncapped_counts,
            "pairs_total": total_pairs,
            "pairs_uncapped_total": sum(uncapped_counts),
            "pairs_capped_chunks": sum(1 for c in pair_counts if c >= cap),
            "est_pair_calls": sum((c + gs - 1) // gs for c in pair_counts),
            "seconds_stages12": round(time.monotonic() - t0, 1),
        })
        print(f"{doc_id}: {n_chunks} chunks, {total_pairs} pairs (uncapped {sum(uncapped_counts)}; "
              f"cap {cap} hit on {sum(1 for c in pair_counts if c >= cap)} chunks), "
              f"~{sum((c + gs - 1) // gs for c in pair_counts)} step-C calls")
    summary = {
        "pair_cap": cap, "group_size": gs,
        "docs": len(per_doc),
        "chunks_total": sum(d["chunks"] for d in per_doc),
        "pairs_total": sum(d["pairs_total"] for d in per_doc),
        "pairs_uncapped_total": sum(d["pairs_uncapped_total"] for d in per_doc),
        "pairs_mean_per_doc": round(sum(d["pairs_total"] for d in per_doc) / max(1, len(per_doc)), 1),
        "est_pair_calls_total": sum(d["est_pair_calls"] for d in per_doc),
        "per_doc": per_doc,
    }
    out = _under_out(OUT / f"cost-{_safe_name(args.split, 'split') if args.split else ''}"
                          f"{'inhouse' if args.inhouse else ''}.json")
    _write(out, summary)
    print(f"\nwrote {out}")
    print(json.dumps({k: v for k, v in summary.items() if k != "per_doc"}, indent=2))


# ── run ──────────────────────────────────────────────────────────────────────

def _without_egress_host(stage: dict | None) -> dict | None:
    """The stage-report entry as recorded here, minus the egress host: the DB
    record keeps it for ops, but a measurement artifact never carries the
    machine's address."""
    if not isinstance(stage, dict):
        return stage
    stage = dict(stage)
    egress = stage.get("egress")
    if isinstance(egress, dict):
        stage["egress"] = {k: v for k, v in egress.items() if k != "host"}
    return stage


def cmd_run(args) -> None:
    """One full pipeline run per in-house document, in the requested mode."""
    from pipeline import llm_stats
    from pipeline.orchestrator import Document, RunOptions, run_document

    # An option of the run, never os.environ: the process goes on after this call,
    # and every later extraction in it would run in the last mode asked here.
    two_pass = args.mode == "two_pass"
    run_dir = _under_out(OUT / _safe_name(args.mode, "mode"))
    docs_dir = run_dir / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    _write(run_dir / "run.json", {
        "mode": args.mode,
        "two_pass_relations": "true" if two_pass else "false",
        "provider": os.environ.get("LLM_PROVIDER", "anthropic"),
        "model": os.environ.get("VLLM_MODEL") or os.environ.get("ANTHROPIC_MODEL", ""),
        "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
    })
    only = {s.strip() for s in args.docs.split(",")} if args.docs else None
    for d in inhouse.load():
        if only and d.doc_id not in only:
            continue
        rec = _under_out(docs_dir / f"{_safe_name(d.doc_id, 'doc id')}.json")
        if rec.exists() and not args.force:
            print(f"{d.doc_id}: already recorded, skipped")
            continue
        t0 = time.monotonic()
        before = llm_stats.snapshot()
        result = run_document(
            Document(file_path=str(d.source), original_filename=Path(d.source).name),
            RunOptions.from_env(required={"3"}, two_pass_relations=two_pass))
        seconds = time.monotonic() - t0
        stats = llm_stats.delta(before, llm_stats.snapshot())
        llm = result.llm_result
        stage3 = next((s for s in result.stage_report() if s.get("stage") == "3"), None)
        stage3doc = next((s for s in result.stage_report() if s.get("stage") == "3doc"), None)
        record = {
            "doc_id": d.doc_id, "mode": args.mode, "seconds": round(seconds, 1),
            "llm_stats": stats,
            "stage3": _without_egress_host(stage3), "stage3doc": _without_egress_host(stage3doc),
            "relations": [{"source": r.source_value, "type": r.relationship_type,
                           "target": r.target_value, "evidence_text": r.evidence_text,
                           "evidence_label": getattr(r.evidence_label, "value", r.evidence_label)}
                          for r in (llm.relationships if llm else [])],
            "rel_review": len(llm.rel_review) if llm else 0,
        }
        _write(rec, record)
        print(f"{d.doc_id}: {record['seconds']}s, {len(record['relations'])} relations, "
              f"provider_calls={stats.get('provider_calls', 0)}, "
              f"pair_calls={stats.get('pair_calls', 0)}, pair_candidates={stats.get('pair_candidates', 0)}")


# ── score ────────────────────────────────────────────────────────────────────

def _load_run(mode: str) -> dict[str, dict]:
    docs_dir = _under_out(OUT / _safe_name(mode, "mode") / "docs")
    if not docs_dir.is_dir():
        sys.exit(f"no run recorded for mode {mode!r} under data/eval/two-pass-964/{mode}/docs "
                 f"— run `run --mode {mode}` first")
    return {p.stem: _read_json_bounded(p) for p in sorted(docs_dir.glob("*.json"))}


def cmd_score(args) -> None:
    """Compare the two modes against the in-house gold + cost counters."""
    from evaluation import metrics

    free = _load_run("free")
    two = _load_run("two_pass")
    gold_docs = {d.doc_id: d for d in inhouse.load()}

    worker_timeout = int(os.environ.get("WORKER_JOB_TIMEOUT", "1800"))
    runs = {"free": free, "two_pass": two}
    doc_ids = sorted(set(free) & set(two))
    # a run document the gold no longer has is named in the report, not scored (#1608)
    no_gold = [d for d in doc_ids if d not in gold_docs]
    doc_ids = [d for d in doc_ids if d in gold_docs]
    per_doc = {}
    totals = {m: {"tp": 0, "fp": 0, "fn": 0, "invented": 0} for m in runs}
    cost = {m: {"seconds": 0.0, "provider_calls": 0, "prompt_tokens": 0, "completion_tokens": 0,
                "pair_calls": 0, "pair_candidates": 0, "relations": 0, "extraction_calls": 0}
            for m in runs}
    for doc_id in doc_ids:
        g = gold_docs[doc_id].gold
        gold_stated, _gold_all = inhouse._gold_relations(g)
        gold_norm = {metrics.norm_triple(t) for t in gold_stated}
        row = {}
        for mode, run in runs.items():
            pred = {metrics.norm_triple((r["source"], r["type"], r["target"]))
                    for r in run[doc_id]["relations"]}
            s = metrics.score_relations(pred, gold_norm)
            strict = s["strict"]
            row[mode] = {
                "tp": strict.tp, "fp": strict.fp, "fn": strict.fn,
                "precision": round(strict.precision, 4), "recall": round(strict.recall, 4),
                "f1": round(strict.f1, 4),
                "undirected_untyped_f1": round(s["undirected_untyped"].f1, 4),
                "invented": len(pred - gold_norm),
                "n_pred": len(pred), "n_gold": len(gold_norm),
                "seconds": run[doc_id]["seconds"],
            }
            c = cost[mode]
            c["seconds"] += run[doc_id]["seconds"]
            st = run[doc_id]["llm_stats"]
            c["provider_calls"] += st.get("provider_calls", 0)
            c["prompt_tokens"] += st.get("provider_prompt_tokens", 0)
            c["completion_tokens"] += st.get("provider_completion_tokens", 0)
            c["pair_calls"] += st.get("pair_calls", 0)
            c["pair_candidates"] += st.get("pair_candidates", 0)
            c["relations"] += len(run[doc_id]["relations"])
            c["extraction_calls"] += (run[doc_id].get("stage3") or {}).get("counts", {}).get("llm_calls", 0)
            totals[mode]["tp"] += strict.tp
            totals[mode]["fp"] += strict.fp
            totals[mode]["fn"] += strict.fn
            totals[mode]["invented"] += len(pred - gold_norm)
        per_doc[doc_id] = row

    def _pr(t):
        p = t["tp"] / (t["tp"] + t["fp"]) if t["tp"] + t["fp"] else 0.0
        r = t["tp"] / (t["tp"] + t["fn"]) if t["tp"] + t["fn"] else 0.0
        f = 2 * p * r / (p + r) if p + r else 0.0
        return {"tp": t["tp"], "fp": t["fp"], "fn": t["fn"], "invented": t["invented"],
                "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}

    for m in cost:
        c = cost[m]
        c["seconds_per_doc_mean"] = round(c["seconds"] / max(1, len(doc_ids)), 1)
        c["max_seconds_per_doc"] = max((runs[m][d]["seconds"] for d in doc_ids), default=0)
        c["within_worker_job_timeout"] = all(runs[m][d]["seconds"] <= worker_timeout
                                              for d in doc_ids)

    report = {
        "protocol": "ADR-0060: same documents, same provider/model, witness = free mode; "
                    "both arms make one extraction call per signal chunk (equal base "
                    "budget, extraction_calls below); the two-pass arm adds the pair "
                    "calls — that delta is the measured cost.",
        "worker_job_timeout_s": worker_timeout,
        "documents_without_gold": no_gold,
        "per_doc": per_doc,
        "micro": {m: _pr(totals[m]) for m in totals},
        "cost": cost,
    }
    _write(OUT / "score.json", report)
    print(json.dumps(report["micro"], indent=2))
    print(json.dumps(report["cost"], indent=2))
    print(f"wrote {OUT / 'score.json'}")


def main() -> None:
    ap = argparse.ArgumentParser(prog="evaluation.two_pass_964", description=__doc__,
                               formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cost", help="pair-cost model, no LLM call")
    c.add_argument("--split", default="", help="AnnoCTR split (dev for tuning)")
    c.add_argument("--inhouse", action="store_true", help="add the in-house reports")
    c.add_argument("--limit", type=int, default=0)
    c.set_defaults(fn=cmd_cost)
    r = sub.add_parser("run", help="full pipeline on the in-house set, one mode")
    r.add_argument("--mode", choices=("free", "two_pass"), required=True)
    r.add_argument("--docs", default="", help="comma-separated doc ids (default: all)")
    r.add_argument("--force", action="store_true")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("score", help="compare free vs two_pass against the gold")
    s.set_defaults(fn=cmd_score)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
