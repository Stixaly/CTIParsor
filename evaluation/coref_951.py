"""Measurement harness for issue #951 — coreference ("the group", "it") before
relationship extraction/verification.  MEASUREMENT ONLY: this module changes no
pipeline behaviour; it runs the pipeline as configured and counts.

Subcommands (python -m evaluation.coref_951 ...):

  count      Publish the step-1 counting, with denominators: on the in-house
             gold, how many stated relations have a supporting quote that
             designates an endpoint by an anaphor (and which); on AnnoCTR dev,
             the mention-level equivalent (AnnoCTR annotates no relations).
  run        Run the pipeline over the in-house set with COREF_RESOLUTION set
             to --coref (off = neutral witness, local, llm), recording per-doc
             predictions under --out (docs/, bundles/, run.json).  Resumable.
  classify   For one run: what became of every gold relation with a quote —
             correcte / mal rattachée / perdue (held or absent) — split into
             the anaphoric-quote subset and the both-endpoints-named control.
  compare    base run vs candidate run: the same table side by side, plus the
             LLM call cost of each.

An anaphor is one of pipeline.coref.ANAPHOR_PATTERNS (same vocabulary the
resolution uses).  An endpoint counts as "named" in a quote when one of its
gold forms (value + aliases) occurs in the quote.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

from evaluation import inhouse, metrics
from pipeline.coref import _TYPED, ANAPHOR_PATTERNS

FORMAT = "coref-951/1"

#: Reads of files from disk in this harness are capped — stat first, then at
#: most cap+1 bytes, like MAX_GOLD_BYTES (evaluation/inhouse.py) and
#: MAX_SCORE_BYTES (evaluation/__main__.py) do: a run dir passed to
#: classify/compare and the AnnoCTR linking file are external data, never read
#: whole without a limit.
MAX_RUN_BYTES = 50 * 1024 * 1024
MAX_LINK_BYTES = 200 * 1024 * 1024


def _read_capped(path: Path, cap: int) -> str:
    """`path` read at most `cap` bytes.  An oversized file raises ValueError
    naming only the file NAME — a machine path must not leak into a report."""
    size = path.stat().st_size
    if size > cap:
        raise ValueError(f"{path.name}: too large: {size} bytes > cap ({cap})")
    raw = path.read_bytes()[: cap + 1]
    if len(raw) > cap:
        raise ValueError(f"{path.name}: too large: more than {cap} bytes")
    return raw.decode("utf-8")


#: An absolute path (POSIX or Windows) — stripped from error messages: the run
#: records this harness writes are published artifacts.
_ABS_PATH = re.compile(r"(?:[A-Za-z]:[\\/]|/)[^\s'\"<>|]+")


def _safe_error(exc: BaseException) -> str:
    """`type: message` with every absolute path replaced by <path>."""
    return _ABS_PATH.sub("<path>", f"{type(exc).__name__}: {exc}")

# ── Anaphor / naming helpers ─────────────────────────────────────────────────


def quote_has_anaphor(quote: str) -> str | None:
    """The first anaphoric expression found in `quote`, or None."""
    for pattern in ANAPHOR_PATTERNS:
        m = pattern.search(quote)
        if m:
            return m.group(0)
    return None


def typed_anaphors(quote: str) -> list[tuple[str, str]]:
    """The TYPED anaphors of `quote` as (surface, entity_type) — "the group"
    carries threat_actor, "the malware" carries malware, a bare pronoun carries
    no type and is not listed here."""
    out = []
    for pattern, etype in _TYPED:
        for m in pattern.finditer(quote):
            out.append((m.group(0), etype))
    return out


def _forms_map(gold: dict) -> dict[str, str]:
    """Every normalised form (value + aliases) of a gold entity -> its value."""
    out: dict[str, str] = {}
    for e in gold.get("entities", []):
        value = e.get("value", "")
        if not value:
            continue
        for f in metrics.norm_forms([value, *e.get("aliases", [])]):
            out.setdefault(f, value)
    return out


def _named_in(quote: str, name: str, forms: dict[str, str]) -> bool:
    low = quote.lower()
    for f in metrics.norm_forms([name]):
        if f and re.search(r"(?<![\w])" + re.escape(f) + r"(?![\w])", low):
            return True
    # also via the gold aliases of that name
    for f, canon in forms.items():
        if canon == name and re.search(r"(?<![\w])" + re.escape(f) + r"(?![\w])", low):
            return True
    return False


def gold_relations_with_quote(gold: dict) -> list[dict]:
    """The stated relations of one gold that carry a supporting quote."""
    out = []
    for r in inhouse.stated_relations(gold):
        q = (r.get("quote") or "").strip()
        if q:
            out.append({"source": r.get("source", ""), "type": r.get("type", ""),
                        "target": r.get("target", ""), "quote": q})
    return out


def is_anaphoric(rel: dict, forms: dict[str, str]) -> bool:
    """Level 1 — the quote contains an anaphoric expression and does not name
    both endpoints: the sentence cannot anchor both endpoints by name."""
    q = rel["quote"]
    if quote_has_anaphor(q) is None:
        return False
    return not (_named_in(q, rel["source"], forms) and _named_in(q, rel["target"], forms))


def endpoint_type(gold: dict, name: str) -> str:
    """The gold entity type of a relation endpoint, or ""."""
    for e in gold.get("entities", []):
        if e.get("value", "") == name or name in e.get("aliases", []):
            return e.get("type", "")
    return ""


def is_typed_anaphoric(rel: dict, forms: dict[str, str], gold: dict) -> bool:
    """Level 2 — the clear-cut case of the issue: a TYPED anaphor in the quote
    ("the group", "the malware") matches the type of an endpoint the quote does
    not name, so that endpoint is designated BY the anaphor."""
    q = rel["quote"]
    unnamed = [e for e, named in ((rel["source"], _named_in(q, rel["source"], forms)),
                                   (rel["target"], _named_in(q, rel["target"], forms))) if not named]
    if not unnamed:
        return False
    types = {endpoint_type(gold, e) for e in unnamed}
    return any(etype in types for _, etype in typed_anaphors(q))


# ── count ────────────────────────────────────────────────────────────────────


def cmd_count(args) -> None:
    """Publish the step-1 counting with denominators."""
    report: dict = {"format": FORMAT, "count": {}}
    docs = inhouse.load()
    per_doc = []
    tot = quoted = anaphoric = typed = 0
    examples: list[dict] = []
    for d in docs:
        if "relations" not in d.layers:
            continue
        forms = _forms_map(d.gold)
        rels = gold_relations_with_quote(d.gold)
        ana = [r for r in rels if is_anaphoric(r, forms)]
        typ = [r for r in ana if is_typed_anaphoric(r, forms, d.gold)]
        tot += len(inhouse.stated_relations(d.gold))
        quoted += len(rels)
        anaphoric += len(ana)
        typed += len(typ)
        per_doc.append({"doc_id": d.doc_id, "stated_relations": len(inhouse.stated_relations(d.gold)),
                        "with_quote": len(rels), "anaphoric_quote": len(ana),
                        "typed_anaphoric": len(typ)})
        for r in typ:
            if len(examples) < 40:
                examples.append({"doc_id": d.doc_id, "source": r["source"], "type": r["type"],
                                 "target": r["target"], "quote": r["quote"][:300]})
    report["count"]["inhouse"] = {
        "documents": len(per_doc),
        "stated_relations": tot,
        "with_quote": quoted,
        "anaphoric_quote": anaphoric,
        "anaphoric_share_of_quoted": round(anaphoric / quoted, 4) if quoted else None,
        "typed_anaphoric": typed,
        "typed_share_of_quoted": round(typed / quoted, 4) if quoted else None,
        "definitions": {
            "anaphoric_quote": "la quote contient une expression anaphorique et ne nomme pas "
                               "les deux extrémités",
            "typed_anaphoric": "une anaphore TYPÉE de la quote (« the group », « the malware ») "
                               "correspond au type d'une extrémité non nommée : l'extrémité est "
                               "désignée PAR la reprise",
        },
        "per_doc": per_doc,
        "examples": examples,
    }
    # AnnoCTR dev: mention-level (AnnoCTR annotates no relations — its
    # evaluable() has relations: False; the relation layer lives in-house).
    from evaluation import annoctr
    dev = annoctr.load(splits=("dev",))
    cyber_docs = [d for d in dev if "cyber" in d.layers]
    mentions = sum(len(d.entities) for d in cyber_docs)  # gold entities, not mentions
    # raw mention surfaces come from the linking file
    raw_total = raw_ana = 0
    raw_examples: list[dict] = []
    link = annoctr.DEFAULT_ROOT / "linking_mitre_only" / "dev.jsonl"
    if link.exists():
        for line in _read_capped(link, MAX_LINK_BYTES).splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("entity_type") in ("GROUP", "MALWARE", "TOOL"):
                raw_total += 1
                surf = (r.get("mention") or "").strip()
                if any(p.fullmatch(surf) for p in ANAPHOR_PATTERNS):
                    raw_ana += 1
                    if len(raw_examples) < 20:
                        raw_examples.append({"doc": r.get("document"), "surface": surf})
    report["count"]["annoctr_dev"] = {
        "documents_cyber": len(cyber_docs),
        "gold_entities": mentions,
        "group_malware_tool_mentions": raw_total,
        "anaphoric_surface_mentions": raw_ana,
        "relations_layer": False,
        "note": "AnnoCTR n'annote aucune relation (evaluable.relations=False) ; "
                "les mentions d'entités y sont toutes nommées (CE).",
        "examples": raw_examples,
    }
    _emit(report, args.out)
    c = report["count"]["inhouse"]
    print(f"inhouse: {c['documents']} docs, {c['stated_relations']} relations stated, "
          f"{c['with_quote']} avec quote, {c['anaphoric_quote']} à quote anaphorique "
          f"({c['anaphoric_share_of_quoted']}), dont {c['typed_anaphoric']} à reprise typée "
          f"({c['typed_share_of_quoted']})")
    a = report["count"]["annoctr_dev"]
    print(f"annoctr dev: {a['documents_cyber']} docs cyber, "
          f"{a['group_malware_tool_mentions']} mentions GROUP/MALWARE/TOOL, "
          f"{a['anaphoric_surface_mentions']} à surface anaphorique ; pas de couche relations")


# ── run ──────────────────────────────────────────────────────────────────────


def cmd_run(args) -> None:
    """Run the pipeline over the in-house set with COREF_RESOLUTION=--coref."""
    import os
    os.environ["COREF_RESOLUTION"] = args.coref
    if args.seed is not None:
        os.environ["LLM_SEED"] = str(args.seed)
    out = Path(args.out)
    (out / "docs").mkdir(parents=True, exist_ok=True)
    (out / "bundles").mkdir(parents=True, exist_ok=True)
    from evaluation.__main__ import _predictions, _run_file
    from pipeline import llm_stats

    only = {s.strip() for s in (args.only or "").split(",") if s.strip()}
    from pipeline.stage3_llm import provider_label
    run_meta = {"format": FORMAT, "coref": args.coref, "seed": args.seed,
                "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
                # ADR-0112: values never leave the process — the run artifact
                # records the provider/model label and WHICH env vars were set,
                # never their values (a base URL is internal infrastructure).
                "provider": provider_label(),
                "env_set": sorted(k for k in ("LLM_PROVIDER", "VLLM_BASE_URL", "VLLM_MODEL",
                                              "SKIP_HEAVY_MODELS") if os.environ.get(k))}
    meta_path = out / "run.json"
    if meta_path.exists():
        run_meta = json.loads(_read_capped(meta_path, MAX_RUN_BYTES))
    else:
        meta_path.write_text(json.dumps(run_meta, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    for d in inhouse.load():
        if only and d.doc_id not in only:
            continue
        rec_path = out / "docs" / f"{d.doc_id}.json"
        if rec_path.exists():
            print(f"{d.doc_id}: already recorded, skipped", flush=True)
            continue
        t0 = time.monotonic()
        bundle_path = out / "bundles" / f"{d.doc_id}.json"
        record: dict = {"doc_id": d.doc_id, "seconds": round(time.monotonic() - t0, 1)}
        try:
            before = llm_stats.snapshot()
            result = _run_file(d.source, set(), str(bundle_path))
            record["seconds"] = round(time.monotonic() - t0, 1)
            record["stages"] = result.stage_report()
            record["predictions"] = _predictions(result)
            llm = result.llm_result
            record["relations_coref"] = [
                {"source": r.source_value, "type": r.relationship_type, "target": r.target_value,
                 "evidence_text": r.evidence_text,
                 "evidence_label": getattr(r.evidence_label, "value", r.evidence_label),
                 "coref_chain": [n.model_dump() for n in r.coref_chain]}
                for r in (llm.relationships if llm else [])]
            record["rel_review"] = [
                {"source": h.source_value, "type": h.relationship_type, "target": h.target_value,
                 "evidence_text": h.evidence_text, "reason": h.reason,
                 "coref_chain": [n.model_dump() for n in h.coref_chain]}
                for h in (llm.rel_review if llm else [])]
            record["llm_stats"] = llm_stats.delta(before, llm_stats.snapshot())
        except Exception as exc:  # one bad document must not lose the run
            # sanitized: an exception message can carry an absolute machine path
            record["error"] = _safe_error(exc)
        rec_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8")
        print(f"{d.doc_id}: {'ERROR ' + record['error'] if 'error' in record else 'ok'} "
              f"({record['seconds']}s)", flush=True)


# ── classify / compare ───────────────────────────────────────────────────────


def _canon(name: str, forms: dict[str, str]) -> str:
    for f in metrics.norm_forms([name]):
        if f in forms:
            return forms[f]
    return metrics.norm_triple((name, "", ""))[0]


def _triple(rel: dict, forms: dict[str, str]) -> tuple[str, str, str]:
    return metrics.norm_triple((_canon(rel["source"], forms), rel["type"], _canon(rel["target"], forms)))


def _words(s: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", s.lower()) if len(w) > 2}


def _quote_overlap(a: str, b: str) -> bool:
    """Do the two quotes read as (part of) the same sentence?"""
    wa, wb = _words(a), _words(b)
    if not wa or not wb:
        return False
    inter = len(wa & wb)
    return inter >= max(5, int(0.6 * min(len(wa), len(wb))))


def _bucket(g: dict, forms: dict[str, str], gold: dict) -> str:
    if is_typed_anaphoric(g, forms, gold):
        return "typed"
    if is_anaphoric(g, forms):
        return "anaphoric"
    return "control"


def classify_run(run_dir: Path) -> dict:
    """What became of every gold relation with a quote, for one run."""
    per_doc = []
    totals: dict[str, dict[str, int]] = {}
    for d in inhouse.load():
        if "relations" not in d.layers:
            continue
        rec_path = run_dir / "docs" / f"{d.doc_id}.json"
        if not rec_path.exists():
            continue
        try:
            rec = json.loads(_read_capped(rec_path, MAX_RUN_BYTES))
        except Exception as exc:  # oversized or unparsable: one bad record must not lose the run
            per_doc.append({"doc_id": d.doc_id, "error": _safe_error(exc)})
            continue
        if "error" in rec:
            per_doc.append({"doc_id": d.doc_id, "error": rec["error"]})
            continue
        forms = _forms_map(d.gold)
        rels: list[dict] = rec.get("relations_coref") or [
            {**r, "coref_chain": []} for r in rec["predictions"].get("relations", [])]
        pred_triples = {_triple(r, forms) for r in rels}
        held_triples = {_triple(r, forms) for r in rec.get("rel_review", [])}
        out: dict[str, list] = {"typed": [], "anaphoric": [], "control": []}
        for g in gold_relations_with_quote(d.gold):
            gt = _triple(g, forms)
            bucket = _bucket(g, forms, d.gold)
            if gt in pred_triples:
                verdict = "correcte"
            elif any(_triple(p, forms) != gt and _quote_overlap(g["quote"], p.get("evidence_text") or "")
                     for p in rels):
                verdict = "mal_rattachee"
            elif gt in held_triples:
                verdict = "perdue_held"
            else:
                verdict = "perdue_absente"
            out[bucket].append({"gold": [g["source"], g["type"], g["target"]],
                                "quote": g["quote"][:200], "verdict": verdict})
        entry: dict = {"doc_id": d.doc_id, **out,
                       "llm_stats": rec.get("llm_stats", {})}
        per_doc.append(entry)
        for bucket, items in out.items():
            for item in items:
                totals.setdefault(bucket, {})[item["verdict"]] = \
                    totals.setdefault(bucket, {}).get(item["verdict"], 0) + 1
    return {"format": FORMAT, "run": run_dir.name, "per_doc": per_doc, "totals": totals}


def _print_totals(label: str, totals: dict) -> None:
    for bucket in ("typed", "anaphoric", "control"):
        n = sum(totals.get(bucket, {}).values())
        print(f"  {label} [{bucket}] (n={n}): " + ", ".join(
            f"{k}={v}" for k, v in sorted(totals.get(bucket, {}).items())))


def cmd_classify(args) -> None:
    report = classify_run(Path(args.run))
    _emit(report, args.out)
    print(f"run {report['run']}:")
    _print_totals("classify", report["totals"])


def _totals_over(rep: dict, doc_ids: set[str]) -> dict:
    """The verdict totals of `rep` restricted to `doc_ids` (a run may hold more
    documents than the other — only shared documents compare)."""
    totals: dict[str, dict[str, int]] = {}
    for d in rep["per_doc"]:
        if d["doc_id"] not in doc_ids or "error" in d:
            continue
        for bucket in ("typed", "anaphoric", "control"):
            for item in d.get(bucket, []):
                totals.setdefault(bucket, {})[item["verdict"]] = \
                    totals.setdefault(bucket, {}).get(item["verdict"], 0) + 1
    return totals


def _calls_over(rep: dict, doc_ids: set[str]) -> tuple[int, int]:
    calls = coref = 0
    for d in rep["per_doc"]:
        if d["doc_id"] not in doc_ids:
            continue
        st = d.get("llm_stats") or {}
        calls += int(st.get("provider_calls", 0))
        coref += int(st.get("coref_llm_calls", 0))
    return calls, coref


def cmd_compare(args) -> None:
    base = classify_run(Path(args.base))
    cand = classify_run(Path(args.cand))
    shared = ({d["doc_id"] for d in base["per_doc"] if "error" not in d}
              & {d["doc_id"] for d in cand["per_doc"] if "error" not in d})
    base_t = _totals_over(base, shared)
    cand_t = _totals_over(cand, shared)
    out = {"format": FORMAT, "shared_docs": sorted(shared),
           "base": base, "cand": cand,
           "totals_on_shared": {"base": base_t, "cand": cand_t}}
    _emit(out, args.out)
    print(f"shared docs ({len(shared)}): {', '.join(sorted(shared))}")
    print("base:")
    _print_totals("base", base_t)
    print("cand:")
    _print_totals("cand", cand_t)
    for label, rep in (("base", base), ("cand", cand)):
        calls, coref_calls = _calls_over(rep, shared)
        print(f"  {label}: provider_calls={calls} dont coref_llm_calls={coref_calls}")


def _emit(report: dict, out: str | None) -> None:
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if out:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"written -> {p}", file=sys.stderr)
    else:
        print(text)


def main() -> None:
    ap = argparse.ArgumentParser(prog="evaluation.coref_951",
                                 description="Mesure #951 — coréférence documentaire (mesure seule)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("count", help="comptage publié des relations gold à quote anaphorique")
    p.add_argument("--out", help="chemin du rapport JSON")
    p.set_defaults(fn=cmd_count)
    p = sub.add_parser("run", help="tourne le pipeline sur le jeu in-house avec COREF_RESOLUTION=--coref")
    p.add_argument("--out", required=True, help="dossier de run (docs/, bundles/, run.json)")
    p.add_argument("--coref", choices=("off", "local", "llm"), default="off")
    p.add_argument("--only", help="doc_ids séparés par des virgules")
    p.add_argument("--seed", type=int, help="LLM_SEED fixée pour la mesure")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("classify", help="devenir des relations gold d'un run")
    p.add_argument("--run", required=True, help="dossier de run")
    p.add_argument("--out", help="chemin du rapport JSON")
    p.set_defaults(fn=cmd_classify)
    p = sub.add_parser("compare", help="base vs candidat")
    p.add_argument("--base", required=True)
    p.add_argument("--cand", required=True)
    p.add_argument("--out", help="chemin du rapport JSON")
    p.set_defaults(fn=cmd_compare)
    args = ap.parse_args()
    try:
        args.fn(args)
    except ValueError as exc:
        # a capped read refused an oversized file: named exit, like
        # evaluation/__main__'s MAX_SCORE_BYTES refusal
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
