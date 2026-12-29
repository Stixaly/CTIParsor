"""python -m evaluation <command> — the ADR-0060 protocol, step by step.

  prepare         registry of annotated layers, ATT&CK mapping, near-duplicates
  run             run the application's pipeline on a split (resumable)
  score           score a run: TTPs, entities, evidence
  ttp-errors      where a run's technique errors arise: never retrieved, not selected, origin of FPs
  funnel          pertes and bruit per stage and layer of a run against its gold (ADR-0109)
  funnel-compare  line-by-line diff of two funnel reports: what a change moved, row by row
  compare         paired bootstrap between two runs on the same documents
  attack-diff     what changed between two ATT&CK releases, technique by technique
  release-effect  two runs' technique differences split into taxonomy and system effects
  retrieval       candidate recall per passage / document at several k (no LLM)
  support-sample  CSV of quotes for a person to judge
  preannotate     draft gold.json for an in-house report (to be corrected by hand)
  inhouse-run     run the pipeline on the in-house reports, from their original files
  inhouse-score   score an in-house run: IoCs, entities, techniques, relations, negatives
  inhouse-negatives   replay the bundles of an in-house run against the negative cases, v1 and v2 scoring
  inhouse-migrate-v2  migrate the in-house gold files to format v2 (archive + journal first)
  inhouse-check   verify the in-house set: gold cap/format, manifest sha256, GOLDCHANGELOG
  hard-docs       list what makes candidate reports hard to ingest (tables, scans, columns)
  agreement       two independent annotations of one report, layer by layer
  verifier-bench  bench of the anti-hallucination barriers 3b/3d/3e on the gold (issue #960, measure only)
  review-effort   review effort per report, from the decision journal (issue #946, read-only)

Outputs go to data/eval/ (git-ignored).  Tune on `dev`; run `test` once per
frozen configuration (see docs/eval/README.md).

The gold ids are mapped against one ATT&CK release (ADR-0087): a run's own by
default, `--attack-release` for another.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import sys
import time
from datetime import date
from pathlib import Path

from dotenv import load_dotenv

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from evaluation import (  # noqa: E402
    annoctr,
    attack,
    dedup,
    evidence,
    inhouse,
    metrics,
    review_effort,
)
from evaluation import calibration as eval_calibration  # noqa: E402
from pipeline import attack_data  # noqa: E402
from pipeline.env_flags import env_bool  # noqa: E402

DATA = _ROOT / "data"
OUT = DATA / "eval"
_LITERAL_ID = __import__("re").compile(r"\bT\d{4}(?:\.\d{3})?\b")
_TECH_ID = __import__("re").compile(r"^T\d{4}(?:\.\d{3})?$")


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _docs(split: str, limit: int | None = None) -> list[annoctr.AnnoctrDoc]:
    docs = [d for d in annoctr.load(splits=(split,)) if "cyber" in d.layers]
    return docs[:limit] if limit else docs


# ── prepare ──────────────────────────────────────────────────────────────────

def cmd_prepare(args) -> None:
    """Build the AnnoCTR registry, the ATT&CK mapping of the gold technique ids and the near-duplicate report.

    Writes annoctr-registry.json, attack-mapping.json (or attack-mapping-<release>.json
    for another ATT&CK release) and near-duplicates.json under data/eval/. --corpus adds
    folders of .txt reports to the near-duplicate check, --threshold sets its similarity.
    Prints the status of each gold technique id and the near-duplicate pairs."""
    docs = annoctr.load(include_general_only=True)
    reg = annoctr.registry(docs)
    _write(OUT / "annoctr-registry.json", reg)

    # The default track unless told otherwise, whatever ATTACK_RELEASE says.
    cat = attack.Catalogue.for_release(args.attack_release or "", data_dir=DATA)
    gold = {t for d in docs for t in d.technique_ids}
    mapping = cat.mapping(gold)
    version = cat.summary()["release"]
    _write(OUT / ("attack-mapping.json" if version == attack.default_release()
                  else f"attack-mapping-{version}.json"),
           {"catalogue": cat.summary(), "rows": [r.as_dict() for r in mapping.values()]})

    groups = {d.doc_id: (d.split, d.text) for d in docs}
    for extra in args.corpus or []:
        for p in sorted(Path(extra).glob("*.txt")):
            groups[f"{Path(extra).name}/{p.stem}"] = (Path(extra).name, p.read_text(encoding="utf-8"))
    dups = dedup.near_duplicates(groups, threshold=args.threshold)
    _write(OUT / "near-duplicates.json", dups)

    by_split: dict[str, int] = {}
    for row in reg:
        by_split[row["split"]] = by_split.get(row["split"], 0) + 1
    statuses: dict[str, int] = {}
    for res in mapping.values():
        statuses[res.status] = statuses.get(res.status, 0) + 1
    print(f"documents: {by_split}")
    print(f"gold technique ids: {len(gold)} — {statuses}; "
          f"not scorable: {sum(1 for res in mapping.values() if not res.in_pipeline)}")
    for res in mapping.values():
        if res.status != attack.ACTIVE:
            print(f"  {res.gold_id:<11} {res.status:<11} -> {res.canonical}")
    cross = [d for d in dups if d["cross"]]
    print(f"near-duplicate pairs (>= {args.threshold}): {len(dups)}, across groups: {len(cross)}")
    for d in cross[:10]:
        print(f"  {d['a']} [{d['group_a']}] ~ {d['b']} [{d['group_b']}] "
              f"jaccard={d['jaccard']} containment={d['containment']}")
    print(f"written to {OUT}")


# ── run ──────────────────────────────────────────────────────────────────────

def _predictions(result) -> dict:
    """What the application would show for this document."""
    from models.schemas import EntityType

    llm = result.llm_result
    ttp_ids = {(e.mitre_id or e.value).upper() for e in result.entities
               if e.entity_type == EntityType.TTP}
    ttps = []
    if llm is not None:
        for t in llm.ttps:
            if t.mitre_id:
                ttp_ids.add(t.mitre_id.upper())
                ttps.append({"mitre_id": t.mitre_id.upper(), "name": t.technique_name,
                             "evidence_text": t.evidence_text,
                             "evidence_label": getattr(t.evidence_label, "value", t.evidence_label)})
    entities = [{"type": e.entity_type.value, "value": e.value, "source": e.source,
                 "confidence": e.confidence, "mitre_id": e.mitre_id} for e in result.entities]
    if llm is not None:
        for etype, names in (("malware", llm.malware_families), ("threat_actor", llm.threat_actors),
                             ("tool", llm.tools), ("location", llm.targeted_countries),
                             ("identity", llm.targeted_sectors)):
            entities += [{"type": etype, "value": n, "source": "llm", "confidence": None,
                          "mitre_id": None} for n in names]
        # The exported campaign is part of the predictions too: it is in the
        # in-house annotation contract and in the bundle, so a gold campaign
        # must score as TP, not FN.
        if llm.campaign_name:
            entities.append({"type": "campaign", "value": llm.campaign_name, "source": "llm",
                             "confidence": None, "mitre_id": None})
    relations = []
    if llm is not None:
        relations = [{"source": r.source_value, "type": r.relationship_type, "target": r.target_value,
                      "evidence_text": r.evidence_text,
                      "evidence_label": getattr(r.evidence_label, "value", r.evidence_label)}
                     for r in llm.relationships]
    # ADR-0072 select mode: what 3f left undecided, and what it chose from.  The
    # quote of a refused selection is kept: without it a refusal cannot be told
    # apart as a missing, a too-short or a non-verbatim quote.
    review = ([{"mitre_id": rv.attack_id, "reason": rv.reason, "sources": rv.sources,
                "evidence_quote": rv.evidence_quote}
               for rv in llm.ttp_review] if llm is not None else [])
    candidates = sorted({c.attack_id for cs in getattr(result, "ttp_candidates", []) for c in cs})
    # ADR-0082: the claims 3d held back.  Not in `relations` — they do not
    # ship unless an analyst accepts them — but countable, with the reason.
    rel_review = ([{"source": h.source_value, "type": h.relationship_type, "target": h.target_value,
                    "evidence_text": h.evidence_text, "reason": h.reason}
                   for h in llm.rel_review] if llm is not None else [])
    return {"ttp_ids": sorted(i for i in ttp_ids if _TECH_ID.match(i)), "ttps": ttps,
            "ttp_review": review, "ttp_candidates": candidates,
            "entities": entities, "relations": relations, "rel_review": rel_review,
            "bundle_relations": _bundle_relations(result.bundle),
            "bundle_indicated": _bundle_indicated(result.bundle)}


# The property that holds an observable's value, by SCO type.
_SCO_VALUE = {"file": "name", "windows-registry-key": "key", "user-account": "user_id",
              "mutex": "name", "autonomous-system": "number", "process": "command_line"}


def _bundle_indicated(bundle) -> list[dict] | None:
    """The observables an Indicator of the bundle is based on: what a consumer
    would alert on.  None without a bundle."""
    if bundle is None:
        return None
    objs = json.loads(bundle.serialize())["objects"]
    by_id = {o["id"]: o for o in objs}
    out = []
    for o in objs:
        if o.get("type") != "relationship" or o.get("relationship_type") != "based-on":
            continue
        src, sco = by_id.get(o["source_ref"], {}), by_id.get(o["target_ref"], {})
        value = sco.get(_SCO_VALUE.get(sco.get("type", ""), "value"))
        if src.get("type") == "indicator" and isinstance(value, str):
            out.append({"type": sco["type"], "value": value})
    return out


def _bundle_relations(bundle) -> list[dict] | None:
    """The relationships the bundle ships, endpoints resolved to names — what
    an analyst receives, 4b / 4c edges included.  None without a bundle."""
    if bundle is None:
        return None
    objs = json.loads(bundle.serialize())["objects"]
    by_id = {o["id"]: o for o in objs}
    # An Indicator is named by the observable it is based on (#836), as bundle.py reads it.
    based_on: dict[str, str] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "based-on":
            based_on.setdefault(o["source_ref"], o["target_ref"])

    def name(o):
        if o.get("type") == "indicator" and o["id"] in based_on:
            o = by_id.get(based_on[o["id"]], o)
        value = o.get(_SCO_VALUE.get(o.get("type", ""), "value")) or o.get("name") or o.get("value") or o.get("id")
        return str(value) if value is not None else None

    names = {k: name(o) for k, o in by_id.items()}
    # `based-on` is the Indicator's plumbing to its observable, not a relation the analyst receives.
    return [{"source": names.get(o["source_ref"], o["source_ref"]), "type": o["relationship_type"],
             "target": names.get(o["target_ref"], o["target_ref"]),
             "evidence_label": o.get("x_evidence_label"), "policy_rule": o.get("x_policy_rule")}
            for o in objs if o.get("type") == "relationship" and o.get("relationship_type") != "based-on"]


def _stay_on_the_release(meta_path: Path, name: str) -> None:
    """The release this process runs on, checked before any document: an
    unknown ATTACK_RELEASE stops the command here instead of marking every
    document an error, and a run that already began resumes on the release its
    run.json recorded, not on another track than the documents already done
    (ADR-0087)."""
    version = attack_data.current().version
    if meta_path.exists():
        began = run_release(json.loads(meta_path.read_text(encoding="utf-8")))
        if began != version:
            sys.exit(f"{name} began on ATT&CK {began} and ATTACK_RELEASE selects {version}: "
                     f"resume it with ATTACK_RELEASE={began}, or start another run")


def _embedding_in_use(meta_path: Path, name: str, options) -> dict:
    """The embedding model this process runs Stage 2c with, checked before any
    document: a run on a fallback model, without any model, or on a cache built
    for another encoder would score something other than the configured system,
    so it stops here (an analyst's run goes on and says so in its stage report),
    and a run that already began resumes on the model its run.json recorded.
    Returns what run.json records."""
    if env_bool("SKIP_HEAVY_MODELS"):
        status: dict = {"skipped": "SKIP_HEAVY_MODELS"}
    elif "2c" in options.disabled:
        status = {"skipped": "2c disabled"}
    else:
        status = _loaded_embedding(name, options)
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        began = (meta.get("embedding") or {}).get("loaded")
        if began and "skipped" in status:
            sys.exit(f"{name} began on the embedding model {began} and this process skips the "
                     f"check ({status['skipped']}): resume it in the same setting, or start another run")
        if began and began != status["loaded"]:
            sys.exit(f"{name} began on the embedding model {began} and this process loaded "
                     f"{status['loaded']}: resume it with TTP_EMBEDDING_MODEL={began}, "
                     f"or start another run")
        if "embedding" not in meta:        # a run from before this record: completed now
            _write(meta_path, {**meta, "embedding": status})
    return status


def _loaded_embedding(name: str, options) -> dict:
    """Load the encoder Stage 2c will use and refuse a fallback, no encoder or a
    cache that does not match it (the select path or the detector, as the
    orchestrator chooses)."""
    from pipeline import stage2c_ttp_semantic as s2c
    from pipeline.orchestrator import stage3_can_run
    from pipeline.ttp_retrieval import REBUILD_COMMAND, retrieval_settings, retrieval_status

    select = options.ttp_mode == "select" and stage3_can_run(options)
    bm25 = select and retrieval_settings()["method"] == "bm25"
    if not bm25:
        s2c._load_model()
    status = retrieval_status() if select else s2c.embedding_status()
    cache = status["corpus_model"] if select else status["cache_model"]
    command = REBUILD_COMMAND if select else "python scripts/build_indexes.py --only embeddings"
    if status["fallback"]:
        sys.exit(f"{name}: the embedding model {status['requested']} did not load, "
                 f"{status['loaded']} was used instead: fix the model or set "
                 f"TTP_EMBEDDING_MODEL, then start the run again")
    if not bm25 and status["loaded"] is None:
        sys.exit(f"{name}: no embedding model could be loaded ({status['requested']})")
    if not status["cache_matches"]:
        if cache is None:
            sys.exit(f"{name}: no embedding cache: build it with {command}")
        sys.exit(f"{name}: embedding cache built for {cache}, model in use "
                 f"{status['loaded'] or status['requested']}: rebuild with "
                 f"{command}")
    return status


def cmd_run(args) -> None:
    """Run the pipeline on every document of a split and record each result under runs/<name>/.

    Stages 1f, 4 and 5 are off; --disable turns more stages off. Each document is written
    to runs/<name>/docs/<doc_id>.json, and run.json records the run's settings. A document
    already recorded is skipped, so a run resumes. A document whose LLM answers are all
    unusable is recorded and left out of the score; two in a row stop the run with exit
    status 2, which points at the model setup. --allow-degraded lets Stage 3 be missing.
    A run that began on one ATT&CK release resumes only on that release."""
    from api.run_config import build_manifest
    from pipeline.orchestrator import Document, RunOptions, StageRequired, run_document

    run_dir = OUT / "runs" / args.name
    meta_path = run_dir / "run.json"
    _stay_on_the_release(meta_path, args.name)
    disabled = {"1f", "4", "5"} | {s.strip() for s in (args.disable or "").split(",") if s.strip()}
    # The procedures MITRE wrote from AnnoCTR reports stay out of the select
    # path's retrieval corpus during an evaluation (ADR-0072).
    if not os.environ.get("TTP_RETRIEVAL_EXCLUDE_CITED"):
        excl = OUT / "annoctr-cited-exclude.txt"
        excl.parent.mkdir(parents=True, exist_ok=True)
        excl.write_text("\n".join(annoctr_cited_exclusions()) + "\n", encoding="utf-8")
        os.environ["TTP_RETRIEVAL_EXCLUDE_CITED"] = str(excl)
    options = RunOptions.from_env(disabled=disabled,
                                  required=set() if args.allow_degraded else {"3"})
    embedding = _embedding_in_use(meta_path, args.name, options)
    docs = _docs(args.split, args.limit)
    if not meta_path.exists():
        _write(meta_path, {"name": args.name, "split": args.split, "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
                           "disabled": sorted(options.disabled), "required": sorted(options.required),
                           "consensus": options.consensus, "document_relations": options.document_relations,
                           "ttp_mode": options.ttp_mode, "embedding": embedding,
                           "manifest": build_manifest()})
    consecutive_required = 0
    for i, d in enumerate(docs, 1):
        out = run_dir / "docs" / f"{d.doc_id}.json"
        if out.exists():
            continue
        t0 = time.monotonic()
        try:
            result = run_document(Document(text=d.text, original_filename=f"{d.doc_id}.txt"), options)
            record = {"doc_id": d.doc_id, "seconds": round(time.monotonic() - t0, 1),
                      "stages": result.stage_report(), **_predictions(result),
                      # #967: the mapping ledger too, so "funnel" can say what Stage 4 did per element.
                      "ledger": getattr(result, "ledger", None)}
            consecutive_required = 0
        except StageRequired as exc:
            # One report whose LLM answers were all unusable is recorded and
            # left out of the score; two in a row is the setup (a model name
            # the server does not serve, a server down): stop.
            record = {"doc_id": d.doc_id, "seconds": round(time.monotonic() - t0, 1),
                      "error": f"StageRequired: {exc}"}
            consecutive_required += 1
            if consecutive_required >= 2:
                _write(out, record)
                print(f"stopped: {exc}", file=sys.stderr)
                sys.exit(2)
        except attack_data.UnknownAttackRelease:
            raise   # the setting is wrong for the whole run, not for this document
        except Exception as exc:   # one bad document must not lose the run
            record = {"doc_id": d.doc_id, "seconds": round(time.monotonic() - t0, 1),
                      "error": f"{type(exc).__name__}: {exc}"}
        _write(out, record)
        print(f"[{i}/{len(docs)}] {d.doc_id} {record['seconds']}s "
              f"{'ERROR ' + record['error'] if 'error' in record else str(len(record['ttp_ids'])) + ' techniques'}",
              flush=True)


# ── score ────────────────────────────────────────────────────────────────────

def _read_meta(name: str) -> dict:
    return json.loads((OUT / "runs" / name / "run.json").read_text(encoding="utf-8"))


def _load_run(name: str) -> tuple[dict, dict[str, dict]]:
    run_dir = OUT / "runs" / name
    meta = _read_meta(name)
    preds = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (run_dir / "docs").glob("*.json")}
    return meta, preds


_RUN_NAME = re.compile(r"[\w.-]+")


def _run_dir(base: Path, name: str) -> Path:
    """The folder of a run under `base` (OUT/runs or OUT/inhouse-runs).  A run name is
    a folder name, never a path: word characters, dots and hyphens only, no "..", and
    the resolved path must stay under `base` — checked before any read or write."""
    if not _RUN_NAME.fullmatch(name or "") or ".." in name or name == ".":
        sys.exit(f"invalid run name {name!r}: expected [A-Za-z0-9_.-]+ without '..'")
    d = (base / name).resolve()
    if not d.is_relative_to(base.resolve()):
        sys.exit(f"invalid run name {name!r}: escapes {base}")
    return d


def run_release(meta: dict) -> str:
    """The ATT&CK release a run's pipeline ran on.  A run from before the
    manifest recorded it (no `attack` block) ran on the default track."""
    recorded = ((meta.get("manifest") or {}).get("attack") or {}).get("release")
    return str(recorded) if recorded else attack.default_release()


def _modified_files(name: str, meta: dict) -> list[str]:
    """The ATT&CK files that no longer matched their track's manifest when the
    run began (`attack.modified_files` of its manifest).  They are said on
    stderr: the release the run announces is then not proven, but the score
    stands."""
    files = list(((meta.get("manifest") or {}).get("attack") or {}).get("modified_files") or [])
    if files:
        print(f"WARNING: {name} ran on ATT&CK {run_release(meta)} files that differ from its manifest "
              f"({', '.join(files)}): the release it announces is not proven", file=sys.stderr)
    return files


def _shared_release(a: str, b: str, option: str | None) -> str:
    """The release two runs are scored against: the one asked for, or the one
    both ran on.  The gold has to be mapped the same way on both sides."""
    if option:
        return option
    ra, rb = run_release(_read_meta(a)), run_release(_read_meta(b))
    if ra != rb:
        sys.exit(f"{a} ran on ATT&CK {ra} and {b} on {rb}: pass --attack-release to say which "
                 "release the gold is mapped against, for both")
    return ra


def _canonical_fn(release: str | None = None):
    cat = attack.Catalogue.for_release(release, data_dir=DATA)
    cache: dict[str, str | None] = {}

    def canonical(tid: str) -> str | None:
        if tid not in cache:
            r = cat.resolve(tid)
            cache[tid] = r.canonical if r.in_pipeline else None
        return cache[tid]
    return canonical, cat


def per_doc_scores(name: str, release: str | None = None) -> dict:
    """`release`: the ATT&CK release to map the gold with; the run's own when None."""
    meta, preds = _load_run(name)
    canonical, cat = _canonical_fn(release or run_release(meta))
    docs = {d.doc_id: d for d in _docs(meta["split"])}
    rows = {}
    for doc_id, p in sorted(preds.items()):
        d = docs.get(doc_id)
        if d is None or "error" in p:
            continue
        ttp = metrics.score_ttps(set(p["ttp_ids"]), d.technique_kinds(), canonical)
        # Sensitivity check: AnnoCTR leaves most ids of a vendor's own ATT&CK
        # table unannotated (15 of 23 on dev), so an id the report writes out
        # counts as a false positive.  Same score with those ids added to gold.
        literal = {m.upper(): {"explicit"} for m in _LITERAL_ID.findall(d.text)}
        ttp_literal = metrics.score_ttps(set(p["ttp_ids"]), {**literal, **d.technique_kinds()}, canonical)
        gold_ents = [(e.etype, e.label, e.surfaces) for e in d.entities.values()]
        types = set(d.evaluable()["entity_types"])
        pred_ents = [(e["type"], e["value"]) for e in p["entities"] if e["type"] in types]
        rows[doc_id] = {
            "ttp": ttp,
            "ttp_with_literal_ids": ttp_literal,
            "entities_strict": metrics.score_entities(pred_ents, gold_ents),
            "entities_lenient": metrics.score_entities(pred_ents, gold_ents, lenient=True),
        }
    return {"meta": meta, "rows": rows, "preds": preds, "docs": docs, "canonical": canonical,
            "catalogue": cat}


def cmd_score(args) -> None:
    """Score a run against the gold of its split.

    Writes runs/<name>/score.json (or score-attack-<release>.json when scored on another
    ATT&CK release) with the per-document rows, the TTP technique and entity metrics, the
    evidence figures and the LLM health. Prints the headline metrics and the stages that
    did not run."""
    # Score one run: per-document rows come from per_doc_scores; this function adds the
    # micro and per-document metrics, the evidence checks, and the LLM health counts.
    s = per_doc_scores(args.name, args.attack_release)
    modified = _modified_files(args.name, s["meta"])
    rows, preds, docs, canonical = s["rows"], s["preds"], s["docs"], s["canonical"]
    # One value per document for each TTP measure, in the order of the rows.
    tech = [r["ttp"].technique for r in rows.values()]
    sub = [r["ttp"].subtechnique for r in rows.values()]
    exp = [r["ttp"].explicit_recall for r in rows.values()]
    imp = [r["ttp"].implicit_recall for r in rows.values()]

    ent_types = sorted({t for r in rows.values() for t in r["entities_strict"]})
    ents = {t: {"strict": metrics.micro(r["entities_strict"].get(t, metrics.Counts())
                                        for r in rows.values()).as_dict(),
                "lenient": metrics.micro(r["entities_lenient"].get(t, metrics.Counts())
                                         for r in rows.values()).as_dict()}
            for t in ent_types}

    # Evidence check per document. The gold spans are grouped by technique family (the
    # part of the id before the dot), so a predicted id is checked against the spans of
    # its own family.
    ev_rows = []
    for doc_id in rows:
        d = docs[doc_id]
        spans: dict[str, list[tuple[int, int]]] = {}
        gold_techs: set[str] = set()
        for m in d.techniques:
            c = canonical(m.label)
            if c:
                gold_techs.add(c.split(".", 1)[0])
            if c and m.start is not None and m.end is not None:
                spans.setdefault(c.split(".", 1)[0], []).append((m.start, m.end))
        ev_rows += evidence.check(doc_id, d.text, preds[doc_id]["ttps"], spans, canonical, gold_techs)

    # Stage status counts across the documents. The LLM health counts come from the
    # stages 3, 3d and 3f only, and the stage 3d and 3f keys are prefixed with their stage
    # so that they do not merge with the stage 3 keys.
    stages: dict[str, dict[str, int]] = {}
    llm_health: dict[str, int] = {}
    for p in preds.values():
        for o in p.get("stages", []):
            stages.setdefault(o["stage"], {}).setdefault(o["status"], 0)
            stages[o["stage"]][o["status"]] += 1
            if o["stage"] in ("3", "3d", "3f"):
                for k, v in o.get("counts", {}).items():
                    if k.startswith(("extraction_", "provider_", "ok", "unparsed", "failed", "truncated",
                                     "at_ceiling")):
                        key = k if o["stage"] == "3" else f"{o['stage']}_{k}"
                        llm_health[key] = llm_health.get(key, 0) + v

    def ratio(pairs):
        found, gold = sum(a for a, _ in pairs), sum(b for _, b in pairs)
        return {"found": found, "gold": gold, "recall": round(found / gold, 4) if gold else None}

    # The report is written to runs/<name>/score.json. A score taken against an ATT&CK
    # release other than the one the run used goes to a separate file.
    report = {
        "run": args.name, "split": s["meta"]["split"], "documents_scored": len(rows),
        "documents_failed": sorted(k for k, p in preds.items() if "error" in p),
        "config": {k: s["meta"][k] for k in ("disabled", "consensus", "document_relations")},
        "llm": s["meta"]["manifest"].get("llm"),
        "attack_mapping": s["catalogue"].summary(),
        **({"attack_modified_files": modified} if modified else {}),
        "ttp": {
            "technique_micro": metrics.micro(tech).as_dict(),
            "technique_per_document": metrics.macro(tech),
            "subtechnique_micro": metrics.micro(sub).as_dict(),
            "explicit_recall": ratio(exp), "implicit_only_recall": ratio(imp),
            "gold_dropped_by_mapping": sorted({g for r in rows.values() for g in r["ttp"].dropped_gold}),
            "technique_micro_gold_plus_literal_ids": metrics.micro(
                r["ttp_with_literal_ids"].technique for r in rows.values()).as_dict(),
        },
        "entities": ents,
        "evidence": evidence.summarise(ev_rows),
        "stages": stages,
        "llm_health": llm_health,
        "seconds_per_document": round(sum(p.get("seconds", 0) for p in preds.values()) / max(1, len(preds)), 1),
    }
    # `release` is the ATT&CK release the gold was mapped with, `own` the one the run used.
    # They differ when the score was taken against another release (see the note below).
    release, own = report["attack_mapping"]["release"], run_release(s["meta"])
    _write(OUT / "runs" / args.name / ("score.json" if release == own else f"score-attack-{release}.json"),
           report)
    t = report["ttp"]
    print(f"{args.name} [{report['split']}] {len(rows)} documents "
          f"({len(report['documents_failed'])} failed), {report['seconds_per_document']} s/doc")
    if release != own:
        print(f"  gold mapped with ATT&CK {release}; the run used {own}")
    print(f"  TTP technique  micro P/R/F1 {t['technique_micro']['precision']:.3f} "
          f"{t['technique_micro']['recall']:.3f} {t['technique_micro']['f1']:.3f}   "
          f"per-document F1 {t['technique_per_document']['f1']:.3f}")
    print(f"  TTP recall     explicit {t['explicit_recall']['recall']}  implicit-only "
          f"{t['implicit_only_recall']['recall']}")
    lit = t["technique_micro_gold_plus_literal_ids"]
    print(f"  TTP technique  gold + ids written in the report: P/R/F1 {lit['precision']:.3f} "
          f"{lit['recall']:.3f} {lit['f1']:.3f}  (sensitivity check, not the primary score)")
    for et, v in ents.items():
        print(f"  {et:<13} strict P/R/F1 {v['strict']['precision']:.3f} {v['strict']['recall']:.3f} "
              f"{v['strict']['f1']:.3f}   lenient F1 {v['lenient']['f1']:.3f}")
    print(f"  evidence       {report['evidence']}")
    # A degraded stage ran, on an incomplete input (#982): it is not "not run", but the run says so.
    skipped = {k: v for k, v in stages.items() if set(v) - {"ran", "degraded"}}
    if skipped:
        print(f"  stages not run: {skipped}")
    degraded = {k: v for k, v in stages.items() if "degraded" in v}
    if degraded:
        print(f"  stages degraded: {degraded}")
    print(f"  LLM health     {llm_health}")


# ── ttp-errors ───────────────────────────────────────────────────────────────

def cmd_ttp_errors(args) -> None:
    """Split a run's technique errors by where they arise (ADR-0072): never
    retrieved, retrieved but not selected, and false positives by origin."""
    # Each document is split by metrics.ttp_error_split. Documents that errored in the run
    # are left out. The per-category tallies, the reasons of missed gold, and the candidate
    # ceiling (found plus retrieved-but-not-selected, over all gold) are then summed.
    meta, preds = _load_run(args.name)
    modified = _modified_files(args.name, meta)
    canonical, catalogue = _canonical_fn(args.attack_release or run_release(meta))
    docs = {d.doc_id: d for d in _docs(meta["split"])}
    techniques: dict[str, dict[str, int]] = {k: {} for k in metrics.TTP_ERROR_CATEGORIES}
    reasons: dict[str, int] = {}
    per_doc = {}
    for doc_id, p in sorted(preds.items()):
        d = docs.get(doc_id)
        if d is None or "error" in p:
            continue
        review = {rv["mitre_id"]: rv.get("reason") or "" for rv in p.get("ttp_review") or []}
        split, why = metrics.ttp_error_split(p["ttp_ids"], d.technique_kinds(),
                                             p.get("ttp_candidates") or [], review, canonical)
        per_doc[doc_id] = split
        for cat, ids in split.items():
            for tid in ids:
                techniques[cat][tid] = techniques[cat].get(tid, 0) + 1
        for k, v in why.items():
            reasons[k] = reasons.get(k, 0) + v
    totals = {cat: sum(ids.values()) for cat, ids in techniques.items()}
    gold_n = totals["found"] + totals["retrieved_not_selected"] + totals["never_retrieved"]
    report = {
        "run": args.name, "documents": len(per_doc), "totals": totals, "gold": gold_n,
        "attack_mapping": catalogue.summary(),
        **({"attack_modified_files": modified} if modified else {}),
        "candidate_ceiling": round((totals["found"] + totals["retrieved_not_selected"]) / gold_n, 4)
        if gold_n else None,
        "review_reasons_of_missed_gold": reasons,
        "most_frequent": {cat: sorted(ids.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
                          for cat, ids in techniques.items() if cat != "found"},
        "per_document": per_doc,
    }
    release = report["attack_mapping"]["release"]
    _write(OUT / "runs" / args.name / ("ttp-errors.json" if release == run_release(meta)
                                       else f"ttp-errors-attack-{release}.json"), report)
    print(f"{args.name}: {len(per_doc)} documents, {gold_n} gold parent techniques")
    for cat in metrics.TTP_ERROR_CATEGORIES:
        print(f"  {cat:<24} {totals[cat]}")
    print(f"  candidate ceiling        {report['candidate_ceiling']}")
    if reasons:
        print(f"  held back by review      {reasons}")


# ── funnel, funnel-compare (ADR-0109) ────────────────────────────────────────

def cmd_funnel(args) -> None:
    """Pertes and bruit per stage and layer, of one run against its gold (ADR-0109).

    --name reads a run under runs/<name>/ (AnnoCTR split of run.json); --inhouse a
    run under inhouse-runs/<name>/ (the in-house gold).  Writes funnel.json beside
    the run (funnel-attack-<release>.json when the gold is mapped with another
    ATT&CK release), prints the two tables per layer with the causes, the per-stage
    volumes and any removal left without a reason.  --markdown also writes the
    tables as Markdown, for docs/eval/."""
    from evaluation import funnel as fn

    if args.inhouse:
        run_dir = _run_dir(OUT / "inhouse-runs", args.inhouse)
        meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        preds = {p.stem: json.loads(p.read_text(encoding="utf-8"))
                 for p in (run_dir / "docs").glob("*.json")}
        canonical, cat = _canonical_fn(args.attack_release or run_release(meta))
        golds = {d.doc_id: {"layers": fn.inhouse_gold(d), "entity_types": fn.inhouse_entity_types(d)}
                 for d in inhouse.load()}
        report = fn.run_funnel(args.inhouse, "inhouse", preds, golds, canonical, cat.summary())
        out_path, name = run_dir / "funnel.json", args.inhouse
    else:
        if not args.name:
            sys.exit("funnel needs --name <run> (AnnoCTR) or --inhouse <run> (in-house set)")
        run_dir = _run_dir(OUT / "runs", args.name)     # validates before any read
        meta, preds = _load_run(args.name)
        _modified_files(args.name, meta)
        canonical, cat = _canonical_fn(args.attack_release or run_release(meta))
        golds = {d.doc_id: {"layers": fn.annoctr_gold(d), "entity_types": fn.annoctr_entity_types(d)}
                 for d in _docs(meta["split"])}
        report = fn.run_funnel(args.name, "annoctr", preds, golds, canonical, cat.summary(),
                               split=meta["split"])
        release = report["attack_mapping"]["release"]
        out_path = run_dir / ("funnel.json" if release == run_release(meta)
                              else f"funnel-attack-{release}.json")
        name = args.name
    _write(out_path, report)
    if args.markdown:
        md = Path(args.markdown)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(fn.markdown(report), encoding="utf-8")
    print(f"{name}: {report['documents']} documents funnelled ({report['set']}"
          + (f", split {report['split']}" if report.get("split") else "") + f") -> {out_path}")
    for layer, rows in report["layers"].items():
        print(f"  {layer:<11} pertes {rows['totals']['pertes']:>3}  bruit {rows['totals']['bruit']:>3}")
        causes: dict[str, int] = {}
        for r in rows["pertes"]:
            causes[r["cause"]] = causes.get(r["cause"], 0) + 1
        if causes:
            print("    causes: " + ", ".join(f"{k}={v}" for k, v in sorted(causes.items(), key=lambda kv: -kv[1])))
    if report["removal_audit"]:
        print(f"  RETRAITS SANS RAISON ENREGISTRÉE: {len(report['removal_audit'])}")
        for p in report["removal_audit"][:10]:
            print(f"    {p}")
    print("  volumes par étape (sans gold):")
    for v in report["volumes"]:
        rem = ", ".join(f"{k}:{n}" for k, n in v["removed"].items()) or "-"
        print(f"    {v['stage']:<5} {v['label']:<24} out={v['out']}  retirés {rem}")
    if args.markdown:
        print(f"  markdown -> {args.markdown}")


def _funnel_path(arg: str) -> Path:
    """A funnel.json path, or a run name with one under data/eval/."""
    p = Path(arg)
    if p.is_file():
        return p
    for base in (OUT / "runs", OUT / "inhouse-runs"):
        cand = _run_dir(base, arg) / "funnel.json"
        if cand.is_file():
            return cand
    sys.exit(f"no funnel report for {arg!r}: pass a funnel.json path, or a run name with one "
             "under data/eval/ (run: python -m evaluation funnel --name <run>)")


def cmd_funnel_compare(args) -> None:
    """Line-by-line diff of two funnel reports: per layer and table, the rows only
    in a, only in b, and the rows whose stage, cause, reason, source or barriers
    changed.  Writes compare/funnel__<a>__vs__<b>.json under data/eval/ and prints
    the summary — the needs-eval PR's before/after."""
    from evaluation import funnel as fn

    pa, pb = _funnel_path(args.a), _funnel_path(args.b)
    a = json.loads(pa.read_text(encoding="utf-8"))
    b = json.loads(pb.read_text(encoding="utf-8"))
    if a.get("format") != "funnel/1" or b.get("format") != "funnel/1":
        sys.exit(f"both reports must have format funnel/1 (got {a.get('format')!r}, {b.get('format')!r})")
    diff = fn.compare(a, b)
    out = OUT / "compare" / f"funnel__{pa.stem}__vs__{pb.stem}.json"
    _write(out, diff)
    print(f"{b.get('run')} − {a.get('run')} -> {out}")
    for layer, tables in diff["layers"].items():
        for table, d in tables.items():
            print(f"  {layer:<11} {table:<7} +{len(d['only_b'])} (only b)  "
                  f"−{len(d['only_a'])} (only a)  ~{len(d['changed'])} (changed)")
            for row in d["changed"][:10]:
                print(f"    ~ {row['doc_id']} {row['element']}: {row['fields']}")


# ── compare ──────────────────────────────────────────────────────────────────

def cmd_compare(args) -> None:
    """Compare two runs on the documents both have scored.

    Each metric gets a paired bootstrap (--resamples draws): the observed difference of
    run b minus run a and its 95 % interval. --task selects ttp or one entity type. The
    result is written to compare/<a>__vs__<b>__<task>.json under data/eval/. The two runs
    must share an ATT&CK release, or --attack-release names it. Exits with a message when
    no document is scored in both runs."""
    release = _shared_release(args.a, args.b, args.attack_release)
    a, b = per_doc_scores(args.a, release), per_doc_scores(args.b, release)
    modified = {"a": _modified_files(args.a, a["meta"]), "b": _modified_files(args.b, b["meta"])}
    common = sorted(set(a["rows"]) & set(b["rows"]))
    if not common:
        sys.exit("no document scored in both runs")

    def series(s, doc_ids):
        if args.task == "ttp":
            return [s["rows"][d]["ttp"].technique for d in doc_ids]
        return [s["rows"][d]["entities_strict"].get(args.task, metrics.Counts()) for d in doc_ids]

    out = {"a": args.a, "b": args.b, "task": args.task, "documents": len(common),
           "attack_mapping": a["catalogue"].summary(),
           **({"attack_modified_files": modified} if modified["a"] or modified["b"] else {}), "results": {}}
    for m in ("f1", "precision", "recall"):
        out["results"][m] = metrics.paired_bootstrap(series(a, common), series(b, common), metric=m,
                                                     n=args.resamples)
    suffix = f"__attack-{out['attack_mapping']['release']}" if args.attack_release else ""
    _write(OUT / "compare" / f"{args.a}__vs__{args.b}__{args.task}{suffix}.json", out)
    print(f"{args.b} − {args.a} on {len(common)} documents ({args.task}):")
    for m, r in out["results"].items():
        print(f"  {m:<9} {r['observed_diff']:+.4f}  95% CI [{r['ci95'][0]:+.4f}, {r['ci95'][1]:+.4f}]  "
              f"P(not better) {r['p_not_better']}")


# ── attack-diff, release-effect ──────────────────────────────────────────────

def cmd_attack_diff(args) -> None:
    """Compare two ATT&CK releases: the active techniques of each domain and what changed.

    Reads data/attack-stix/v<old>/ and data/attack-stix/v<new>/ and writes
    attack-diff-<old>-<new>.json under data/eval/. Prints, per domain, the active count of
    each release and the techniques that are new or no longer active."""
    old, new = attack.release_version(args.old), attack.release_version(args.new)
    diff = attack.release_diff(attack.release_dir(old, DATA), attack.release_dir(new, DATA))
    path = OUT / f"attack-diff-{old}-{new}.json"
    _write(path, diff)
    print(f"ATT&CK {old} -> {new}")
    for domain, r in diff.items():
        print(f"  {domain:<18} active {r['active']['old']} -> {r['active']['new']}, "
              f"new {len(r['new_active'])}, no longer active {len(r['no_longer_active'])}, "
              f"renamed {len(r['renamed'])}, description changed {len(r['description_changed'])}, "
              f"procedures {r['procedures']['old']} -> {r['procedures']['new']}")
        if r["new_active"]:
            print(f"    new: {', '.join(r['new_active'])}")
        if r["no_longer_active"]:
            print(f"    no longer active: {', '.join(r['no_longer_active'])}")
    print(f"written to {path}")


_NAMED_TYPES = ("malware", "threat_actor", "tool")


def _ttp_parents(ids, canonical) -> set[str]:
    """The parent-level ids of one document in the scoring taxonomy, as
    `metrics.score_ttps` builds them."""
    return {c.split(".", 1)[0] for i in ids if (c := canonical(i)) is not None}


def _gazetteer_entities(pred: dict, by_source: bool) -> set[tuple]:
    """What the gazetteer gave one document: the entities it sourced or, for
    runs that record no entity source, every malware, threat actor and tool."""
    return {(e["type"], e["value"].lower(), e.get("mitre_id")) for e in pred["entities"]
            if (e.get("source") == "gazetteer" if by_source else e["type"] in _NAMED_TYPES)}


def _only(a: set, b: set) -> dict | None:
    """What one side has and the other has not; None when they agree."""
    return None if a == b else {"only_a": sorted(a - b, key=str), "only_b": sorted(b - a, key=str)}


def _compared_releases(a: str, b: str, old: str | None, new: str | None) -> tuple[str, str]:
    """The two releases `release-effect` compares: those the runs ran on.  Two
    runs on the same release say nothing about which two to compare, so `--old`
    and `--new` are required then; otherwise an option has to be the release of
    the run it stands for."""
    ra, rb = run_release(_read_meta(a)), run_release(_read_meta(b))
    if ra == rb:
        if not (old and new):
            sys.exit(f"{a} and {b} both ran on ATT&CK {ra}: pass --old and --new to say which two "
                     "releases to compare")
        return attack.release_version(old), attack.release_version(new)
    for option, value, expected, run in (("--old", old, ra, a), ("--new", new, rb, b)):
        if value and attack.release_version(value) != expected:
            sys.exit(f"{option} {value} but {run} ran on ATT&CK {expected}")
    return ra, rb


def cmd_release_effect(args) -> None:
    """Two runs on two ATT&CK releases: how much of their parent-level technique
    differences the taxonomy explains (ADR-0087).  Each id of Pa △ Pb is classed
    by what changed between the releases (`attack.release_change`); per class,
    the change in TP / FP / FN, and the F1 A would have if only that class came
    from B.  Documents whose gazetteer entities or candidates differ are listed:
    the rest of the difference is not the taxonomy's."""
    # Both runs are scored with one ATT&CK release (`_shared_release`). The two releases
    # `old` and `new` are the ones the taxonomy comparison is made between.
    old, new = _compared_releases(args.a, args.b, args.old, args.new)
    release = _shared_release(args.a, args.b, args.attack_release)
    a, b = per_doc_scores(args.a, release), per_doc_scores(args.b, release)
    modified = {"a": _modified_files(args.a, a["meta"]), "b": _modified_files(args.b, b["meta"])}
    common = sorted(set(a["rows"]) & set(b["rows"]))
    if not common:
        sys.exit("no document scored in both runs")
    # `classify` maps each technique id to the class of change it had between the two
    # releases. `by_source` is True when every entity of both runs records its source.
    classify = attack.release_change(
        attack.release_diff(attack.release_dir(old, DATA), attack.release_dir(new, DATA)))
    by_source = all("source" in e for s in (a, b) for d in common for e in s["preds"][d]["entities"])

    # Per document: the parent-level gold set and the predicted parent sets of both runs.
    # The check against score_ttps stops the report if the two computations disagree.
    counts_a, counts_b = [], []
    classes: dict[str, dict] = {c: {"ids": set(), "differences": 0, "hybrid": []} for c in attack.CHANGE_CLASSES}
    detail = []
    for doc_id in common:
        gold = _ttp_parents(a["docs"][doc_id].technique_kinds(), a["canonical"])
        pa, pb = (_ttp_parents(s["preds"][doc_id]["ttp_ids"], s["canonical"]) for s in (a, b))
        for s, ids in ((a, pa), (b, pb)):
            if metrics.set_counts(ids, gold) != s["rows"][doc_id]["ttp"].technique:
                raise RuntimeError(f"{doc_id}: parent-level sets differ from metrics.score_ttps")
        counts_a.append(metrics.set_counts(pa, gold))
        counts_b.append(metrics.set_counts(pb, gold))
        # Ids in only one run are the differences, counted by their class of change. For
        # each class, the hybrid run takes that class's ids from b and every other id from a,
        # so its counts show the F1 a would have if only that class had changed.
        why = {t: classify(t) for t in pa | pb}
        for t in pa ^ pb:
            classes[why[t]]["ids"].add(t)
            classes[why[t]]["differences"] += 1
        for c, row in classes.items():
            row["hybrid"].append(metrics.set_counts(
                {t for t in pa if why[t] != c} | {t for t in pb if why[t] == c}, gold))
        # Upstream differences that are not the taxonomy's: gazetteer entities and TTP
        # candidates. `_only` returns None when the two runs agree, and the values each run
        # has alone otherwise. A document is listed when any of the three differs.
        gazetteer = _only(*(_gazetteer_entities(s["preds"][doc_id], by_source) for s in (a, b)))
        candidates = _only(*(set(s["preds"][doc_id].get("ttp_candidates") or []) for s in (a, b)))
        if pa != pb or gazetteer or candidates:
            detail.append({"doc_id": doc_id,
                           "ttp_differences": [{"id": t, "class": why[t], "in": "a" if t in pa else "b",
                                                "gold": t in gold} for t in sorted(pa ^ pb)],
                           "gazetteer_entities": gazetteer, "candidates": candidates})

    total_a, total_b = metrics.micro(counts_a), metrics.micro(counts_b)
    per_class = {}
    for c, row in classes.items():
        h = metrics.micro(row["hybrid"])
        per_class[c] = {"n_ids": len(row["ids"]), "n_differences": row["differences"],
                        "delta_tp": h.tp - total_a.tp, "delta_fp": h.fp - total_a.fp,
                        "delta_fn": h.fn - total_a.fn, "f1_hybrid": round(h.f1, 4),
                        "ids": sorted(row["ids"])}
    differ = [d for d in detail if d["ttp_differences"]]
    report = {
        "a": args.a, "b": args.b, "releases": {"a": run_release(a["meta"]), "b": run_release(b["meta"]),
                                               "old": old, "new": new},
        "attack_mapping": a["catalogue"].summary(), "level": "parent technique",
        **({"attack_modified_files": modified} if modified["a"] or modified["b"] else {}),
        "documents": len(common),
        "f1_micro": {"a": round(total_a.f1, 4), "b": round(total_b.f1, 4)},
        "delta_total": {"tp": total_b.tp - total_a.tp, "fp": total_b.fp - total_a.fp,
                        "fn": total_b.fn - total_a.fn},
        "classes": per_class,
        "entities_compared": "entities whose source is the gazetteer" if by_source else
        "malware, threat_actor and tool entities: the runs record no entity source",
        "documents_with_ttp_difference": len(differ),
        "documents_gazetteer_differs": sum(1 for d in detail if d["gazetteer_entities"]),
        "documents_candidates_differ": sum(1 for d in detail if d["candidates"]),
        "documents_ttp_difference_and_upstream_difference": sum(
            1 for d in differ if d["gazetteer_entities"] or d["candidates"]),
        "documents_detail": detail,
    }
    # The report is written to compare/<a>__vs__<b>__release-effect.json, and the summary
    # is printed after it.
    path = OUT / "compare" / f"{args.a}__vs__{args.b}__release-effect.json"
    _write(path, report)
    print(f"{args.b} − {args.a} on {len(common)} documents, parent techniques, gold mapped with ATT&CK "
          f"{report['attack_mapping']['release']} (releases {old} -> {new})")
    print(f"  micro F1  a {report['f1_micro']['a']:.4f}  b {report['f1_micro']['b']:.4f}   "
          f"TP {report['delta_total']['tp']:+d}  FP {report['delta_total']['fp']:+d}  "
          f"FN {report['delta_total']['fn']:+d}")
    print(f"  {'class':<18} {'ids':>4} {'diffs':>6} {'dTP':>5} {'dFP':>5} {'dFN':>5}  F1 if only this from b")
    for c, r in per_class.items():
        print(f"  {c:<18} {r['n_ids']:>4} {r['n_differences']:>6} {r['delta_tp']:>+5d} {r['delta_fp']:>+5d} "
              f"{r['delta_fn']:>+5d}  {r['f1_hybrid']:.4f}")
    print(f"  documents: technique differs {report['documents_with_ttp_difference']}, gazetteer entities differ "
          f"{report['documents_gazetteer_differs']}, candidates differ {report['documents_candidates_differ']}; "
          f"technique and upstream both differ {report['documents_ttp_difference_and_upstream_difference']}")
    print(f"  compared entities: {report['entities_compared']}")
    print(f"written to {path}")


# ── retrieval ────────────────────────────────────────────────────────────────

def annoctr_cited_exclusions() -> list[str]:
    """URL fragments of every AnnoCTR report (its slug), all splits.

    MITRE cites some of these blog posts in its procedure examples — 48 in the
    2026-10 bundle, 28 of them from test reports.  A retrieval corpus that
    keeps them would hand the retriever sentences written from the report it
    is scored on (ADR-0072)."""
    out = []
    for split in annoctr.SPLITS:
        folder = annoctr.DEFAULT_ROOT / "text" / split
        for p in sorted(folder.glob("*.txt")) if folder.is_dir() else []:
            parts = p.stem.split("_", 2)
            if len(parts) == 3 and len(parts[2]) >= 12:
                out.append(parts[2])
    return sorted(set(out))


def _chunk_recall(docs, retriever, gate: bool, spec: str, canonical, cand_id) -> dict:
    """Recall of the candidate lists the selector gets, one per Stage 1 chunk
    (`spec` = "k_per_passage:cap")."""
    from evaluation import retrieval as rv
    from pipeline.orchestrator import chunk_size_for
    from pipeline.stage1_ingestion import chunk_text
    from pipeline.ttp_retrieval import chunk_candidates_with, split_passages

    k_s, _, cap_s = spec.partition(":")
    k, cap = int(k_s), int(cap_s or 0)
    out = []
    for d in docs:
        chunks = chunk_text(d.text, max_chars=chunk_size_for(len(d.text)))
        cands = chunk_candidates_with(retriever, chunks, k_per_passage=k, max_per_chunk=cap or None,
                                      keyword_gate=gate)
        passages = split_passages(d.text)
        gold: dict[str, list[str]] = {}
        gold_ids: set[str] = set()
        for m in d.techniques:
            c = canonical(m.label)
            if not c:
                continue
            gold_ids.add(c)
            if m.start is not None and m.end is not None:
                i = rv.passage_of([(p.start, p.end) for p in passages], m.start, m.end)
                if i is not None:
                    gold.setdefault(c, []).append(passages[i].text)
        out.append(rv.DocChunks(gold, gold_ids, [" ".join(ch.split()) for ch in chunks],
                                [[cand_id(x.attack_id) for x in cs] for cs in cands]))
    return {"k_per_passage": k, "cap": cap, **rv.chunk_row(out)}


def cmd_retrieval(args) -> None:
    """Measure the candidate recall of the TTP retrieval step, with no LLM call.

    For each corpus (--corpus: short, description, procedure, both), retrieval method
    (--method: dense, bm25, minrank, rrf) and keyword gate (--gate), it reports the share
    of the gold techniques that appear among the top k candidates (--k), per passage, per
    document and per chunk (--chunk). Dense retrieval needs the embedding model. The result
    is written to retrieval-<split>[-<name>].json under data/eval/ (ADR-0072)."""
    from evaluation import retrieval as rv
    from pipeline import stage2c_ttp_semantic as s2c
    from pipeline import ttp_retrieval as tr

    canonical, cat = _canonical_fn(args.attack_release)

    def cand_id(t: str) -> str:
        # Candidates may come from a newer bundle than the pipeline index:
        # follow revocations, never drop a candidate for not being indexed.
        return cat.resolve(t).canonical or t.upper()

    ks = sorted({int(k) for k in args.k.split(",")})
    corpora = [c.strip() for c in args.corpus.split(",")]
    methods = [m.strip() for m in args.method.split(",")]
    gates = [g.strip() == "on" for g in args.gate.split(",")]
    excl = [] if args.keep_cited else annoctr_cited_exclusions()
    docs = _docs(args.split, args.limit)
    path = Path(args.corpus_dir) / "attack_retrieval_corpus.json" if args.corpus_dir else None
    emb = Path(args.corpus_dir) / "attack_retrieval_embeddings.npy" if args.corpus_dir else None
    model = None
    results = []
    for corpus_kind in corpora:
        corpus = tr.load_corpus(corpus_kind, path=path, emb_path=emb, exclude_cited=excl)
        if corpus is None:
            print(f"corpus {corpus_kind}: unavailable ({tr.REBUILD_COMMAND})")
            continue
        for method in methods:
            if method != "bm25" and model is None:
                model = s2c._load_model()
                if model is None:
                    sys.exit("dense retrieval needs the embedding model (SKIP_HEAVY_MODELS?)")
            retriever = tr.Retriever(corpus, method, model if method != "bm25" else None)
            for gate in gates:
                rankings = []
                for d in docs:
                    t0 = time.monotonic()
                    passages = tr.split_passages(d.text)
                    kept = tr.gate_passages(passages, keyword_gate=gate)
                    kept_set = set(kept)
                    kept_idx = {i for i, p in enumerate(passages) if p in kept_set}
                    ranked_lists = retriever.rank(kept, k=max(ks))
                    by_pos = {(p.start, p.end): [cand_id(c.attack_id) for c in row]
                              for p, row in zip(kept, ranked_lists, strict=True)}
                    gold: dict[str, list[tuple[int, int]]] = {}
                    unlocated: set[str] = set()
                    for m in d.techniques:
                        c = canonical(m.label)
                        if not c:
                            continue
                        if m.start is None or m.end is None:
                            unlocated.add(c)
                        else:
                            gold.setdefault(c, []).append((m.start, m.end))
                    rankings.append(rv.DocRanking(
                        d.doc_id, len(passages), [(p.start, p.end) for p in passages], kept_idx,
                        {i: by_pos[(p.start, p.end)] for i, p in enumerate(passages) if i in kept_idx},
                        gold, unlocated - set(gold), time.monotonic() - t0))
                rows = [rv.recall_row(rankings, k) for k in ks]
                cfg = {"corpus": corpus_kind, "corpus_version": corpus.version,
                       "entries": len(corpus.ids), "method": method,
                       "keyword_gate": "on" if gate else "off",
                       "coverage": rv.coverage(rankings), "table": rows,
                       "buckets": {str(k): rv.buckets(rankings, k) for k in (min(ks), max(ks))},
                       "chunks": [_chunk_recall(docs, retriever, gate, kc, canonical, cand_id)
                                  for kc in (args.chunk or "").split(",") if kc.strip()]}
                results.append(cfg)
                for row in cfg["chunks"]:
                    print(f"    per chunk k={row['k_per_passage']} cap={row['cap']}: local "
                          f"{row['local_recall']} doc {row['doc_recall']} "
                          f"({row['candidates_per_chunk']} candidates x {row['chunks_per_doc']} chunks)")
                print(f"{corpus_kind:<11} {method:<7} gate={cfg['keyword_gate']:<3} "
                      f"kept {cfg['coverage']['mentions_in_kept_passage']}  "
                      + "  ".join(f"k={r['k']}: P {r['parent']['passage_recall']}"
                                  f" W {r['parent']['window_recall']} D {r['parent']['doc_recall']}"
                                  f" ({r['parent']['unique_ids_per_doc']} ids)" for r in rows),
                      flush=True)
    name = f"retrieval-{args.split}" + (f"-{args.name}" if args.name else "")
    _write(OUT / f"{name}.json", {
        "split": args.split, "documents": len(docs), "excluded_cited_reports": len(excl),
        "attack_mapping": cat.summary(),
        # The corpus follows ATTACK_RELEASE, the mapping --attack-release.
        "corpus_release": attack_data.current().version,
        "unit": "passage = Stage 2c sentence; k = distinct technique ids per passage",
        "results": results})
    print(f"written to {OUT / (name + '.json')}")


# ── support-sample ───────────────────────────────────────────────────────────

def cmd_support_sample(args) -> None:
    """Draw quotes of a run's TTP answers for a person to judge.

    Writes runs/<name>/support-sample.csv with --n quotes (default 50): for each one, whether
    the passage shows the technique the run gave. The file is for the annotator; nothing
    reads it back."""
    s = per_doc_scores(args.name)
    rows = []
    for doc_id in s["rows"]:
        d = s["docs"][doc_id]
        spans: dict[str, list[tuple[int, int]]] = {}
        gold_techs: set[str] = set()
        for m in d.techniques:
            c = s["canonical"](m.label)
            if c:
                gold_techs.add(c.split(".", 1)[0])
            if c and m.start is not None and m.end is not None:
                spans.setdefault(c.split(".", 1)[0], []).append((m.start, m.end))
        rows += evidence.check(doc_id, d.text, s["preds"][doc_id]["ttps"], spans, s["canonical"],
                               gold_techs)
    path = OUT / "runs" / args.name / "support-sample.csv"
    n = evidence.support_sample(rows, {k: v.text for k, v in s["docs"].items()}, path, n=args.n)
    print(f"{n} quotes to judge -> {path}")


# ── in-house set ─────────────────────────────────────────────────────────────

def _run_file(path: Path, disabled: set[str], output_path: str | None = None):
    from pipeline.orchestrator import Document, RunOptions, run_document

    # Stage 4 stays on: relationships are scored as the bundle ships them,
    # graph completion (4b) and long-distance inference (4c) included.  Stage 5
    # runs only with an output path: the bundle written there is the one scored
    # by `inhouse-score --from bundle`.
    options = RunOptions.from_env(disabled=disabled if output_path else {"5"} | disabled,
                                  required={"3"})
    return run_document(Document(file_path=str(path), original_filename=path.name,
                                 output_path=output_path), options)


def cmd_preannotate(args) -> None:
    """Run the pipeline on one in-house report and store its output as a draft gold file.

    The report is copied to the folder of --doc-id under the in-house set, and the draft is
    written next to it as gold.json with the status pre-annotation: a starting point to be
    corrected, not a score. An existing gold.json is never overwritten; the command exits
    with a message instead. A draft is NEVER promoted to gold automatically: when the LLM
    fails or answers empty or cut off, the draft is written with "partial": true and a
    "partial_reason", the status stays "pre-annotation" and the command exits non-zero.
    The write is journalled in GOLDCHANGELOG.jsonl."""
    import shutil

    src = Path(args.file)
    folder = inhouse.ROOT / args.doc_id
    gold = folder / "gold.json"
    if gold.exists():
        sys.exit(f"{gold} exists — not overwriting an annotation")
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"source{src.suffix.lower()}"
    shutil.copyfile(src, target)
    partial_reason: str | None = None
    try:
        result = _run_file(target, set())
        pred = _predictions(result)
        # An empty or cut-off LLM answer makes a partial draft, never a gold.
        if not (pred["ttps"] or pred["relations"]
                or any(e.get("source") == "llm" for e in pred["entities"])):
            # Either the LLM answer was empty or cut off, or the report legitimately has
            # no technique/entity/relationship for it: the reason says both, the draft
            # must be read before it is trusted.
            partial_reason = ("the LLM answer carried no technique, entity or relationship — "
                              "either the answer was empty/cut off, or the report legitimately "
                              "has none; read the draft before trusting it")
    except Exception as exc:   # the LLM server down, a required stage failed: partial draft
        pred = {"entities": [], "ttps": [], "relations": []}
        partial_reason = f"{type(exc).__name__}: {exc}"
    draft = inhouse.draft_from_run(args.doc_id, target.name, pred)
    if partial_reason:
        draft["partial"] = True
        draft["partial_reason"] = partial_reason
    _write(gold, draft)
    inhouse.log_change(doc_id=args.doc_id, couche="pre-annotation", sha256_avant=None,
                       sha256_après=inhouse.gold_sha256(gold, args.doc_id),
                       résumé=("draft partiel (LLM indisponible ou réponse vide/coupée): " + partial_reason
                               if partial_reason else "draft pre-annotation depuis le pipeline"),
                       auteur=f"preannotate ({getpass.getuser()})")
    if partial_reason:
        sys.exit(f"draft written with partial=true ({partial_reason}) -> {gold}\n"
                 "status stays pre-annotation; correct it with docs/eval/annotation-guide.md")
    print(f"draft (status: pre-annotation) -> {gold}\n"
          "Correct it with docs/eval/annotation-guide.md, fill `layers`, then set status to gold.")


def cmd_inhouse_run(args) -> None:
    """Run the pipeline on every document of the in-house set.

    Writes inhouse-runs/<name>/run.json, one record per document under docs/ and the bundle
    of each document under bundles/. A bundle the schemas refuse is recorded with its
    _invalid name. --disable turns stage ids off. A document already recorded is skipped.
    Prints ok or ERROR for each document."""
    from api.run_config import build_manifest
    from pipeline.orchestrator import RunOptions

    disabled = {s.strip() for s in (args.disable or "").split(",") if s.strip()}
    run_dir = OUT / "inhouse-runs" / args.name
    _stay_on_the_release(run_dir / "run.json", args.name)
    embedding = _embedding_in_use(run_dir / "run.json", args.name,
                                  RunOptions.from_env(disabled=disabled))
    if not (run_dir / "run.json").exists():
        _write(run_dir / "run.json", {"name": args.name, "format": 2, "disabled": sorted(disabled),
                                      "embedding": embedding, "manifest": build_manifest()})
    for d in inhouse.load():
        out = run_dir / "docs" / f"{d.doc_id}.json"
        if out.exists():
            continue
        t0 = time.monotonic()
        bundle_path = run_dir / "bundles" / f"{d.doc_id}.json"
        # No file of an earlier attempt may be recorded as this document's bundle.
        bundle_path.unlink(missing_ok=True)
        bundle_path.with_stem(bundle_path.stem + "_invalid").unlink(missing_ok=True)
        try:
            result = _run_file(d.source, disabled, str(bundle_path))
            # Stage 5 writes `<id>_invalid.json` when the schemas refuse the bundle.
            written = next((p for p in (bundle_path, bundle_path.with_stem(bundle_path.stem + "_invalid"))
                            if p.is_file()), None)
            record = {"doc_id": d.doc_id, "seconds": round(time.monotonic() - t0, 1),
                      "stages": result.stage_report(), **_predictions(result),
                      # #967: the ledger, for "funnel" (Stage 4 runs on the in-house set).
                      "ledger": getattr(result, "ledger", None),
                      "validation": result.validation,
                      "bundle_file": written.relative_to(run_dir).as_posix() if written else None,
                      "bundle_sha256": hashlib.sha256(written.read_bytes()).hexdigest() if written else None}
        except attack_data.UnknownAttackRelease:
            raise   # the setting is wrong for the whole run, not for this document
        except Exception as exc:
            record = {"doc_id": d.doc_id, "error": f"{type(exc).__name__}: {exc}"}
        _write(out, record)
        print(f"{d.doc_id}: {'ERROR' if 'error' in record else 'ok'}", flush=True)


def _bundle_json(run_dir: Path, rec: dict) -> tuple[dict | None, str]:
    """The parsed bundle a run record names, or the reason it cannot be read.
    The record is data, not a trusted path (secrev-934): the file must resolve
    inside the run folder and match the hash the run recorded.  Read bounded
    like a score report (#1659): the size is checked before the read."""
    root = run_dir.resolve()
    name = rec.get("bundle_file")
    path = (root / name).resolve() if isinstance(name, str) and name else None
    if path is None or not path.is_relative_to(root) or not path.is_file():
        return None, "bundle missing"
    try:
        size = path.stat().st_size
    except OSError:
        return None, "bundle missing"
    if size > MAX_SCORE_BYTES:
        return None, "bundle too large"
    raw = path.read_bytes()[: MAX_SCORE_BYTES + 1]
    if len(raw) > MAX_SCORE_BYTES:
        return None, "bundle too large"
    if hashlib.sha256(raw).hexdigest() != rec.get("bundle_sha256"):
        return None, "bundle changed since the run (sha256)"
    try:
        return json.loads(raw), ""
    except (ValueError, RecursionError):
        return None, "bundle is not JSON"


def _bundle_projection(run_dir: Path, rec: dict, run_format: int) -> tuple[dict | None, str]:
    """The projection of the bundle a run recorded for one document, or the
    reason it cannot be scored."""
    from evaluation import bundle as bundle_eval

    if "error" in rec:
        return None, "processing error"
    if run_format < 2 or "bundle_file" not in rec:
        return None, "no bundle recorded (format-1 run?)"
    verdict = rec.get("validation")
    if verdict != "validated":
        return None, f"verdict {verdict if verdict in ('invalid', 'unverified') else 'unknown'}"
    parsed, why = _bundle_json(run_dir, rec)
    if why:
        return None, why
    if parsed is None:
        return None, "bundle malformed"
    try:
        projection = bundle_eval.project(parsed)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None, "bundle malformed"
    unresolved = [p for p in projection["problems"] if p.startswith("unresolved reference")]
    if len(unresolved) < len(projection["problems"]):
        return None, f"bundle malformed: {projection['problems'][0]}"
    if unresolved:
        return None, f"unresolved references: {len(unresolved)}"
    return projection, ""


def _doc_counts(s: dict) -> dict:
    """One document's score as plain dicts, for the report's `per_document`."""
    out: dict = {"layers": s["layers"]}
    if "iocs" in s:
        out["iocs"] = s["iocs"].as_dict()
        out["observables"] = s["observables"]
    if "entities" in s:
        out["entities"] = {t: c.as_dict() for t, c in sorted(s["entities"].items())}
    if "techniques" in s:
        out["techniques"] = s["techniques"].technique.as_dict()
    if "relations" in s:
        # format v2: the doubled relation score (stated / with_enrichment)
        out["relations"] = {k: {"strict": b["strict"].as_dict(),
                                "undirected_untyped": b["undirected_untyped"].as_dict(),
                                "by_type": {t: c.as_dict() for t, c in sorted(b["by_type"].items())}}
                            for k, b in s["relations"].items()}
    if "relations_covered" in s:
        covered = s["relations_covered"]
        out["relations_covered"] = {"strict": covered["strict"].as_dict(), "set_aside": covered["set_aside"]}
    out["negatives"] = s["negatives"]
    return out


def cmd_inhouse_score(args) -> None:
    """Score an in-house run against the reports `inhouse.load()` returns (a
    `source.*` file and a `gold.json` with `status: gold`).  A result for any
    other report (a draft, a folder since removed) is not expected and is left
    out.  A gold report the run recorded as an error (`documents_failed`) or has
    no result for (`documents_missing`) is named in the report; then, or when no
    report was scored, the command exits non-zero once the report is written and
    printed.

    The relations score is doubled (gold format v2, issue #933):
    `relations.stated` against the stated relations — the historical metric — and
    `relations.with_enrichment` against the whole gold, each with tp/fp/fn and
    precision/recall/f1, in micro AND macro, per document AND per STIX type of
    the triple.  The report is format "inhouse-score/3" when both exist, else
    "inhouse-score/2" as before (still readable by inhouse-compare).

    `--from bundle` scores the validated bundle the run wrote (evaluation.bundle)
    instead of the runner's predictions; a report whose bundle cannot be scored
    is named in `documents_unscored` with the reason.  It also writes `fields`, a score
    for each optional field of the gold (evaluation.field_scores, #933): null, never
    zero, for a field nobody annotated.  An optional value that the guide does not
    allow stops the command before any score."""
    from evaluation import field_scores, gold_fields

    from_bundle = args.source == "bundle"
    run_dir = OUT / "inhouse-runs" / args.name
    meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    canonical, _ = _canonical_fn(run_release(meta))
    docs = {d.doc_id: d for d in inhouse.load()}
    if from_bundle and (bad := [p for d in docs.values() for p in gold_fields.problems(d.gold, d.doc_id)]):
        sys.exit("\n".join(bad))
    totals: dict[str, metrics.Counts] = {}
    rel_counts: dict[str, list[metrics.Counts]] = {"stated": [], "with_enrichment": []}
    rel_by_type: dict[str, dict[str, metrics.Counts]] = {"stated": {}, "with_enrichment": {}}
    covered: list[metrics.Counts] = []
    set_aside: dict[str, dict[str, int]] = {}
    negatives = [0, 0]
    obs_cases = 0
    obs_as_indicator: int | None = 0
    per_doc = {}
    per_document = {}
    fields: list[field_scores.Counts] = []
    recorded: set[str] = set()
    failed: list[str] = []
    unscored: dict[str, str] = {}
    entities_scored = False
    relations_scored = False
    for p in sorted((run_dir / "docs").glob("*.json")):
        pred = json.loads(p.read_text(encoding="utf-8"))
        recorded.add(p.stem)
        d = docs.get(p.stem)
        if d is None:
            continue   # not a gold report (a draft, a folder since removed): not expected
        if "error" in pred:
            failed.append(p.stem)
        if from_bundle:
            projection, reason = _bundle_projection(run_dir, pred, int(meta.get("format", 1)))
            if projection is None:
                unscored[p.stem] = reason
                continue
            s = inhouse.score_bundle(d, projection, canonical)
            raw, _ = _bundle_json(run_dir, pred)
            fields.append(field_scores.count(d.gold, raw or {"objects": []}))
        elif "error" in pred:
            continue
        else:
            s = inhouse.score(d, pred, canonical)
        per_doc[d.doc_id] = s
        per_document[d.doc_id] = _doc_counts(s)
        if from_bundle:
            per_document[d.doc_id]["unsupported_patterns"] = s["unsupported_patterns"]
            per_document[d.doc_id]["validation"] = pred["validation"]
            per_document[d.doc_id]["fields"] = field_scores.total(fields[-1:])
        for layer in ("iocs",):
            if layer in s:
                totals[layer] = totals.get(layer, metrics.Counts()) + s[layer]
        if "techniques" in s:
            totals["techniques"] = totals.get("techniques", metrics.Counts()) + s["techniques"].technique
        if "relations" in s:
            relations_scored = True
            for k, block in s["relations"].items():
                totals[f"relations.{k}"] = totals.get(f"relations.{k}", metrics.Counts()) + block["strict"]
                rel_counts[k].append(block["strict"])
                for t, c in block["by_type"].items():
                    rel_by_type[k][t] = rel_by_type[k].get(t, metrics.Counts()) + c
        if "relations_covered" in s:
            block = s["relations_covered"]
            covered.append(block["strict"])
            totals["relations.covered"] = totals.get("relations.covered", metrics.Counts()) + block["strict"]
            for left_out, counts in block["set_aside"].items():
                total = set_aside.setdefault(left_out, {"found": 0, "annotated": 0})
                for side in total:
                    total[side] += counts[side]
        if "entities" in s:
            entities_scored = True
        for et, c in s.get("entities", {}).items():
            totals[f"entity:{et}"] = totals.get(f"entity:{et}", metrics.Counts()) + c
        negatives[0] += s["negatives"]["cases"]
        negatives[1] += s["negatives"]["violated"]
        if "observables" in s:
            obs_cases += s["observables"]["cases"]
            # A report without observables has none to count, bundle or not;
            # one with observables but no recorded bundle makes the total unknown.
            n = s["observables"]["as_indicator"] if s["observables"]["cases"] else 0
            obs_as_indicator = None if n is None or obs_as_indicator is None else obs_as_indicator + n
    if entities_scored:
        # The layer is exhaustive over its types: one with nothing in it is a row of zeros.
        for et in sorted(inhouse.ENTITY_LAYER_TYPES):
            totals.setdefault(f"entity:{et}", metrics.Counts())
    failed.sort()
    missing = sorted(set(docs) - recorded)
    gold_hashes = {i: inhouse.gold_sha256(d.source.parent / "gold.json", i) for i, d in sorted(docs.items())}
    report: dict = {"format": "inhouse-score/3" if relations_scored else "inhouse-score/2",
                    "source": args.source, "run": args.name,
                    "run_manifest": meta.get("manifest"),
                    "gold": gold_hashes,
                    # per-document gold detail, for inhouse-compare --allow-gold-change
                    "gold_docs": {i: {"sha256": gold_hashes[i], "format": inhouse.gold_format(d.gold),
                                      "guide_version": d.gold.get("guide_version"),
                                      "layers": sorted(d.layers),
                                      "layer_counts": inhouse.layer_counts(d.gold)}
                                  for i, d in sorted(docs.items())},
                    "documents": len(per_doc),
                    "documents_failed": failed, "documents_missing": missing}
    if from_bundle:
        report["documents_unscored"] = dict(sorted(unscored.items()))
        report["fields"] = field_scores.total(fields)
    if relations_scored:
        report["relations"] = {k: {"macro": metrics.macro(rel_counts[k]),
                                  "by_type": {t: c.as_dict() for t, c in sorted(rel_by_type[k].items())}}
                              for k in ("stated", "with_enrichment")}
    if covered:
        report["relations_covered"] = {"macro": metrics.macro(covered), "set_aside": set_aside}
    report |= {"micro": {k: v.as_dict() for k, v in sorted(totals.items())},
               "negatives": {"cases": negatives[0], "violated": negatives[1]},
               "observables": {"cases": obs_cases, "as_indicator": obs_as_indicator},
               "per_document": per_document}
    score_file = run_dir / ("score-bundle.json" if from_bundle else "score.json")
    _write(score_file, report)
    print(json.dumps(report, indent=2), flush=True)
    problems: list[str] = []
    if failed:
        problems.append(f"failed on {', '.join(failed)}")
    if unscored:
        problems.append("not scored: " + ", ".join(f"{i} ({r})" for i, r in sorted(unscored.items())))
    if missing:
        problems.append(f"no result for {', '.join(missing)}")
    if not per_doc:
        problems.append("no document scored" if docs
                        else "no document scored: no report has a source.* file and a gold.json with status gold")
    if problems:
        sys.exit(f"{args.name}: incomplete in-house score, {'; '.join(problems)} "
                 f"(report written to {score_file})")


_COMPARE_METRICS = ("precision", "recall", "f1")


def _delta(a: dict, b: dict) -> dict:
    if not isinstance(a, dict) or not isinstance(b, dict):
        raise ValueError(f"malformed score block: {a!r} / {b!r} is not a counts object")
    missing = [m for m in _COMPARE_METRICS if m not in a or m not in b]
    if missing:
        raise ValueError(f"malformed score block: missing {missing} in {a!r} / {b!r}")
    return {m: {"a": a[m], "b": b[m], "delta": round(b[m] - a[m], 4)} for m in _COMPARE_METRICS}


def _layer_rows(entry: dict) -> dict[str, dict]:
    """A `per_document` entry as {layer: counts}, entity types as `entity:<type>`.
    Relations: a /2 report has one counts dict, a /3 report the doubled
    "stated" / "with_enrichment" blocks — both become rows."""
    rows = {k: v for k, v in entry.items() if k in ("iocs", "techniques")}
    rel = entry.get("relations")
    if isinstance(rel, dict) and "stated" in rel:
        rows["relations.stated"] = rel["stated"]["strict"]
        rows["relations.with_enrichment"] = rel["with_enrichment"]["strict"]
    elif isinstance(rel, dict):
        rows["relations"] = rel
    if "relations_covered" in entry:
        rows["relations.covered"] = entry["relations_covered"]["strict"]
    rows.update({f"entity:{t}": c for t, c in entry.get("entities", {}).items()})
    return rows


def _micro_common(pa: dict, pb: dict) -> dict:
    """The micro totals over the documents scored on both sides only, from `per_document`."""
    sums: dict[str, list[metrics.Counts]] = {}
    for doc_id in set(pa) & set(pb):
        ra, rb = _layer_rows(pa[doc_id]), _layer_rows(pb[doc_id])
        for k in set(ra) & set(rb):
            ca, cb = (metrics.Counts(r[k]["tp"], r[k]["fp"], r[k]["fn"]) for r in (ra, rb))
            tot = sums.setdefault(k, [metrics.Counts(), metrics.Counts()])
            tot[0], tot[1] = tot[0] + ca, tot[1] + cb
    return {k: _delta(a.as_dict(), b.as_dict()) for k, (a, b) in sorted(sums.items())}


def _paired_intervals(pa: dict, pb: dict) -> dict:
    """The paired bootstrap of each layer (precision, recall, F1; B − A) over the documents scored on both
    sides, #1022.  A layer in fewer than two documents has no interval, and is left out."""
    pairs: dict[str, list[tuple[metrics.Counts, metrics.Counts]]] = {}
    for doc_id in sorted(set(pa) & set(pb)):
        ra, rb = _layer_rows(pa[doc_id]), _layer_rows(pb[doc_id])
        for k in set(ra) & set(rb):
            ca, cb = (metrics.Counts(r[k]["tp"], r[k]["fp"], r[k]["fn"]) for r in (ra, rb))
            pairs.setdefault(k, []).append((ca, cb))
    return {k: {m: metrics.paired_bootstrap([a for a, _ in rows], [b for _, b in rows], m)
                for m in ("precision", "recall", "f1")}
            for k, rows in sorted(pairs.items()) if len(rows) > 1}


def _refuse(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(2)


# A score report is data, not code: read it bounded (50 Mio, like the gold's 10 Mio
# cap with room for the per-document tables), never json.loads an unbounded file.
MAX_SCORE_BYTES = 50 * 1024 * 1024


def _read_score_report(path: Path) -> dict:
    """One inhouse-score report, read bounded: stat first, then at most
    MAX_SCORE_BYTES + 1 bytes; unreadable or unparsable is a named exit, never
    a traceback."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        sys.exit(f"cannot read {path}: {exc}")
    if size > MAX_SCORE_BYTES:
        sys.exit(f"{path}: too large: {size} bytes > MAX_SCORE_BYTES ({MAX_SCORE_BYTES})")
    raw = path.read_bytes()[: MAX_SCORE_BYTES + 1]
    if len(raw) > MAX_SCORE_BYTES:
        sys.exit(f"{path}: too large: more than {MAX_SCORE_BYTES} bytes")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as exc:
        sys.exit(f"{path}: not a readable score report ({type(exc).__name__}: {exc})")


def cmd_inhouse_negatives(args) -> None:
    """The bundles of one in-house run scored on the gold's negative cases with and
    without the polarity of a relation (#1407): the totals, then one line per case.
    Calls no model and writes nothing.  A case is named by the position of its
    report and its own, so the table can be published without the gold."""
    run_dir = _run_dir(OUT / "inhouse-runs", args.name)
    canonical, _ = _canonical_fn(run_release(json.loads((run_dir / "run.json").read_text(encoding="utf-8"))))
    report = inhouse.compare_archived_bundles_v1_v2(run_dir / "bundles", inhouse.ROOT, canonical)
    if not report["documents"]:
        sys.exit(f"no bundle of {args.name} has a gold file")
    print(json.dumps({k: report[k] for k in ("version", "documents", "summary")}
                     | {"unmatched_bundles": len(report["unmatched_bundles"])}, indent=2))
    print("\n| Case | Kind | v1 | v2 | v2 outcome |\n|---|---|---|---|---|")
    seen: dict[str, int] = {}
    for case in report["per_case"]:
        seen[case["doc_id"]] = seen.get(case["doc_id"], 0) + 1
        name = f"{report['document_ids'].index(case['doc_id']) + 1}.{seen[case['doc_id']]}"
        v1, v2 = ("violated" if case[k] else "ok" for k in ("v1_violated", "v2_violated"))
        print(f"| {name} | {case['kind']} | {v1} | {v2} | {case['v2_outcome']} |")


def cmd_inhouse_compare(args) -> None:
    """Two `inhouse-score` reports of the same gold, side by side.  Refuses (exit
    2) two reports that do not measure the same thing: another format (a /2
    report against a /3 one is refused), another source (run / bundle), or — by
    default — a gold that changed between them.  `bootstrap` holds the paired
    95% interval of each layer's delta, resampling whole reports.  With --allow-gold-change the
    comparison runs and publishes what the gold change is: gold_changed,
    documents_added / documents_removed / documents_unchanged, the per-document
    gold sha256 and guide_version of both sides, the per-layer counts of both
    sides and their delta.  Writes nothing."""
    a = _read_score_report(Path(args.a))
    b = _read_score_report(Path(args.b))
    fa, fb = a.get("format"), b.get("format")
    if fa != fb or fa not in ("inhouse-score/2", "inhouse-score/3"):
        _refuse(f"both reports must have the same format, inhouse-score/2 or inhouse-score/3 "
                f"(got {fa!r}, {fb!r})")
    if a.get("source") != b.get("source"):
        _refuse(f"the reports score different things: source {a.get('source')!r} vs {b.get('source')!r}")
    ga, gb = a.get("gold", {}), b.get("gold", {})
    differ = sorted(i for i in set(ga) | set(gb) if ga.get(i) != gb.get(i))
    if differ and not args.allow_gold_change:
        _refuse("the gold differs between the reports: " + ", ".join(
            f"{i} ({'only in A' if i not in gb else 'only in B' if i not in ga else 'hash differs'})"
            for i in differ) + " — rerun with --allow-gold-change to compare them anyway")
    pa, pb = a.get("per_document", {}), b.get("per_document", {})
    micro_a, micro_b = a.get("micro", {}), b.get("micro", {})
    out: dict = {"source": a["source"], "run_a": a.get("run"), "run_b": b.get("run"),
                 "format": fa,
                 "micro": {}, "micro_common": {},
                 # what relations.covered does not see (#1022); None for a report made before it
                 "set_aside": {side: (rep.get("relations_covered") or {}).get("set_aside")
                               for side, rep in (("a", a), ("b", b))},
                 "micro_comparable": set(pa) == set(pb),
                 "micro_one_side_only": sorted(set(micro_a) ^ set(micro_b)),
                 "per_document": {}, "only_in_a": sorted(set(pa) - set(pb)),
                 "only_in_b": sorted(set(pb) - set(pa))}
    if args.allow_gold_change:
        da, db = a.get("gold_docs", {}), b.get("gold_docs", {})
        all_docs = sorted(set(ga) | set(gb))
        common = sorted(set(ga) & set(gb))

        def counts(side_docs, i):
            return (side_docs.get(i) or {}).get("layer_counts") or {}

        out |= {
            "gold_changed": [i for i in differ if i in ga and i in gb],
            "documents_added": sorted(set(gb) - set(ga)),
            "documents_removed": sorted(set(ga) - set(gb)),
            "documents_unchanged": [i for i in common if ga[i] == gb[i]],
            "gold_sha256_a": ga, "gold_sha256_b": gb,
            "guide_version_a": {i: (da.get(i) or {}).get("guide_version") for i in all_docs},
            "guide_version_b": {i: (db.get(i) or {}).get("guide_version") for i in all_docs},
            "layer_counts_a": {i: counts(da, i) for i in all_docs},
            "layer_counts_b": {i: counts(db, i) for i in all_docs},
            "layer_counts_delta": {i: {layer: counts(db, i).get(layer, 0) - counts(da, i).get(layer, 0)
                                      for layer in set(counts(da, i)) | set(counts(db, i))}
                                   for i in common},
        }
    try:
        for doc_id in sorted(set(pa) & set(pb)):
            ra, rb = _layer_rows(pa[doc_id]), _layer_rows(pb[doc_id])
            out["per_document"][doc_id] = {k: _delta(ra[k], rb[k]) for k in sorted(set(ra) & set(rb))}
        out["micro"] = {k: _delta(micro_a[k], micro_b[k]) for k in sorted(set(micro_a) & set(micro_b))}
        out["micro_common"] = _micro_common(pa, pb)
        out["bootstrap"] = _paired_intervals(pa, pb)
    except (KeyError, ValueError, TypeError) as exc:
        _refuse(f"malformed score report: {exc}")
    print(json.dumps(out, indent=2))


def cmd_hard_docs(args) -> None:
    """Features that make a report hard to ingest, per file: pages scanned,
    tables, images, a second text column.  To pick the Phase 5 documents."""
    import pdfplumber

    from pipeline.stage1_ingestion import _page_is_scanned

    rows = []
    for folder in args.folders:
        for f in sorted(Path(folder).iterdir()):
            row: dict = {"file": str(f), "type": f.suffix.lower()}
            try:
                if f.suffix.lower() == ".pdf":
                    with pdfplumber.open(f) as pdf:
                        pages = pdf.pages
                        row["pages"] = len(pages)
                        row["scanned_pages"] = sum(1 for pg in pages if _page_is_scanned(pg))
                        row["tables"] = sum(len(pg.find_tables()) for pg in pages)
                        row["images"] = sum(len(pg.images) for pg in pages)
                        row["two_column_pages"] = sum(1 for pg in pages if _two_columns(pg))
                elif f.suffix.lower() == ".docx":
                    import docx
                    d = docx.Document(str(f))
                    row["tables"] = len(d.tables)
                    row["images"] = len(d.inline_shapes)
                else:
                    continue
            except Exception as exc:
                row["error"] = str(exc)
            row["hardness"] = (row.get("scanned_pages", 0) * 3 + row.get("tables", 0) * 2
                               + row.get("two_column_pages", 0) + min(row.get("images", 0), 10))
            rows.append(row)
    rows.sort(key=lambda r: -r["hardness"])
    _write(OUT / "hard-docs.json", rows)
    for r in rows:
        print(f"{r['hardness']:>4}  {r['file']}  " + ", ".join(
            f"{k}={v}" for k, v in r.items() if k not in ("file", "hardness", "type")))


def cmd_agreement(args) -> None:
    """Compare two annotations of the same report, layer by layer.

    Prints the pair of annotators — "human/human", "human/ai" or "ai/ai", deduced from
    each gold's `annotator` (starting with "ai:" means AI) — then the F1 of each layer
    annotated in both files, with the counts of the matches and of the items only in
    a or only in b. Exits with a message when no layer is annotated in both files."""
    def _read_annotation(path: Path) -> dict:
        try:
            return inhouse.read_gold(path, str(path))     # bounded, before any parse
        except (inhouse.GoldError, ValueError, RecursionError) as exc:
            sys.exit(f"cannot read annotation {path}: {exc}")
    a = _read_annotation(Path(args.a))
    b = _read_annotation(Path(args.b))
    result = inhouse.agreement(a, b)
    if not result:
        sys.exit("no layer annotated in both files")
    print(f"pair: {inhouse.agreement_pair(a, b)}  "
          f"(a: {inhouse.annotator_kind(a)}, b: {inhouse.annotator_kind(b)})")
    for layer, c in result.items():
        print(f"  {layer:<11} F1 {c['f1']:.3f}  (both {c['tp']}, only b {c['fp']}, only a {c['fn']})")


def cmd_inhouse_migrate_v2(args) -> None:
    """Migrate every v1 gold.json of the in-house set to format v2 (issue #933).

    Each v1 gold is archived FIRST — a byte-identical copy plus its sha256 under
    data/eval/inhouse/.archive/<horodatage>/ — then rewritten as v2 ("format": 2 and
    "assertion": "stated" where absent, nothing else touched), journalled in
    GOLDCHANGELOG.jsonl and refreshed in manifest.json.  Re-running on a v2 gold is
    a no-op."""
    root = Path(args.root) if args.root else inhouse.ROOT
    res = inhouse.migrate_v2(root)
    for doc_id in res["migrated"]:
        print(f"{doc_id}: migrated to format 2 (archived under {res['archive']})")
    for doc_id in res["already_v2"]:
        print(f"{doc_id}: already format 2 — no-op")
    if not res["migrated"] and not res["already_v2"]:
        print(f"no gold.json under {root}")
    else:
        print(f"{len(res['migrated'])} migrated, {len(res['already_v2'])} already v2; "
              f"journal: {root / inhouse.CHANGELOG_NAME}")


def cmd_inhouse_check(args) -> None:
    """Verify the in-house set: every gold.json (size <= MAX_GOLD_BYTES, valid JSON,
    format in {1,2}, in v2 an assertion on every relation, a provenance for every
    enrichment, no report quote on an enrichment, layers a subset of LAYERS),
    manifest.json's gold sha256 against the files, and GOLDCHANGELOG.jsonl
    (well-formed lines; the current sha256 of every gold appears in it).  Prints ok
    and exits 0 when there is no problem; otherwise lists the problems on stderr and
    exits non-zero."""
    root = Path(args.root) if args.root else inhouse.ROOT
    problems = inhouse.check(root)
    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        sys.exit(f"inhouse-check: {len(problems)} problem(s) under {root}")
    print("ok")


# ── verifier-bench (issue #960) ───────────────────────────────────────────────

def cmd_verifier_bench(args) -> None:
    """Banc de mesure des barrières anti-hallucination 3b / 3d / 3e (issue #960).

    MESURE SEULE : aucun pipeline/ modifié, aucun seuil changé, aucun changement
    de bundle.  À partir du gold in-house, construit les relations vraies plus des
    mutations fausses catégorisées (mauvais_sujet, mauvais_objet, mauvais_type,
    sens_inversé, niee_par_le_texte, co_mention_sans_lien), mesure ce que chaque
    barrière retient/rejette, et publie JSON + Markdown (--out, défaut
    docs/eval/verifier-bench-<date>.md ; le JSON va à côté).  --llm off (défaut,
    CI) : 3b mesurée, 3d/3e non mesurées et llm_fn jamais appelé ; --llm auto :
    3d/3e mesurées avec le vrai llm_fn injecté.  Publie aussi la re-baseline du
    F1 relations du code actuel sur le gold (dernier run in-house enregistré),
    avec les états "mesuré" / "non mesuré" explicites.  Quitte non-zéro avec un
    message explicite quand le gold est vide ou absent."""
    from evaluation import verifier_bench as vb

    root = inhouse.ROOT if args.gold == "inhouse" else None
    llm_fn = None
    if args.llm == "auto":
        from pipeline.stage3_llm import _call_llm
        llm_fn = _call_llm
    out = Path(args.out) if args.out else Path("docs/eval") / f"verifier-bench-{date.today().isoformat()}.md"
    try:
        report = vb.run_bench(gold_root=root, llm_mode=args.llm, limit=args.limit, out_path=out,
                              llm_fn=llm_fn, runs_root=OUT / "inhouse-runs")
    except vb.BenchError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    g = report["gold"]
    print(f"{report['run']}: {g['documents']} rapports, {g['items']} items "
          f"({g['relations_vraies']} vraies, {g['mutations']} mutations), "
          f"llm {report['llm']['mode']} ({report['llm']['appels']} appel(s))")
    for b in vb.BARRIERES:
        e = report["barrieres"][b]
        if e["state"] == vb.MESUREE:
            c = e["counts"]
            print(f"  {b}: P {c['precision']:.3f}  R {c['recall']:.3f}  F1 {c['f1']:.3f}  "
                  f"(tp {c['tp']}, fp {c['fp']}, fn {c['fn']})")
        else:
            print(f"  {b}: non mesurée (--llm {report['llm']['mode']})")
    rb = report["re_baseline"]
    if rb["state"] == vb.MESUREE:
        c = rb["relations"]
        print(f"  re-baseline relations (run {rb['run']}, {rb['documents']} rapports): "
              f"P {c['precision']:.3f}  R {c['recall']:.3f}  F1 {c['f1']:.3f}")
    else:
        print(f"  re-baseline: non mesuré — {rb['raison']}")
    print(f"  rapport -> {out} (+ .json)")


# ── entity-type-citation (issue #949) ─────────────────────────────────────

def cmd_entity_type_citation(args) -> None:
    """Banc de mesure de la passe 3t — type des entités nommées vérifié avec
    une citation (issue #949).  MESURE SEULE : aucun pipeline/ modifié.  À
    partir du gold in-house (couche entities), construit les types vrais plus
    des mutations fausses (mauvais_type, nom_hors_texte), mesure ce que la
    passe retient / retype / retient pour revue, avec le coût (appels, jetons,
    secondes, réponses coupées) et le critère d'adoption fixé avant la mesure.
    --llm off (défaut, CI) : TEMOIN NEUTRE, passe désactivée, llm_fn jamais
    appelé ; --llm auto : passe mesurée avec le vrai llm_fn injecté (LLM_SEED
    fixée = même graine).  Publie JSON + Markdown (--out, défaut
    docs/eval/entity-type-citation-<date>.md).  Quitte non-zéro avec un message
    explicite quand le gold est vide ou absent."""
    from evaluation import entity_type_citation as etc

    if args.seed is not None:
        os.environ["LLM_SEED"] = str(args.seed)
    root = inhouse.ROOT if args.gold == "inhouse" else None
    llm_fn = None
    if args.llm == "auto":
        from pipeline.stage3_llm import _entity_type_call
        llm_fn = _entity_type_call
    out = (Path(args.out) if args.out
           else Path("docs/eval") / f"entity-type-citation-{date.today().isoformat()}.md")
    try:
        report = etc.run_bench(gold_root=root, llm_mode=args.llm, limit=args.limit, out_path=out,
                               llm_fn=llm_fn, quotes_path=args.quotes)
    except etc.BenchError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    g = report["gold"]
    gl = report["global"]
    c = report["cout"]
    print(f"{report['run']}: {g['documents']} rapports, {g['items']} candidats "
          f"({g['type_vrai']} vrais, {g['faux']} faux), llm {report['llm']['mode']} "
          f"({c['appels']} appel(s), {c['secondes']} s)")
    print(f"  correctes retenues {gl['correctes_retenues']}, perdues {gl['correctes_perdues']}, "
          f"retypées {gl['correctes_retypees']} ; fausses retenues {gl['fausses_retenues']}, "
          f"écartées {gl['fausses_ecartees']} ; retenues pour revue {gl['retenues_pour_revue']}")
    print(f"  coût: {c['appels']} appels ({c['appels_par_candidat']}/candidat), "
          f"{c['jetons_prompt']}+{c['jetons_sortie']} jetons, {c['reponses_coupees']} coupées, "
          f"{c['exempt']} exemptés")
    print(f"  critère (fixé avant la mesure) : {report['critere_adoption']}")
    print(f"  rapport -> {out} (+ .json)")


def _two_columns(page) -> bool:
    """Most text lines start in two distinct horizontal bands."""
    words = page.extract_words()
    if len(words) < 80:
        return False
    mid = float(page.width) / 2
    left = sum(1 for w in words if float(w["x1"]) < mid - 10)
    right = sum(1 for w in words if float(w["x0"]) > mid + 10)
    return min(left, right) > 0.3 * len(words)


def _attack_release_option(p, default: str) -> None:
    p.add_argument("--attack-release", help="ATT&CK release the gold ids are mapped with, e.g. 20.0 "
                   f"(default: {default})")


def main() -> None:
    # Before the first ATT&CK file is read: ATTACK_RELEASE may be set in .env,
    # and a variable already set in the environment still wins (as in main.py).
    load_dotenv(_ROOT / ".env")
    ap = argparse.ArgumentParser(prog="python -m evaluation", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("prepare")
    p.add_argument("--corpus", action="append", help="extra folder of .txt reports to check for copies")
    p.add_argument("--threshold", type=float, default=0.5)
    _attack_release_option(p, "the default track; another one is written to attack-mapping-<release>.json")
    p.set_defaults(fn=cmd_prepare)

    p = sub.add_parser("run")
    p.add_argument("--split", choices=annoctr.SPLITS, default="dev")
    p.add_argument("--name", required=True, help="run name, e.g. baseline-dev")
    p.add_argument("--disable", help="extra stage ids to turn off, e.g. 2d,2e")
    p.add_argument("--allow-degraded", action="store_true", help="score even if the LLM cannot run")
    p.add_argument("--limit", type=int)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("score")
    p.add_argument("--name", required=True)
    _attack_release_option(p, "the run's; another one is written to score-attack-<release>.json")
    p.set_defaults(fn=cmd_score)

    p = sub.add_parser("ttp-errors")
    p.add_argument("--name", required=True)
    _attack_release_option(p, "the run's; another one is written to ttp-errors-attack-<release>.json")
    p.set_defaults(fn=cmd_ttp_errors)

    p = sub.add_parser("funnel")
    p.add_argument("--name", help="run under data/eval/runs/<name> (its split's AnnoCTR gold)")
    p.add_argument("--inhouse", metavar="NAME", help="run under data/eval/inhouse-runs/<name> (the in-house gold)")
    _attack_release_option(p, "the run's; another one is written to funnel-attack-<release>.json")
    p.add_argument("--markdown", help="also write the tables to this Markdown file (e.g. docs/eval/funnel-<run>.md)")
    p.set_defaults(fn=cmd_funnel)

    p = sub.add_parser("funnel-compare")
    p.add_argument("--a", required=True, help="funnel.json path, or a run name with one under data/eval/")
    p.add_argument("--b", required=True, help="the candidate run's funnel.json or name")
    p.set_defaults(fn=cmd_funnel_compare)

    p = sub.add_parser("compare")
    p.add_argument("--a", required=True, help="reference run")
    p.add_argument("--b", required=True, help="candidate run")
    p.add_argument("--task", default="ttp", help="ttp, or an entity type (malware, threat_actor, ...)")
    p.add_argument("--resamples", type=int, default=2000)
    _attack_release_option(p, "the release both runs ran on; required when they differ")
    p.set_defaults(fn=cmd_compare)

    p = sub.add_parser("attack-diff")
    p.add_argument("--old", required=True, help="release of data/attack-stix/v<old>/, e.g. 19.2")
    p.add_argument("--new", required=True, help="release of data/attack-stix/v<new>/, e.g. 20.0")
    p.set_defaults(fn=cmd_attack_diff)

    p = sub.add_parser("release-effect")
    p.add_argument("--a", required=True, help="reference run")
    p.add_argument("--b", required=True, help="candidate run")
    p.add_argument("--old", help="the older release (data/attack-stix/v<old>/); default: the one --a ran on, "
                   "required when both runs ran on the same")
    p.add_argument("--new", help="the newer release (data/attack-stix/v<new>/); default: the one --b ran on, "
                   "required when both runs ran on the same")
    _attack_release_option(p, "the release both runs ran on; required when they differ")
    p.set_defaults(fn=cmd_release_effect)

    p = sub.add_parser("retrieval")
    p.add_argument("--split", choices=annoctr.SPLITS, default="dev")
    p.add_argument("--k", default="1,5,10,20,25")
    p.add_argument("--corpus", default="short",
                   help="comma list of short, description, procedure, both (ADR-0072)")
    p.add_argument("--method", default="dense", help="comma list of dense, bm25, minrank, rrf")
    p.add_argument("--gate", default="on", help="keyword gate: on, off or on,off")
    p.add_argument("--corpus-dir", help="a corpus built with --retrieval-out (default pipeline/data)")
    p.add_argument("--keep-cited", action="store_true",
                   help="keep the procedures MITRE wrote from AnnoCTR reports")
    p.add_argument("--chunk", help="also measure per-chunk candidate lists, "
                   "comma list of k_per_passage:cap, e.g. 5:25,10:25")
    p.add_argument("--name", help="suffix of the output file")
    p.add_argument("--limit", type=int)
    _attack_release_option(p, "the release ATTACK_RELEASE selects")
    p.set_defaults(fn=cmd_retrieval)

    p = sub.add_parser("support-sample")
    p.add_argument("--name", required=True)
    p.add_argument("--n", type=int, default=50)
    p.set_defaults(fn=cmd_support_sample)

    p = sub.add_parser("preannotate")
    p.add_argument("file")
    p.add_argument("--doc-id", required=True)
    p.set_defaults(fn=cmd_preannotate)

    p = sub.add_parser("inhouse-run")
    p.add_argument("--name", required=True)
    p.add_argument("--disable")
    p.set_defaults(fn=cmd_inhouse_run)

    p = sub.add_parser("inhouse-score")
    p.add_argument("--name", required=True)
    p.add_argument("--from", dest="source", choices=("run", "bundle"), default="run",
                   help="score the runner's predictions (default) or the bundle the run wrote")
    p.set_defaults(fn=cmd_inhouse_score)

    p = sub.add_parser("inhouse-negatives")
    p.add_argument("name", help="run under data/eval/inhouse-runs/<name> (its bundles are replayed)")
    p.set_defaults(fn=cmd_inhouse_negatives)

    p = sub.add_parser("inhouse-compare")
    p.add_argument("a", help="score.json or score-bundle.json of the reference run")
    p.add_argument("b", help="the same of the candidate run")
    p.add_argument("--allow-gold-change", action="store_true",
                   help="compare even when the gold changed between the two reports; publishes "
                        "gold_changed, documents_added/removed/unchanged, the per-doc gold "
                        "sha256 and guide_version of both sides, layer_counts_a/b and their delta")
    p.set_defaults(fn=cmd_inhouse_compare)

    p = sub.add_parser("agreement")
    p.add_argument("a")
    p.add_argument("b")
    p.set_defaults(fn=cmd_agreement)

    p = sub.add_parser("inhouse-migrate-v2")
    p.add_argument("--root", help="in-house set to migrate (default: data/eval/inhouse)")
    p.set_defaults(fn=cmd_inhouse_migrate_v2)

    p = sub.add_parser("inhouse-check")
    p.add_argument("--root", help="in-house set to verify (default: data/eval/inhouse)")
    p.set_defaults(fn=cmd_inhouse_check)

    p = sub.add_parser("hard-docs")
    p.add_argument("folders", nargs="+")
    p.set_defaults(fn=cmd_hard_docs)

    p = sub.add_parser("verifier-bench")
    p.add_argument("--llm", choices=("off", "auto"), default="off",
                   help="off (default, CI): 3d/3e non mesurées, llm_fn jamais appelé ; "
                        "auto: 3d/3e mesurées avec le vrai llm_fn injecté")
    p.add_argument("--gold", choices=("inhouse",), default="inhouse")
    p.add_argument("--limit", type=int, help="nombre de rapports du gold à mesurer")
    p.add_argument("--out", help="rapport Markdown (défaut docs/eval/verifier-bench-<date>.md) ; "
                   "le JSON est écrit à côté ; composants [a-z0-9-._], pas de traversal")
    p.set_defaults(fn=cmd_verifier_bench)

    p = sub.add_parser("entity-type-citation")
    p.add_argument("--llm", choices=("off", "auto"), default="off",
                   help="off (default, CI): témoin neutre, passe 3t désactivée, llm_fn jamais appelé ; "
                        "auto: passe mesurée avec le vrai llm_fn injecté")
    p.add_argument("--gold", choices=("inhouse",), default="inhouse")
    p.add_argument("--limit", type=int, help="nombre de rapports du gold à mesurer")
    p.add_argument("--seed", type=int, help="LLM_SEED fixée pour la mesure (même graine, les deux bras)")
    p.add_argument("--out", help="rapport Markdown (défaut docs/eval/entity-type-citation-<date>.md) ; "
                   "le JSON est écrit à côté ; composants [a-z0-9-._], pas de traversal")
    p.add_argument("--quotes", help="JSON local (jamais publié) avec la citation de chaque verdict, à relire")
    p.set_defaults(fn=cmd_entity_type_citation)

    p = sub.add_parser("review-effort")
    p.add_argument("--db", help="postgresql:// URL of the job store (default: DATABASE_URL)")
    p.add_argument("--gold", help="in-house gold root for the after-review P/R "
                   "(default data/eval/inhouse when it exists)")
    p.add_argument("--pause-threshold", type=float, default=review_effort.DEFAULT_PAUSE_THRESHOLD,
                   help="seconds between two decisions counted as a pause (default 300)")
    p.add_argument("--job", help="only this job id")
    p.add_argument("--bundle", help="score this exported bundle instead of reading a store (needs --doc)")
    p.add_argument("--doc", help="with --bundle: the annotated report it was made from")
    p.add_argument("--json", dest="json_path", help="also write the report as JSON to this path")
    p.add_argument("--markdown", help="also write the tables as Markdown to this path")
    p.set_defaults(fn=review_effort.cmd)

    p = sub.add_parser("calibration")
    p.add_argument("--name", help="run under data/eval/runs/<name> (its split's AnnoCTR gold)")
    p.add_argument("--inhouse", metavar="NAME",
                   help="run under data/eval/inhouse-runs/<name> (bundles + in-house gold)")
    p.add_argument("--json", dest="json_path", help="JSON report path (default data/eval/calibration-<run>.json)")
    p.add_argument("--markdown", help="also write the report to this Markdown file (e.g. docs/eval/...)")
    p.set_defaults(fn=eval_calibration.cmd)

    args = ap.parse_args()
    try:
        args.fn(args)
    except inhouse.GoldError as exc:
        # the message already names the doc_id, the relation index and the reason
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
