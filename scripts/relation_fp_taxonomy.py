"""Taxonomy of the relation false positives of an in-house bundle run, and analysis of its false negatives.

Reads ONE run folder — the same inputs `scripts/relation_fp_breakdown.py` reads
(`run.json`, `docs/<doc>.json`, `bundles/<doc>.json`, `score-bundle.json`) — and
reuses that script's bounded readers (`_read_json_bounded`, `_read_score_report`)
and its whole analysis (`analyse`): the scorer cross-check against
`score-bundle.json` included.  On top of its rows this script classifies every
false positive (a found relation absent from the gold stated relations) into
exactly one PRINCIPAL cause, and lists every false negative (a gold stated
relation not found) with its gold attributes.

Outputs (with `--out-dir <dir>`: the three files `fp-taxonomy.json`,
`fn-analysis.json`, `summary.json`; without it: one JSON document on stdout
with the three keys `fp_taxonomy`, `fn_analysis`, `summary`):

- fp-taxonomy.json — one entry per false positive: `doc_id`, `triple`, the
  attributes read from the run (producing method `why`, `inference_rule`,
  `confidence` bucket, evidence, `gold_link`, ...), the `primary_class`, the
  `classification_kind`, a `justification`, optional `secondary_causes`, and
  the `rule` that fired.  Entries classified `gold_gap` are also listed in
  `gold_gap_candidates`.
- fn-analysis.json — one entry per false negative: `doc_id`, `triple`, the
  matching gold relations with their gold attributes (`quote`, `assertion`,
  `provenance`), and whether the gold holds the same pair under another type or
  the reversed pair.
- summary.json — counts per class, per classification kind, per auto rule.

The 15 classes (exactly these, a principal cause is unique per FP):
co_mention, coreference_error, entity_typing_error, entity_resolution_error,
wrong_predicate, wrong_direction, temporal_error, negation_error,
speculation_error, attribution_error, context_confusion,
unsupported_inference, external_enrichment, gold_gap, unclassified.

`classification_kind` is one of:
- "auto" — a deterministic rule on the attributes the run already records fired
  (the ordered rules are in AUTO_RULES below; first match wins, each rule's
  justification names it);
- "hypothesis" — no rule fired: the entry is `unclassified` with an automatic
  non-empty justification listing the rules tried; a human validates it;
- "human_validated" — read from the optional `--annotations` file, applied on
  top of the automatic classification.  An annotation names a FP by `fp_id`
  ("<doc>|<source>|<type>|<target>", normalised names) or by
  `document` + `triple`, and carries `class` (required, one of the 15),
  `justification` (required when the class is `unclassified`), optional
  `secondary_causes` and `classification_kind` (default "human_validated").
  Annotations only reclassify; they never modify the gold.

`gold_gap` — a predicted relation that may be valid but absent from the gold —
is NEVER assigned automatically from the predictions; it can only come from a
human annotation.  The candidates are listed separately
(`gold_gap_candidates`) for an independent, versioned arbitration procedure:
a human arbitrator reads the FP against the report text, decides, and the
decision is journalled as an entry in `GOLDCHANGELOG.jsonl` of the gold root
(the `evaluation.inhouse.log_change` path every gold-writing command uses,
with the before/after sha256).  This script never writes, rewrites or
"corrects" the gold: a test asserts the gold files are byte-identical after a
run that marks `gold_gap` candidates.

Failure modes — each is a named exit (message on stderr, exit status non-zero),
never a traceback: the run folder is unreadable or incomplete (missing
`run.json`, no `docs/` directory, unreadable `score-bundle.json`, a file beyond
MAX_SCORE_BYTES, a JSON too deep to parse, a breakdown that disagrees with
`score-bundle.json`); an annotation targets no FP of the run, or carries an
unknown class; a FP ends up with no classification; an `unclassified` entry has
an empty justification.  A run that predicted 0 relations is NOT a failure:
the script prints "0 résultat" (distinct from the failure messages), writes
empty taxonomies and exits 0.

Usage:
    python scripts/relation_fp_taxonomy.py --run-dir <run folder>
        [--gold-dir <inhouse folder>] [--annotations <path.json>] [--out-dir <dir>]

Exit status: 0 when the taxonomy was written (including the "0 résultat" case);
1 when the run cannot be read or classified as required above.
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

from evaluation import inhouse, metrics  # noqa: E402
from scripts import relation_fp_breakdown as rfp  # noqa: E402

CLASSES: tuple[str, ...] = (
    "co_mention", "coreference_error", "entity_typing_error", "entity_resolution_error",
    "wrong_predicate", "wrong_direction", "temporal_error", "negation_error",
    "speculation_error", "attribution_error", "context_confusion", "unsupported_inference",
    "external_enrichment", "gold_gap", "unclassified",
)
CLASSIFICATION_KINDS: tuple[str, ...] = ("auto", "hypothesis", "human_validated")

# Deterministic cues on the quoted evidence text.  Word-bounded, case-insensitive;
# they only ever propose a class, a human validates through --annotations.
NEGATION_CUES = re.compile(
    r"\b(not|no|never|without|neither|nor|cannot|can't|won't|isn't|aren't|wasn't|weren't|"
    r"don't|doesn't|didn't|hasn't|haven't|hadn't|hardly|barely|scarcely)\b", re.IGNORECASE)
SPECULATION_CUES = re.compile(
    r"\b(may|might|could|possibly|probably|likely|unlikely|suggest(?:s|ed|ing)?|appear(?:s|ed)?|"
    r"seem(?:s|ed)?|reportedly|allegedly|alleged|suspected|hypothesi[sz]e|assum(?:e|ed|ing)|"
    r"presumably|consistent with)\b", re.IGNORECASE)
TEMPORAL_CUES = re.compile(
    r"\b(before|after|during|since|until|till|previously|prior|earlier|later|subsequent(?:ly)?|"
    r"afterwards|no longer|anymore|by the time|at the time|since then)\b", re.IGNORECASE)
ATTRIBUTION_CUES = re.compile(
    r"\b(attribut\w*|according to|reported by|claimed by|blamed on)\b", re.IGNORECASE)
CONTEXT_CUES = re.compile(
    r"\b(elsewhere|another report|other report|in a separate|different report|see (?:also|section)|"
    r"as mentioned (?:earlier|above)|previously mentioned|in the (?:introduction|conclusion|appendix))\b",
    re.IGNORECASE)


def _norm_name(v: str) -> str:
    """One name the way `evaluation.metrics` normalises it, for text checks."""
    return " ".join(v.lower().split())


def _stix_type(t: str) -> str:
    """A bundle object type next to a gold entity type: STIX uses '-', the gold '_'."""
    return t.replace("_", "-").replace("intrusion-set", "threat-actor")


def _endpoint_type_mismatch(row: dict, gold_entity_types: dict[str, str]) -> bool:
    """An endpoint resolved to a gold entity whose gold type differs from the
    bundle object's type (e.g. a tool exported as a malware).  IoC endpoints
    (bundle type `indicator`) are not compared: the gold types them per value
    (ipv4, domain, ...), not as `indicator`."""
    for end, otype in (("source", row["source_type"]), ("target", row["target_type"])):
        gold_type = gold_entity_types.get(row[end])
        if gold_type is None or otype == "indicator":
            continue
        if _stix_type(gold_type) != _stix_type(str(otype)):
            return True
    return False


def _text_cues(row: dict) -> list[str]:
    """The cue classes present in the quoted evidence, in the fixed order the
    rules apply them.  Empty when the relationship carries no evidence text."""
    if not row["has_evidence_text"]:
        return []
    text = str(row.get("evidence_text") or "")
    cues: list[str] = []
    for cls, rx in (("negation_error", NEGATION_CUES), ("speculation_error", SPECULATION_CUES),
                    ("temporal_error", TEMPORAL_CUES), ("attribution_error", ATTRIBUTION_CUES),
                    ("context_confusion", CONTEXT_CUES)):
        if rx.search(text):
            cues.append(cls)
    return cues


# The deterministic rules, in precedence order: the first that fires assigns the
# principal class.  Each entry is (rule name, class, predicate, justification).
def _rules() -> list[tuple[str, str, Any, str]]:
    return [
        ("reversed-pair-in-gold", "wrong_direction",
         lambda row, ctx: row["gold_link"] == "reversed pair in gold",
         "gold_link: the reversed pair exists in the gold — the direction was flipped"),
        ("same-pair-other-type", "wrong_predicate",
         lambda row, ctx: row["gold_link"] == "same pair, other type",
         "gold_link: the same pair exists in the gold under another type — the predicate is wrong"),
        ("attack-reference-rule", "external_enrichment",
         lambda row, ctx: row["inference_rule"] == "attack-reference",
         "inference_rule attack-reference: the link comes from the ATT&CK reference, not the report"),
        ("external-reference-label", "external_enrichment",
         lambda row, ctx: row["evidence_label"] == "external-reference",
         "evidence_label external-reference: the link is labelled as coming from an external reference"),
        ("mitre-why", "external_enrichment",
         lambda row, ctx: row["why"] == "MITRE ATT&CK reference",
         "why: MITRE ATT&CK records this link — enrichment outside the report"),
        ("detection-rule-title-why", "external_enrichment",
         lambda row, ctx: row["why"] == "detection rule title",
         "why: a detection rule title names the pair — enrichment outside the report"),
        ("transitive-rule", "unsupported_inference",
         lambda row, ctx: row["inference_rule"] == "transitive",
         "inference_rule transitive: composed from two links, no single stated sentence"),
        ("transitive-why", "unsupported_inference",
         lambda row, ctx: row["why"] == "transitive composition",
         "why: transitive composition of two links of the bundle"),
        ("actor-x-target-why", "co_mention",
         lambda row, ctx: row["why"] == "every threat actor x every target",
         "why: the cartesian 'every threat actor x every target' rule — co-mention, not a stated link"),
        ("rel-review-row", "context_confusion",
         lambda row, ctx: row["stage3"] == "rel_review row (quote not found)",
         "stage3: verification held the row back in rel_review (quote not found) — the context did not support it"),
        ("negation-cue", "negation_error",
         lambda row, ctx: "negation_error" in _text_cues(row),
         "the quoted evidence carries a negation cue — the sentence denies the link"),
        ("speculation-cue", "speculation_error",
         lambda row, ctx: "speculation_error" in _text_cues(row),
         "the quoted evidence carries a hedging cue — the sentence speculates"),
        ("temporal-cue", "temporal_error",
         lambda row, ctx: "temporal_error" in _text_cues(row),
         "the quoted evidence carries a temporal cue — the link is placed in another time"),
        ("attribution-cue", "attribution_error",
         lambda row, ctx: "attribution_error" in _text_cues(row),
         "the quoted evidence is an attribution ('according to', 'reported by') — another source's claim"),
        ("context-cue", "context_confusion",
         lambda row, ctx: "context_confusion" in _text_cues(row),
         "the quoted evidence points elsewhere in the report — the context was confused"),
        ("no-evidence-text", "unsupported_inference",
         lambda row, ctx: not row["has_evidence_text"],
         "has_evidence_text false and no structural rule fired — the link has no quoted support"),
        ("quote-mentions-neither-endpoint", "coreference_error",
         lambda row, ctx: row["has_evidence_text"]
         and _norm_name(row["source"]) not in _norm_name(row.get("evidence_text") or "")
         and _norm_name(row["target"]) not in _norm_name(row.get("evidence_text") or ""),
         "the quoted evidence names neither endpoint — an anaphor was resolved to the wrong antecedent"),
        ("generic-related-to", "co_mention",
         lambda row, ctx: row["relationship_type"] == "related-to"
         and row["gold_link"] == "no gold link between these names",
         "a generic related-to between two names the gold does not link — co-mention"),
        ("endpoint-type-mismatch", "entity_typing_error",
         lambda row, ctx: _endpoint_type_mismatch(row, ctx["gold_entity_types"]),
         "an endpoint resolved to a gold entity typed differently in the bundle — the entity was mistyped"),
        ("unresolved-endpoint", "entity_resolution_error",
         lambda row, ctx: row["source_resolved"] != "gold name" or row["target_resolved"] != "gold name",
         "an endpoint never resolved to a gold name — wrong or spurious entity resolution"),
    ]


AUTO_RULES = _rules()


def _fp_id(doc: str, key: tuple[str, str, str]) -> str:
    return f"{doc}|{key[0]}|{key[1]}|{key[2]}"


def _secondary_causes(row: dict, ctx: dict, primary: str) -> list[str]:
    """Deterministic secondary causes: the other signals the attributes carry."""
    causes: set[str] = set(_text_cues(row))
    if not row["has_evidence_text"]:
        causes.add("unsupported_inference")
    if row["source_resolved"] != "gold name" or row["target_resolved"] != "gold name":
        causes.add("entity_resolution_error")
    if _endpoint_type_mismatch(row, ctx["gold_entity_types"]):
        causes.add("entity_typing_error")
    causes.discard(primary)
    return sorted(causes)


def classify_auto(row: dict, ctx: dict) -> dict[str, Any]:
    """One deterministic rule assigns the principal class; the fallback is
    `unclassified` / "hypothesis" with an automatic non-empty justification."""
    for name, cls, pred, why in AUTO_RULES:
        if pred(row, ctx):
            return {"primary_class": cls, "classification_kind": "auto", "rule": name,
                    "justification": f"auto rule '{name}': {why}",
                    "secondary_causes": _secondary_causes(row, ctx, cls)}
    tried = ", ".join(name for name, _, _, _ in AUTO_RULES)
    return {"primary_class": "unclassified", "classification_kind": "hypothesis", "rule": None,
            "justification": f"no auto rule fired (tried, in order: {tried}); "
                             "needs human validation via --annotations",
            "secondary_causes": _secondary_causes(row, ctx, "unclassified")}


def _require_classified(entry: dict[str, Any]) -> None:
    """The guard: every FP must carry a classification, and `unclassified`
    must carry a non-empty justification.  A violation is a named exit."""
    cls = entry.get("primary_class")
    if cls not in CLASSES:
        raise SystemExit(f"FP {entry['fp_id']} has no classification (primary_class={cls!r})")
    if cls == "unclassified" and not str(entry.get("justification") or "").strip():
        raise SystemExit(f"FP {entry['fp_id']} is unclassified without a justification")


def load_annotations(path: Path) -> dict[str, dict[str, Any]]:
    """The optional human annotations file, read bounded like every run file.
    Keyed by fp_id; each value carries at least a valid `class`."""
    data = rfp._read_json_bounded(path, "annotations")
    raw = data.get("annotations") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        raise SystemExit(f"annotations {path}: expected a list (or an object with an 'annotations' list)")
    out: dict[str, dict[str, Any]] = {}
    for i, ann in enumerate(raw):
        if not isinstance(ann, dict):
            raise SystemExit(f"annotations {path}: entry {i} is not an object")
        if "fp_id" in ann:
            fp_id = str(ann["fp_id"])
        elif "document" in ann and "triple" in ann:
            doc = str(ann["document"])
            triple = ann["triple"]
            if not isinstance(triple, list) or len(triple) != 3:
                raise SystemExit(f"annotations {path}: entry {i} triple must be [source, type, target]")
            key = metrics.norm_triple((str(triple[0]), str(triple[1]), str(triple[2])))
            fp_id = _fp_id(doc, key)
        else:
            raise SystemExit(f"annotations {path}: entry {i} needs an fp_id or document+triple")
        cls = ann.get("class")
        if cls not in CLASSES:
            raise SystemExit(f"annotations {path}: entry {i} ({fp_id}) has no valid class "
                             f"({cls!r}); expected one of: {', '.join(CLASSES)}")
        kind = ann.get("classification_kind", "human_validated")
        if kind not in CLASSIFICATION_KINDS:
            raise SystemExit(f"annotations {path}: entry {i} ({fp_id}) has classification_kind {kind!r}; "
                             f"expected one of: {', '.join(CLASSIFICATION_KINDS)}")
        if cls == "unclassified" and not str(ann.get("justification") or "").strip():
            raise SystemExit(f"annotations {path}: entry {i} ({fp_id}) is unclassified without a justification")
        secondary = ann.get("secondary_causes", [])
        if not isinstance(secondary, list) or not all(isinstance(s, str) for s in secondary):
            raise SystemExit(f"annotations {path}: entry {i} ({fp_id}) secondary_causes must be a list of strings")
        out[fp_id] = {"class": cls, "classification_kind": kind,
                      "justification": ann.get("justification"), "secondary_causes": secondary}
    return out


def _gold_context(gold_dir: Path) -> tuple[dict[str, Any], dict[str, dict]]:
    """The gold, loaded once like the breakdown does, with per-document entity
    types for the typing rule."""
    golds = {d.doc_id: d for d in inhouse.load(gold_dir)}
    entity_types = {doc: {e["value"]: e["type"] for e in d.gold.get("entities", [])}
                    for doc, d in golds.items()}
    return golds, entity_types


def _fn_analysis(result: dict, golds: dict[str, Any]) -> list[dict[str, Any]]:
    """Every gold stated relation not found, with its gold attributes (quote,
    assertion, provenance) and its pair links inside the gold."""
    out: list[dict[str, Any]] = []
    for row in result["false_negative_rows"]:
        doc = row["document"]
        d = golds.get(doc)
        if d is None:
            continue
        g = d.gold
        names = rfp.gold_names(g)
        types = rfp.gold_end_types(g)
        key = metrics.norm_triple((row["source"], row["type"], row["target"]))
        stated = [r for r in g.get("relations", []) if r.get("assertion", "stated") != "enrichment"]
        gold_rels = []
        for r in stated:
            if metrics.norm_triple((rfp.gold_end(names, r["source"]), r["type"],
                                    rfp.gold_end(names, r["target"]))) == key:
                gold_rels.append({"source": r["source"], "type": r["type"], "target": r["target"],
                                  "quote": r.get("quote", ""), "assertion": r.get("assertion", "stated"),
                                  **({"provenance": r["provenance"]} if r.get("provenance") else {})})
        gold_pairs = {rfp._pair(rfp.gold_end(names, r["source"]), rfp.gold_end(names, r["target"]))
                      for r in stated}
        src, tgt = rfp.gold_end(names, row["source"]), rfp.gold_end(names, row["target"])
        out.append({
            "doc_id": doc,
            "triple": [src, row["type"], tgt],
            "gold_relations": gold_rels,
            "pair_in_gold_other_type": rfp._pair(src, tgt) in gold_pairs,
            "reversed_pair_in_gold": rfp._pair(tgt, src) in gold_pairs,
            "endpoint_gold_types": {"source": types.get(src, "unknown"), "target": types.get(tgt, "unknown")},
        })
    return out


def analyse_run(run_dir: Path, gold_dir: Path, annotations: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """The taxonomy, the FN analysis and the summary of one run folder.  The
    bounded reading and the scorer cross-check are `relation_fp_breakdown.analyse`'s."""
    result = rfp.analyse(run_dir, gold_dir)
    golds, entity_types = _gold_context(gold_dir)
    annotations = annotations or {}

    fp_taxonomy: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in result["false_positives"]:
        doc = row["document"]
        key = tuple(row["key"])
        fp_id = _fp_id(doc, key)
        if fp_id in seen_ids:
            raise SystemExit(f"{doc}: two false positives share the id {fp_id}")
        seen_ids.add(fp_id)
        ctx = {"gold_entity_types": entity_types.get(doc, {})}
        entry = {"fp_id": fp_id, "doc_id": doc, "triple": [row["source"], row["type"], row["target"]],
                 "attributes": row, **classify_auto(row, ctx)}
        if fp_id in annotations:
            ann = annotations[fp_id]
            entry.update({"primary_class": ann["class"], "classification_kind": ann["classification_kind"],
                          "rule": "annotation",
                          "justification": ann["justification"] if ann["justification"] is not None
                          else f"human annotation: {ann['class']}",
                          "secondary_causes": list(ann["secondary_causes"])})
        _require_classified(entry)
        fp_taxonomy.append(entry)

    unmatched = sorted(set(annotations) - seen_ids)
    if unmatched:
        raise SystemExit(f"annotations target no false positive of this run: {unmatched}")

    fn_rows = _fn_analysis(result, golds)

    by_class = dict(Counter(e["primary_class"] for e in fp_taxonomy).most_common())
    by_kind = dict(Counter(e["classification_kind"] for e in fp_taxonomy).most_common())
    by_rule = dict(Counter(e["rule"] or "fallback" for e in fp_taxonomy).most_common())
    summary = {
        "run_dir": str(run_dir.resolve()),
        "gold_dir": str(gold_dir),
        "zero_result": result["totals"]["found"] == 0,
        "totals": result["totals"],
        "scorer_check": result["scorer_check"],
        "fp_total": len(fp_taxonomy),
        "fn_total": len(fn_rows),
        "by_class": {c: by_class.get(c, 0) for c in CLASSES},
        "by_classification_kind": by_kind,
        "by_rule": by_rule,
        "gold_gap_candidates": sum(1 for e in fp_taxonomy if e["primary_class"] == "gold_gap"),
        "unclassified": by_class.get("unclassified", 0),
    }
    taxonomy = {
        "run_dir": str(run_dir.resolve()),
        "gold_dir": str(gold_dir),
        "classes": list(CLASSES),
        "classification_kinds": list(CLASSIFICATION_KINDS),
        "auto_rules": [{"name": name, "class": cls, "justification": why} for name, cls, _, why in AUTO_RULES],
        "gold_gap_procedure": "human arbitrator decides against the report text; the decision is journalled in "
                              "GOLDCHANGELOG.jsonl of the gold root (evaluation.inhouse.log_change); never "
                              "assigned automatically from predictions; this script never modifies the gold",
        "fp_taxonomy": fp_taxonomy,
        "gold_gap_candidates": [e for e in fp_taxonomy if e["primary_class"] == "gold_gap"],
    }
    fn_doc = {"run_dir": str(run_dir.resolve()), "gold_dir": str(gold_dir), "fn_total": len(fn_rows),
              "fn_analysis": fn_rows}
    return {"fp_taxonomy": taxonomy, "fn_analysis": fn_doc, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Taxonomy of the relation false positives of an in-house bundle run, "
                    "and analysis of its false negatives.")
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--gold-dir", type=Path, default=inhouse.ROOT)
    ap.add_argument("--annotations", type=Path, help="optional human annotations JSON, applied on top "
                                                     "of the automatic classification; never modifies the gold")
    ap.add_argument("--out-dir", type=Path, help="write fp-taxonomy.json, fn-analysis.json and summary.json "
                                                 "there; without it one JSON document goes to stdout")
    args = ap.parse_args(argv)

    run_dir = args.run_dir
    if not (run_dir / "run.json").is_file():
        print(f"relation taxonomy failed: no run.json in {run_dir}: the run folder is unreadable or incomplete",
              file=sys.stderr)
        return 1
    if not (run_dir / "docs").is_dir():
        print(f"relation taxonomy failed: no docs/ directory in {run_dir}: the run folder is incomplete",
              file=sys.stderr)
        return 1
    try:
        annotations = load_annotations(args.annotations) if args.annotations else {}
        result = analyse_run(run_dir, args.gold_dir, annotations)
    except SystemExit as exc:
        message = exc.code if isinstance(exc.code, str) else f"exit {exc.code}"
        print(f"relation taxonomy failed: {message}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as exc:
        print(f"relation taxonomy failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if result["summary"]["zero_result"]:
        print(f"0 résultat: {run_dir} predicted 0 relations (not a failure); "
              "the taxonomy is empty and the false negatives are listed", file=sys.stderr)

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "fp-taxonomy.json").write_text(
            json.dumps(result["fp_taxonomy"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (args.out_dir / "fn-analysis.json").write_text(
            json.dumps(result["fn_analysis"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (args.out_dir / "summary.json").write_text(
            json.dumps(result["summary"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")

    if not result["summary"]["scorer_check"]["ok"]:
        for p in result["summary"]["scorer_check"]["problems"]:
            print(f"MISMATCH with score-bundle.json: {p}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
