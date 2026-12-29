"""The in-house set: our own reports, annotated for what AnnoCTR lacks.

AnnoCTR scores reading a clean text.  This set scores the application on the
ORIGINAL file (PDF, DOCX, HTML), so ingestion losses count: IoCs in tables,
scanned pages, figures.  It also carries what AnnoCTR does not annotate — IoCs
and relationships — and negative cases: behaviours a report denies, defensive
recommendations, generic examples (docs/eval/annotation-guide.md).

Layout, one folder per report under data/eval/inhouse/:

    <doc_id>/source.pdf     the file as received (any supported extension)
    <doc_id>/gold.json      the annotation (format below)

gold.json:
    {"doc_id", "source_file", "annotator", "annotated_at", "guide_version",
     "status": "gold" | "pre-annotation",
     "layers": ["iocs", "entities", "techniques", "relations"],   # annotated exhaustively
     "iocs":       [{"type": "sha256", "value": "..."}],
     "observables": [{"type": "file", "value": "rundll32.exe", "quote": "...",
                      "why": "legitimate" | "no-ioc-type"}],
     "entities":   [{"type": "malware", "value": "SUNBURST", "aliases": ["Solorigate"]}],
     "techniques": [{"id": "T1566.001", "kind": "explicit" | "implicit", "quote": "..."}],
     "relations":  [{"source": "APT29", "type": "uses", "target": "SUNBURST", "quote": "...",
                     "assertion": "stated" | "enrichment", "provenance": {...}}],
     "negatives":  [{"kind": "technique" | "relation", "id": "T1547", "triple": [s, t, o],
                     "quote": "...", "why": "negated" | "recommendation" | "generic"}]}

Format v2 (issue #933) adds `"format": 2` and an `assertion` on every entry of
`relations`: `stated` — the report states it, with the `quote` that shows it —
or `enrichment` — verifiable in an external base (ATT&CK, say) but ABSENT from
the report; an enrichment carries `provenance` (`source`, `version`, optional
`ref_id`) and never a report `quote`.  A v1 file (no `format`) is accepted: a
relation without `assertion` then counts as `stated`.  The relations score is
doubled: `relations.stated` (predictions vs the stated relations — the historical
metric) and `relations.with_enrichment` (predictions vs the whole gold).
Two entities merely co-mentioned never make a relation.

Every gold.json is read bounded, BEFORE any deserialisation: `stat` first, then
at most MAX_GOLD_BYTES + 1 bytes; anything larger is refused (GoldError with
doc_id and size).  Every change to a gold.json is journalled in
data/eval/inhouse/GOLDCHANGELOG.jsonl (one JSON line per change: date, doc_id,
couche, sha256_avant, sha256_après, résumé, auteur); `inhouse-check` verifies
the golds, the manifest and the journal.  A second annotator's gold lives in
data/eval/inhouse-second/<doc_id>/gold.json (same format).

`observables` (optional, annotated with the `iocs` layer): what the report
names as an indicator but is not one (ADR-0095).  `legitimate`: a file or
registry key every system of its kind has (`rundll32.exe`, `.bash_history`,
a Run key); `no-ioc-type`: a value no IoC type fits (a Telegram handle, a
GUID, a device name), whatever free `type` it is given.  The
pipeline may extract one: it is neither a hit nor a false positive of the
`iocs` layer.  The bundle must not give it an Indicator: `observables` in the
score counts those it does (`as_indicator`; None for a run recorded without
`bundle_indicated`).

A layer missing from `layers` is not scored: an absent annotation is not an
absent fact.  A layer listed with an empty list is annotated empty on purpose
and IS scored: every prediction on it is a false positive.  A
`pre-annotation` file is never scored — it is a draft built from the
pipeline's own output, and only a person turns it into gold.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from evaluation import metrics

ROOT = Path(__file__).resolve().parent.parent / "data" / "eval" / "inhouse"
# The second annotator's gold (issue #933): same format, stored apart.
SECOND_ROOT = ROOT.parent / "inhouse-second"
LAYERS = ("iocs", "entities", "techniques", "relations")
IOC_TYPES = {"ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "sha512", "cve",
             "file", "registry_key", "mutex", "command_line", "mac_addr", "asn"}
# The existing gold does not annotate these opt-in types. A missing annotation
# cannot make every extracted candidate a false positive.
HOST_ARTIFACT_IOC_TYPES = frozenset({"mutex", "command_line"})
# The types the `entities` layer annotates (docs/eval/annotation-guide.md section 3).
ENTITY_LAYER_TYPES = {"malware", "tool", "threat_actor", "campaign"}
# Cap on one gold.json (issue #933): the largest gold of the set measures
# 55 419 bytes, a ~189x margin.  Always read bounded, BEFORE any json.loads.
MAX_GOLD_BYTES = 10_485_760
GOLD_FORMAT = 2                      # "format": 2; absent means v1
ASSERTIONS = ("stated", "enrichment")
NEGATIVE_SCORING_VERSION = "v2-polarity-1407"
_KNOWN_POLARITIES = frozenset({"affirmed", "denied", "hypothetical", "uncertain"})
_V2_VIOLATION_OUTCOMES = frozenset({"affirmed_violation", "contradictory_same_period", "technique_violation"})
CHANGELOG_NAME = "GOLDCHANGELOG.jsonl"
ARCHIVE_NAME = ".archive"
CHANGELOG_FIELDS = ("date", "doc_id", "couche", "sha256_avant", "sha256_après", "résumé", "auteur")


class GoldError(Exception):
    """A gold.json that cannot be read or does not follow the format.

    The message names the doc_id, the relation index when there is one, and
    the reason — a broken gold is refused, never scored as an empty set."""

    def __init__(self, doc_id: str, reason: str, index: int | None = None):
        self.doc_id, self.index, self.reason = doc_id, index, reason
        where = f"gold {doc_id!r}" + (f" relations[{index}]" if index is not None else "")
        super().__init__(f"{where}: {reason}")


@dataclass
class InhouseDoc:
    doc_id: str
    source: Path
    gold: dict
    layers: frozenset[str] = field(default_factory=frozenset)


# ── Reading and checking a gold (bounded, format v2) ─────────────────────────

def gold_format(g: dict) -> int:
    """The gold's format version: 2 with "format": 2, 1 when the field is absent."""
    f = g.get("format", 1)
    return f if isinstance(f, int) and not isinstance(f, bool) else -1


def read_gold(path: Path, doc_id: str | None = None) -> dict:
    """Read one gold.json, bounded BEFORE any deserialisation: `stat` first,
    then at most MAX_GOLD_BYTES + 1 bytes.  Too large, unparsable or too deep is
    a GoldError naming the doc_id — never a silent empty gold."""
    doc_id = doc_id or path.parent.name
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise GoldError(doc_id, f"unreadable: {exc}") from exc
    if size > MAX_GOLD_BYTES:
        raise GoldError(doc_id, f"too large: {size} bytes > MAX_GOLD_BYTES ({MAX_GOLD_BYTES})")
    raw = path.read_bytes()[: MAX_GOLD_BYTES + 1]
    if len(raw) > MAX_GOLD_BYTES:
        raise GoldError(doc_id, f"too large: more than {MAX_GOLD_BYTES} bytes")
    try:
        return json.loads(raw)
    except RecursionError as exc:
        raise GoldError(doc_id, "gold illisible (RecursionError)") from exc
    except ValueError as exc:
        raise GoldError(doc_id, f"not JSON: {exc}") from exc


def gold_sha256(path: Path, doc_id: str | None = None) -> str:
    """sha256 of a gold.json, read bounded like `read_gold` (stat first, at
    most MAX_GOLD_BYTES + 1 bytes)."""
    doc_id = doc_id or path.parent.name
    if path.stat().st_size > MAX_GOLD_BYTES:
        raise GoldError(doc_id, f"too large: {path.stat().st_size} bytes > MAX_GOLD_BYTES ({MAX_GOLD_BYTES})")
    raw = path.read_bytes()[: MAX_GOLD_BYTES + 1]
    if len(raw) > MAX_GOLD_BYTES:
        raise GoldError(doc_id, f"too large: more than {MAX_GOLD_BYTES} bytes")
    return hashlib.sha256(raw).hexdigest()


def validate_gold(g: dict, doc_id: str) -> list[str]:
    """The machine checks on one parsed gold (`inhouse-check` runs the same):
    format in {1, 2}, layers a subset of LAYERS, and in v2 an assertion on every
    relation, a provenance for every enrichment and no report quote on one.
    A v1 relation without assertion counts as stated."""
    problems: list[str] = []
    if not isinstance(g, dict):
        return [f"{doc_id}: gold is not a JSON object"]
    if gold_format(g) not in (1, 2):
        problems.append(f"{doc_id}: format {g.get('format')!r} not in (1, 2)")
    unknown = [x for x in g.get("layers", []) if x not in LAYERS]
    if unknown:
        problems.append(f"{doc_id}: layers not in LAYERS: {unknown}")
    if gold_format(g) == GOLD_FORMAT:
        for i, r in enumerate(g.get("relations", [])):
            if not isinstance(r, dict):
                problems.append(f"{doc_id}: relations[{i}] is not an object")
                continue
            a = r.get("assertion")
            if a is None:
                problems.append(f"{doc_id}: relations[{i}] has no assertion")
            elif a not in ASSERTIONS:
                problems.append(f"{doc_id}: relations[{i}] assertion {a!r} not in {ASSERTIONS}")
            elif a == "enrichment":
                prov = r.get("provenance")
                if not isinstance(prov, dict) or not str(prov.get("source", "")).strip() \
                        or not str(prov.get("version", "")).strip():
                    problems.append(f"{doc_id}: relations[{i}] enrichment without provenance "
                                    "{source, version}")
                if r.get("quote"):
                    problems.append(f"{doc_id}: relations[{i}] enrichment carries a report quote")
    return problems


def layer_counts(g: dict) -> dict[str, int]:
    """Effectives per annotated layer of one gold (a layer listed with an
    empty list counts 0): what inhouse-compare publishes as layer_counts."""
    counts = {x: len(g.get(x, [])) for x in LAYERS if x in g.get("layers", [])}
    for extra in ("negatives", "observables"):
        if extra in g:
            counts[extra] = len(g.get(extra, []))
    return counts


def load(root: Path | None = None, include_drafts: bool = False) -> list[InhouseDoc]:
    root = root or ROOT
    docs = []
    for folder in sorted(p for p in root.glob("*") if p.is_dir()):
        gold_file = folder / "gold.json"
        sources = [p for p in folder.glob("source.*")]
        if not gold_file.exists() or not sources:
            continue
        gold = read_gold(gold_file, folder.name)   # bounded, before any parse
        problems = validate_gold(gold, folder.name)
        if problems:
            raise GoldError(folder.name, "; ".join(problems))
        if gold.get("status") != "gold" and not include_drafts:
            continue
        docs.append(InhouseDoc(folder.name, sources[0], gold,
                               frozenset(gold.get("layers", [])) & frozenset(LAYERS)))
    return docs


# ── Migration v1 -> v2, journal, check (issue #933) ───────────────────────────

def migrate_gold(g: dict) -> dict:
    """One gold from v1 to v2: add "format": 2 and "assertion": "stated" where
    absent — nothing else changes (inhouse-migrate-v2 deep-diffs the result)."""
    out = dict(g)
    out["format"] = GOLD_FORMAT
    if isinstance(out.get("relations"), list):
        out["relations"] = [{**r, "assertion": r.get("assertion", "stated")} if isinstance(r, dict)
                             else r for r in out["relations"]]
    return out


def write_gold(path: Path, g: dict) -> None:
    """Write one gold.json the way the set's files are written (indent 2,
    UTF-8, trailing newline): a rewrite only changes what was asked to change."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(g, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def log_change(root: Path | None = None, *, doc_id: str, couche: str,
               sha256_avant: str | None, sha256_après: str, résumé: str,
               auteur: str, when: str | None = None) -> dict:
    """Append one line to GOLDCHANGELOG.jsonl — every command that writes a
    gold (preannotate, inhouse-migrate-v2) journals its change here."""
    root = root or ROOT
    line = {"date": when or date.today().isoformat(), "doc_id": doc_id, "couche": couche,
            "sha256_avant": sha256_avant, "sha256_après": sha256_après, "résumé": résumé,
            "auteur": auteur}
    with (root / CHANGELOG_NAME).open("a", encoding="utf-8") as f:
        f.write(json.dumps(line, ensure_ascii=False) + "\n")
    return line


def migrate_v2(root: Path | None = None, ts: str | None = None, auteur: str | None = None) -> dict:
    """Migrate every v1 gold.json of `root` to format v2 (issue #933).

    Each v1 gold is archived FIRST — a byte-identical copy plus its sha256
    under <root>/.archive/<horodatage>/ — then rewritten as v2 ("format": 2 and
    "assertion": "stated" where absent, nothing else touched), the change is
    journalled in GOLDCHANGELOG.jsonl and the manifest's gold sha256 refreshed.
    Re-running on a v2 gold is a no-op.  Returns what was done."""
    root = root or ROOT
    ts = ts or datetime.now().strftime("%Y%m%dT%H%M%S")
    auteur = auteur or f"inhouse-migrate-v2 ({getpass.getuser()})"
    v1: list[tuple[str, Path, dict, str]] = []
    already: list[str] = []
    for folder in sorted(p for p in root.glob("*") if p.is_dir()):
        gold_file = folder / "gold.json"
        if not gold_file.exists():
            continue
        g = read_gold(gold_file, folder.name)
        if gold_format(g) == GOLD_FORMAT:
            already.append(folder.name)
            continue
        v1.append((folder.name, gold_file, g, gold_sha256(gold_file, folder.name)))
    archive_dir = root / ARCHIVE_NAME / ts
    for doc_id, gold_file, _g, sha in v1:              # archive D'ABORD, every v1
        archive_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(gold_file, archive_dir / f"{doc_id}.json")
        (archive_dir / f"{doc_id}.sha256").write_text(f"{sha}  {doc_id}.json\n", encoding="utf-8")
    migrated: list[str] = []
    for doc_id, gold_file, g, sha in v1:
        write_gold(gold_file, migrate_gold(g))
        sha2 = gold_sha256(gold_file, doc_id)
        log_change(root, doc_id=doc_id, couche="format", sha256_avant=sha, sha256_après=sha2,
                   résumé='migration v1 -> v2 : "format": 2 et "assertion": "stated" là où absent',
                   auteur=auteur)
        migrated.append(doc_id)
    update_manifest(root, migrated)
    return {"timestamp": ts, "archive": str(archive_dir), "migrated": migrated, "already_v2": already}


def update_manifest(root: Path | None = None, doc_ids: list[str] | None = None) -> None:
    """Refresh the gold sha256 the manifest records for `doc_ids`.  No script
    CREATES data/eval/inhouse/manifest.json — it is maintained by hand — so the
    commands that change a gold only rewrite the hash they invalidate here;
    `inhouse-check` verifies the manifest against the files."""
    root = root or ROOT
    if not doc_ids:
        return
    mpath = root / "manifest.json"
    if not mpath.exists():
        return
    man = json.loads(mpath.read_text(encoding="utf-8"))
    for d in man.get("docs", []):
        if isinstance(d, dict) and d.get("doc_id") in doc_ids:
            gold_file = root / str(d["doc_id"]) / "gold.json"
            if gold_file.exists():
                d.setdefault("gold", {})["sha256"] = gold_sha256(gold_file, str(d["doc_id"]))
    mpath.write_text(json.dumps(man, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def check(root: Path | None = None, second_root: Path | None = None) -> list[str]:
    """Verify the in-house set (`inhouse-check`): every gold.json of `root` and
    of the second-annotation root — size <= cap, valid JSON, format in {1, 2},
    in v2 an assertion on every relation, a provenance for every enrichment, no
    report quote on an enrichment, layers a subset of LAYERS; manifest.json's
    gold sha256 against the files; GOLDCHANGELOG.jsonl — every line well-formed
    and the CURRENT sha256 of every root gold present in it (independent of
    the manifest, verifiable after any regeneration).  Returns the problems;
    an empty list means ok."""
    root = root or ROOT
    second = second_root if second_root is not None else root.parent / "inhouse-second"
    problems: list[str] = []
    root_golds: dict[str, Path] = {}

    def check_gold(base: Path, label: str | None) -> None:
        for folder in sorted(p for p in base.glob("*") if p.is_dir()):
            gold_file = folder / "gold.json"
            if not gold_file.exists():
                continue
            doc_id = folder.name if label is None else f"{label}/{folder.name}"
            try:
                g = read_gold(gold_file, doc_id)
            except GoldError as exc:
                problems.append(str(exc))
                continue
            problems.extend(validate_gold(g, doc_id))
            if label is None:
                root_golds[folder.name] = gold_file

    if root.is_dir():
        check_gold(root, None)
    if second.is_dir():
        check_gold(second, second.name)

    # (b) the manifest (hand-maintained; no script writes it today)
    mpath = root / "manifest.json"
    if not mpath.exists():
        problems.append(f"{mpath} absent")
    else:
        try:
            man = json.loads(mpath.read_text(encoding="utf-8"))
        except (ValueError, RecursionError) as exc:
            problems.append(f"manifest.json not JSON: {exc}")
            man = None
        if man is not None:
            entries = {str(d.get("doc_id")): d for d in man.get("docs", []) if isinstance(d, dict)}
            for doc_id, d in sorted(entries.items()):
                want = (d.get("gold") or {}).get("sha256")
                gold_file = root / doc_id / "gold.json"
                if not gold_file.exists():
                    problems.append(f"manifest: {doc_id} has no gold.json under {root}")
                    continue
                try:
                    have = gold_sha256(gold_file, doc_id)
                except GoldError as exc:
                    problems.append(str(exc))
                    continue
                if want != have:
                    problems.append(f"manifest: {doc_id} gold sha256 on disk {have} != manifest {want}")
            for doc_id in sorted(root_golds):
                if doc_id not in entries:
                    problems.append(f"manifest: {doc_id} has a gold.json but no manifest entry")

    # (c) the journal: well-formed lines, and the current sha256 of every root
    # gold appears in it
    cpath = root / CHANGELOG_NAME
    apres: set[str] = set()
    if not cpath.exists():
        problems.append(f"{cpath} absent — no journal of the gold changes")
    else:
        for n, line in enumerate(cpath.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except (ValueError, RecursionError) as exc:
                problems.append(f"{CHANGELOG_NAME}:{n}: not JSON ({type(exc).__name__}: {exc})")
                continue
            missing = [k for k in CHANGELOG_FIELDS if k not in rec]
            if missing:
                problems.append(f"{CHANGELOG_NAME}:{n}: missing fields {missing}")
            else:
                apres.add(str(rec["sha256_après"]))
    for doc_id, gold_file in sorted(root_golds.items()):
        try:
            have = gold_sha256(gold_file, doc_id)
        except GoldError:
            continue                                  # already reported above
        if have not in apres:
            problems.append(f"{CHANGELOG_NAME}: no entry with sha256_après == current sha256 "
                            f"of {doc_id} ({have})")
    return problems


# ── Double annotation: who annotated (issue #933) ───────────────────────────

def annotator_kind(g: dict) -> str:
    """The kind of annotator a gold records: "ai" when `annotator` starts with
    "ai:", "ai-assisted" when the gold says `"prepared_by": "ai"` (an AI wrote it and
    a person ruled on part of it), else "human"."""
    if str(g.get("annotator", "")).lower().startswith("ai:"):
        return "ai"
    return "ai-assisted" if str(g.get("prepared_by", "")).lower() == "ai" else "human"


def agreement_pair(a: dict, b: dict) -> str:
    """The annotation pair of two golds: "human/human", "human/ai", "ai/ai",
    or with "ai-assisted" on a side (published by `agreement` alongside the per-layer F1)."""
    return f"{annotator_kind(a)}/{annotator_kind(b)}"


# ── Scoring ──────────────────────────────────────────────────────────────────

def _ioc_norm(t: str, v: str) -> tuple[str, str]:
    from pipeline.stage2_extraction import refang
    v = v.strip()
    if t not in ("command_line", "mutex"):
        v = refang(v)
    if t == "cve":
        v = v.upper()
    elif t in ("md5", "sha1", "sha256", "sha512", "domain", "email", "ipv6", "mac_addr"):
        v = v.lower()
    return t, v


def _obs_key(t: str, v: str) -> str:
    """An observable's value as both the gold and the bundle may spell it: a
    registry key without its hive, anything else as written, case ignored."""
    from pipeline.benign import registry_path
    v = v.strip()
    if t in ("command_line", "process"):
        return v
    return registry_path(v) if t in ("registry_key", "windows-registry-key") else v.lower()


def _score_observables(g: dict, pred: dict) -> dict:
    gold_o = g.get("observables", [])
    indicated = pred.get("bundle_indicated")
    shipped = (None if indicated is None
               else {_obs_key(i["type"], i["value"]) for i in indicated})
    hits = ([] if shipped is None
            else [o for o in gold_o if _obs_key(o["type"], o["value"]) in shipped])
    return {"cases": len(gold_o), "as_indicator": None if shipped is None else len(hits),
            "items": hits}


def _relation_block(pred: set, gold: set) -> dict:
    """One side of the doubled relation score: strict (both ends, the type and
    the direction) and undirected_untyped, plus the aggregation on the STIX
    `type` of the triple."""
    s = metrics.score_relations(pred, gold)
    p = {metrics.norm_triple(t) for t in pred}
    g = {metrics.norm_triple(t) for t in gold}
    by_type = {t: metrics.set_counts({x for x in p if x[1] == t}, {x for x in g if x[1] == t})
               for t in sorted({x[1] for x in p} | {x[1] for x in g})}
    return {"strict": s["strict"], "undirected_untyped": s["undirected_untyped"], "by_type": by_type}


#: The relationships the annotation does not cover, counted apart (#1022, the maintainer's choice of 2026-12-28).
VICTIM, DETECTION_RULE = "victim", "detection_rule"


def _covered_block(pred: set, gold: set, rule_ids: set[str]) -> dict:
    """The strict score of the stated relations without the two kinds the annotation does not cover: `targets`, and the
    `indicates` of a detection rule (YARA, Sigma...).  An indicator has no name in the projection when its pattern holds
    no value, so the end of a rule is its id.  Both sides lose `targets`.  `set_aside` says what left, and is no score:
    a relationship found there is neither right nor wrong."""
    def kind(t: tuple[str, str, str]) -> str | None:
        if t[1].strip().lower() == "targets":
            return VICTIM
        return DETECTION_RULE if t[0] in rule_ids else None

    apart = {k: {"found": len({metrics.norm_triple(t) for t in pred if kind(t) == k}),
                 "annotated": len({metrics.norm_triple(t) for t in gold if kind(t) == k})}
             for k in (VICTIM, DETECTION_RULE)}
    kept = _relation_block({t for t in pred if kind(t) is None}, {t for t in gold if kind(t) is None})
    return {"strict": kept["strict"], "set_aside": apart}


def stated_relations(g: dict) -> list[dict]:
    """The stated relations of a gold: in v2 the enrichments are excluded
    (they are scored only in with_enrichment); in v1 every relation counts."""
    return [r for r in g.get("relations", []) if r.get("assertion", "stated") != "enrichment"]


def _gold_relations(g: dict) -> tuple[set, set]:
    """(stated, all) gold relation triples.  A v1 relation without "assertion"
    counts as stated; an "enrichment" is scored only in with_enrichment."""
    rels = g.get("relations", [])
    stated = {(r["source"], r["type"], r["target"]) for r in stated_relations(g)}
    return stated, {(r["source"], r["type"], r["target"]) for r in rels}


def _opt_str(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    return s or None


def _opt_lower(value: object) -> str | None:
    s = _opt_str(value)
    return s.lower() if s is not None else None


def _norm_polarity(raw: object) -> str | None:
    s = _opt_lower(raw)
    return s if s in _KNOWN_POLARITIES else None


def _extract_assertion(r: dict) -> dict[str, str | None]:
    """Extract the polarity, modality, epoch, source and period from one relation record."""
    nested = r.get("assertion") if isinstance(r.get("assertion"), dict) else None
    raw_pol = r.get("polarity")
    if raw_pol is None:
        raw_pol = r.get("x_assertion_polarity")
    if raw_pol is None and nested is not None:
        raw_pol = nested.get("polarity")
    return {
        "polarity": _norm_polarity(raw_pol),
        "raw_polarity": _opt_lower(r.get("raw_polarity")) or _opt_lower(raw_pol),
        "modality": _opt_lower(r.get("modality")) or _opt_lower(r.get("x_assertion_modality")),
        "epoch": _opt_lower(r.get("epoch")) or _opt_lower(r.get("x_assertion_epoch")),
        "assertion_source": _opt_lower(r.get("assertion_source")) or _opt_lower(r.get("x_assertion_source")),
        "start_time": _opt_str(r.get("start_time")),
        "stop_time": _opt_str(r.get("stop_time")),
    }


def _counts_delta(legacy: metrics.Counts, current: metrics.Counts) -> dict[str, int]:
    return {"tp": current.tp - legacy.tp, "fp": current.fp - legacy.fp, "fn": current.fn - legacy.fn}


def _classify_negative_case_kind(n: dict) -> str:
    """The kind of a gold negative entry (#1407): an explicit denial, a link the report
    leaves open (`inconclusive`, a person's ruling), or absent / ungrounded."""
    if n.get("denial") is True:
        return "explicit_denial"
    if _opt_lower(n.get("polarity")) == "denied":
        return "explicit_denial"
    if _opt_lower(n.get("kind_detail")) == "explicit_denial":
        return "explicit_denial"
    if _opt_lower(n.get("kind_detail")) == "inconclusive":
        return "inconclusive"
    reason = _opt_lower(n.get("reason"))
    if reason and any(tok in reason for tok in ("explicit_denial", "explicit denial", "explicitly denied", "denied")):
        return "explicit_denial"
    return "absent_or_ungrounded"


def _classify_relation_assertions(assertions: list[dict[str, str | None]]) -> str:
    """Classify all assertions grouped on one normalized negative triple (#1407)."""
    if not assertions:
        return "absent"
    affirmed = [a for a in assertions if a["polarity"] == "affirmed"]
    denied = [a for a in assertions if a["polarity"] == "denied"]
    if affirmed and denied:
        aff_periods = {(a["start_time"], a["stop_time"]) for a in affirmed}
        den_periods = {(a["start_time"], a["stop_time"]) for a in denied}
        if (all(p != (None, None) for p in aff_periods)
                and all(p != (None, None) for p in den_periods)
                and aff_periods.isdisjoint(den_periods)):
            return "temporal_split"
        return "contradictory_same_period"
    if affirmed:
        return "affirmed_violation"
    if denied:
        return "properly_denied"
    return "unknown_status"


def _evaluate_negatives(
    g: dict,
    pred_parents: set[str],
    assertions_by_triple: dict[tuple[str, str, str], list[dict[str, str | None]]],
    canonical,
    end_fn,
) -> tuple[dict, dict]:
    """Return legacy `negatives` and polarity-aware `negatives_v2` (#1407)."""
    negatives = g.get("negatives", [])
    violations = []
    details: list[dict] = []
    affirmed_violations = 0
    contradictory = 0
    technique_violations = 0
    properly_denied = 0
    absent = 0
    unknown_status = 0
    temporal_split = 0

    for n in negatives:
        kind = n.get("kind")
        case_kind = _classify_negative_case_kind(n)
        if kind == "technique":
            c = canonical(n.get("id", "").upper())
            hit = c is not None and c.split(".", 1)[0] in pred_parents
            if hit:
                violations.append(n)
                technique_violations += 1
                outcome = "technique_violation"
            else:
                absent += 1
                outcome = "absent"
            details.append({
                "kind": kind,
                "case_kind": case_kind,
                "id": n.get("id"),
                "triple": None,
                "outcome": outcome,
                "polarities": [],
                "raw_statuses": [],
                "periods": [],
                "unscored": [],
            })
        elif kind == "relation" and isinstance(n.get("triple"), list) and len(n["triple"]) == 3:
            s, r, o = n["triple"]
            norm_key = metrics.norm_triple((end_fn(s), r, end_fn(o)))
            matched = assertions_by_triple.get(norm_key, [])
            if matched:
                violations.append(n)
            outcome = _classify_relation_assertions(matched)
            if outcome == "absent":
                absent += 1
            elif outcome == "affirmed_violation":
                affirmed_violations += 1
            elif outcome == "properly_denied":
                properly_denied += 1
            elif outcome == "temporal_split":
                temporal_split += 1
            elif outcome == "contradictory_same_period":
                contradictory += 1
            elif outcome == "unknown_status":
                unknown_status += 1
            raw_statuses = list(dict.fromkeys(
                a["raw_polarity"] for a in matched if a["raw_polarity"] is not None))
            details.append({
                "kind": kind,
                "case_kind": case_kind,
                "id": None,
                "triple": list(n["triple"]),
                "outcome": outcome,
                "polarities": [a["polarity"] for a in matched],
                "raw_statuses": raw_statuses,
                "periods": [{"start_time": a["start_time"], "stop_time": a["stop_time"]} for a in matched],
                "unscored": [{k: a[k] for k in ("modality", "epoch", "assertion_source")} for a in matched],
            })
        else:
            absent += 1
            detail: dict = {
                "kind": kind,
                "case_kind": case_kind,
                "id": n.get("id") if kind == "technique" else None,
                "triple": list(n["triple"]) if isinstance(n.get("triple"), list) else None,
                "outcome": "absent",
                "polarities": [],
                "raw_statuses": [],
                "periods": [],
                "unscored": [],
            }
            if kind == "relation":
                detail["incomplete_triple"] = True
            details.append(detail)

    legacy = {"cases": len(negatives), "violated": len(violations), "violations": violations}
    v2 = {
        "version": NEGATIVE_SCORING_VERSION,
        "cases": len(negatives),
        "violated": affirmed_violations + contradictory + technique_violations,
        "properly_denied": properly_denied,
        "absent": absent,
        "unknown_status": unknown_status,
        "contradictory": contradictory,
        "temporal_split": temporal_split,
        "details": details,
    }
    return legacy, v2


def _relations_polarity_block(
    pred_triples: set[tuple[str, str, str]],
    assertions_by_triple: dict[tuple[str, str, str], list[dict[str, str | None]]],
    gold_stated: set[tuple[str, str, str]],
    gold_all: set[tuple[str, str, str]],
    legacy_block: dict,
) -> dict:
    """Positive relation scoring excluding triples whose assertions are solely denied (#1407)."""
    excluded_norm = {
        key for key, items in assertions_by_triple.items()
        if items and all(a["polarity"] == "denied" for a in items)
    }
    pred_non_denied = {t for t in pred_triples if metrics.norm_triple(t) not in excluded_norm}
    stated = _relation_block(pred_non_denied, gold_stated)
    with_enrichment = _relation_block(pred_non_denied, gold_all)
    return {
        "stated": stated,
        "with_enrichment": with_enrichment,
        "excluded_denied": len(excluded_norm),
        "delta_vs_legacy": {
            "stated": _counts_delta(legacy_block["stated"]["strict"], stated["strict"]),
            "with_enrichment": _counts_delta(legacy_block["with_enrichment"]["strict"], with_enrichment["strict"]),
        },
    }


def score(doc: InhouseDoc, pred: dict, canonical) -> dict:
    """`pred`: the evaluation runner's record for this document
    (evaluation.__main__._predictions)."""
    g = doc.gold
    out: dict = {"layers": sorted(doc.layers)}
    if "iocs" in doc.layers:
        gold_i = {_ioc_norm(i["type"], i["value"]) for i in g.get("iocs", [])}
        scored_types = (IOC_TYPES - HOST_ARTIFACT_IOC_TYPES) | {t for t, _ in gold_i}
        pred_i = {_ioc_norm(e["type"], e["value"]) for e in pred["entities"] if e["type"] in scored_types}
        # A gold observable the pipeline extracted is neither a hit nor a
        # false positive: extracting it is right, an Indicator on it is not.
        observable = {_obs_key(o["type"], o["value"]) for o in g.get("observables", [])}
        pred_i = {p for p in pred_i if p in gold_i or _obs_key(*p) not in observable}
        out["iocs"] = metrics.set_counts(pred_i, gold_i)
        out["observables"] = _score_observables(g, pred)
    if "entities" in doc.layers:
        gold_e = [(e["type"], e["value"], set(e.get("aliases", [])) | {e["value"]})
                  for e in g.get("entities", [])]
        # The layer is declared exhaustive over the types it annotates:
        # EVERY prediction of those types counts, including types with no gold
        # object (false positives, not to be filtered out by the gold's own
        # types).  Types the layer does not annotate (ipv4, location, ...) are
        # not predictions of this layer.
        pred_e = [(e["type"], e["value"]) for e in pred["entities"]
                  if e["type"] in ENTITY_LAYER_TYPES]
        out["entities"] = metrics.score_entities(pred_e, gold_e)
    if "techniques" in doc.layers:
        kinds: dict[str, set[str]] = {}
        for t in g.get("techniques", []):
            kinds.setdefault(t["id"].upper(), set()).add(t.get("kind", "explicit"))
        out["techniques"] = metrics.score_ttps(set(pred["ttp_ids"]), kinds, canonical)
    # Same source for positive relations and negatives: what the bundle ships
    # when there is one, else Stage 3's own relationships.
    shipped = pred.get("bundle_relations")
    rel_source = shipped if shipped is not None else pred.get("relations", [])
    pred_r = {(r["source"], r["type"], r["target"]) for r in rel_source}
    assertions_by_triple: dict[tuple[str, str, str], list[dict[str, str | None]]] = {}
    for r in rel_source:
        key = metrics.norm_triple((r["source"], r["type"], r["target"]))
        assertions_by_triple.setdefault(key, []).append(_extract_assertion(r))

    if "relations" in doc.layers:
        gold_stated, gold_all = _gold_relations(g)
        out["relations"] = {"stated": _relation_block(pred_r, gold_stated),
                            "with_enrichment": _relation_block(pred_r, gold_all)}
        out["relations_polarity"] = _relations_polarity_block(
            pred_r, assertions_by_triple, gold_stated, gold_all, out["relations"]
        )

    # Negative cases: a technique or relation the report denies or only
    # recommends against must NOT come out.
    # Same canonical() and triple normalisation as the positive scores.
    pred_parents = {c.split(".", 1)[0] for t in pred["ttp_ids"] if (c := canonical(t)) is not None}
    out["negatives"], out["negatives_v2"] = _evaluate_negatives(
        g, pred_parents, assertions_by_triple, canonical, lambda v: v
    )
    return out


def score_bundle(doc: InhouseDoc, projection: dict, canonical) -> dict:
    """`score`, from the bundle the release exports (evaluation.bundle.project)
    instead of the runner's record.  Same output shape, plus `unsupported_patterns`
    and `problems`."""
    g = doc.gold
    out: dict = {"layers": sorted(doc.layers)}
    gold_ents = [(e["type"], e["value"], [e["value"], *e.get("aliases", [])]) for e in g.get("entities", [])]
    # Every name a gold entity or IoC goes by -> the one name the relation ends meet on.
    names: dict[str, str] = {}

    def one(v: str) -> str:
        return next(iter(metrics.norm_forms([v])))

    for _, label, forms in gold_ents:
        for f in metrics.norm_forms(forms):
            names.setdefault(f, label)
    for i in g.get("iocs", []):
        names.setdefault(one(i["value"]), i["value"])

    def end(forms: list[str]) -> str:
        for f in forms:
            if (n := names.get(one(f))) is not None:
                return n
        return forms[0]

    def gold_end(v: str) -> str:
        return names.get(one(v), v)

    rel_assertions_src = (
        projection["relation_assertions"]
        if isinstance(projection.get("relation_assertions"), list)
        else projection["relations"]
    )
    pred_r = {(end(r["source"]), r["type"], end(r["target"])) for r in projection["relations"]}
    assertions_by_triple: dict[tuple[str, str, str], list[dict[str, str | None]]] = {}
    for r in rel_assertions_src:
        key = metrics.norm_triple((end(r["source"]), r["type"], end(r["target"])))
        assertions_by_triple.setdefault(key, []).append(_extract_assertion(r))
    if "iocs" in doc.layers:
        gold_i = {_ioc_norm(i["type"], i["value"]) for i in g.get("iocs", [])}
        scored_types = (IOC_TYPES - HOST_ARTIFACT_IOC_TYPES) | {t for t, _ in gold_i}
        pred_i = {_ioc_norm(i["type"], i["value"]) for i in projection["iocs"] if i["type"] in scored_types}
        observable = {_obs_key(o["type"], o["value"]) for o in g.get("observables", [])}
        pred_i = {p for p in pred_i if p in gold_i or _obs_key(*p) not in observable}
        out["iocs"] = metrics.set_counts(pred_i, gold_i)
        out["observables"] = _score_observables(g, {"bundle_indicated": projection["indicated"]})
    if "entities" in doc.layers:
        pred_e = [(e["type"], metrics.norm_forms(e["forms"])) for e in projection["entities"]]
        gold_e = [(t, metrics.norm_forms(forms)) for t, _, forms in gold_ents]
        scored = metrics.score_entity_forms(pred_e, gold_e)
        # Exhaustive over its types: a type with nothing on either side is a row of zeros.
        out["entities"] = {t: scored.get(t, metrics.Counts()) for t in sorted(ENTITY_LAYER_TYPES)}
    if "techniques" in doc.layers:
        kinds: dict[str, set[str]] = {}
        for t in g.get("techniques", []):
            kinds.setdefault(t["id"].upper(), set()).add(t.get("kind", "explicit"))
        out["techniques"] = metrics.score_ttps(set(projection["techniques"]), kinds, canonical)
    if "relations" in doc.layers:
        gold_stated = {(gold_end(r["source"]), r["type"], gold_end(r["target"])) for r in g.get("relations", [])
                       if r.get("assertion", "stated") != "enrichment"}
        gold_all = {(gold_end(r["source"]), r["type"], gold_end(r["target"])) for r in g.get("relations", [])}
        out["relations"] = {"stated": _relation_block(pred_r, gold_stated),
                            "with_enrichment": _relation_block(pred_r, gold_all)}
        out["relations_covered"] = _covered_block(pred_r, gold_stated, {
            u["id"] for u in projection["unsupported_patterns"] if u["pattern_type"] != "stix"})
        out["relations_polarity"] = _relations_polarity_block(
            pred_r, assertions_by_triple, gold_stated, gold_all, out["relations"]
        )

    pred_parents = {c.split(".", 1)[0] for t in projection["techniques"] if (c := canonical(t)) is not None}
    out["negatives"], out["negatives_v2"] = _evaluate_negatives(
        g, pred_parents, assertions_by_triple, canonical, gold_end
    )
    out["unsupported_patterns"] = len(projection["unsupported_patterns"])
    out["problems"] = list(projection["problems"])
    return out


def compare_archived_bundles_v1_v2(bundle_dir: Path, gold_dir: Path, canonical) -> dict:
    """Offline replay comparing legacy v1 vs polarity-aware v2 scoring (#1407).

    Matches `<bundle_dir>/<doc_id>.json` against `<gold_dir>/<doc_id>/gold.json`
    (standard in-house layout) or `<gold_dir>/<doc_id>.json` (flat layout).
    Purely offline — zero LLM calls.
    """
    from evaluation import bundle as bundle_mod

    v1_cases = v1_violated = 0
    v2_cases = v2_violated = 0
    v2_properly_denied = v2_absent = v2_unknown_status = v2_contradictory = v2_temporal_split = 0
    v2_excluded_denied = 0
    v1_rel_stated = metrics.Counts()
    v1_rel_we = metrics.Counts()
    v2_rel_stated = metrics.Counts()
    v2_rel_we = metrics.Counts()
    documents: list[str] = []
    unmatched_bundles: list[str] = []
    per_case: list[dict] = []
    changed_cases: list[dict] = []

    bundle_files = sorted(p for p in bundle_dir.glob("*.json") if p.is_file()) if bundle_dir.is_dir() else []
    for bundle_path in bundle_files:
        doc_id = bundle_path.stem
        gold_path = gold_dir / doc_id / "gold.json"
        if not gold_path.is_file():
            flat = gold_dir / f"{doc_id}.json"
            gold_path = flat if flat.is_file() else gold_path
        if not gold_path.is_file():
            unmatched_bundles.append(doc_id)
            continue

        gold = read_gold(gold_path, doc_id)
        problems = validate_gold(gold, doc_id)
        if problems:
            raise GoldError(doc_id, "; ".join(problems))
        doc = InhouseDoc(doc_id, gold_path, gold, frozenset(gold.get("layers", [])) & frozenset(LAYERS))
        projection = bundle_mod.project(json.loads(bundle_path.read_text(encoding="utf-8")))
        scored = score_bundle(doc, projection, canonical)
        documents.append(doc_id)

        neg_v1 = scored["negatives"]
        neg_v2 = scored["negatives_v2"]
        v1_cases += neg_v1["cases"]
        v1_violated += neg_v1["violated"]
        v2_cases += neg_v2["cases"]
        v2_violated += neg_v2["violated"]
        v2_properly_denied += neg_v2["properly_denied"]
        v2_absent += neg_v2["absent"]
        v2_unknown_status += neg_v2["unknown_status"]
        v2_contradictory += neg_v2["contradictory"]
        v2_temporal_split += neg_v2["temporal_split"]

        if "relations" in doc.layers:
            v1_rel_stated = v1_rel_stated + scored["relations"]["stated"]["strict"]
            v1_rel_we = v1_rel_we + scored["relations"]["with_enrichment"]["strict"]
            rp = scored["relations_polarity"]
            v2_rel_stated = v2_rel_stated + rp["stated"]["strict"]
            v2_rel_we = v2_rel_we + rp["with_enrichment"]["strict"]
            v2_excluded_denied += rp["excluded_denied"]

        for detail in neg_v2["details"]:
            outcome = detail["outcome"]
            case_v1_viol = outcome != "absent" and not detail.get("incomplete_triple", False)
            case_v2_viol = outcome in _V2_VIOLATION_OUTCOMES
            changed = case_v1_viol != case_v2_viol
            entry = {
                "doc_id": doc_id,
                "kind": detail["kind"],
                "case_kind": detail["case_kind"],
                "id": detail["id"],
                "triple": detail["triple"],
                "v1_violated": case_v1_viol,
                "v2_violated": case_v2_viol,
                "v2_outcome": outcome,
                "polarities": detail["polarities"],
                "raw_statuses": detail["raw_statuses"],
                "periods": detail["periods"],
                "unscored": detail["unscored"],
                "changed": changed,
            }
            per_case.append(entry)
            if changed:
                changed_cases.append(entry)

    return {
        "version": NEGATIVE_SCORING_VERSION,
        "documents": len(documents),
        "document_ids": documents,
        "summary": {
            "v1": {
                "cases": v1_cases,
                "violated": v1_violated,
                "relations_stated": v1_rel_stated.as_dict(),
                "relations_with_enrichment": v1_rel_we.as_dict(),
            },
            "v2": {
                "cases": v2_cases,
                "violated": v2_violated,
                "properly_denied": v2_properly_denied,
                "absent": v2_absent,
                "unknown_status": v2_unknown_status,
                "contradictory": v2_contradictory,
                "temporal_split": v2_temporal_split,
                "relations_stated": v2_rel_stated.as_dict(),
                "relations_with_enrichment": v2_rel_we.as_dict(),
                "excluded_denied": v2_excluded_denied,
            },
            "delta": {
                "violated": v2_violated - v1_violated,
                "relations_stated": _counts_delta(v1_rel_stated, v2_rel_stated),
                "relations_with_enrichment": _counts_delta(v1_rel_we, v2_rel_we),
            },
            "changed_case_count": len(changed_cases),
            "no_diff": len(changed_cases) == 0 and v2_excluded_denied == 0,
        },
        "changed_cases": changed_cases,
        "per_case": per_case,
        "unmatched_bundles": unmatched_bundles,
    }


def draft_from_run(doc_id: str, source_file: str, pred: dict) -> dict:
    """A pre-annotation from the pipeline's own output — to be corrected, not scored.
    Format v2: every relation the pipeline quotes from the report is "stated"."""
    return {
        "doc_id": doc_id, "source_file": source_file, "annotator": "", "annotated_at": "",
        "guide_version": "3", "status": "pre-annotation", "format": GOLD_FORMAT,
        "layers": [],
        "iocs": [{"type": e["type"], "value": e["value"]} for e in pred["entities"]
                 if e["type"] in IOC_TYPES],
        "entities": [{"type": e["type"], "value": e["value"], "aliases": []} for e in pred["entities"]
                     if e["type"] in ("malware", "threat_actor", "tool", "campaign")],
        "techniques": [{"id": t["mitre_id"], "kind": "", "quote": t.get("evidence_text") or ""}
                       for t in pred["ttps"]],
        "relations": [{"source": r["source"], "type": r["type"], "target": r["target"],
                       "assertion": "stated", "quote": r.get("evidence_text") or ""}
                      for r in pred.get("relations", [])],
        "negatives": [],
    }


def agreement(a: dict, b: dict) -> dict:
    """Two independent annotations of one report, layer by layer: F1 of `b`
    scored against `a` (symmetric for F1).  Only layers both annotated."""
    layers = set(a.get("layers", [])) & set(b.get("layers", [])) & set(LAYERS)
    out: dict[str, dict] = {}
    if "iocs" in layers:
        norm = lambda g: {_ioc_norm(i["type"], i["value"]) for i in g.get("iocs", [])}  # noqa: E731
        out["iocs"] = metrics.set_counts(norm(b), norm(a)).as_dict()
    if "entities" in layers:
        # Both sides with their aliases, so the match is symmetric (#482).
        forms = lambda g: [(e["type"], metrics.norm_forms([e["value"], *e.get("aliases", [])]))  # noqa: E731
                           for e in g.get("entities", [])]
        out["entities"] = metrics.micro(metrics.score_entity_forms(forms(b), forms(a)).values()).as_dict()
    if "techniques" in layers:
        ids = lambda g: {t["id"].upper().split(".", 1)[0] for t in g.get("techniques", [])}  # noqa: E731
        out["techniques"] = metrics.set_counts(ids(b), ids(a)).as_dict()
    if "relations" in layers:
        rel = lambda g: {(r["source"], r["type"], r["target"]) for r in g.get("relations", [])}  # noqa: E731
        out["relations"] = metrics.score_relations(rel(b), rel(a))["strict"].as_dict()
    return out
