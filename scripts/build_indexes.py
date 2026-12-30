#!/usr/bin/env python3
"""
Build all data indexes used by the cti-to-stix NLP pipeline.

Generates three files under pipeline/data/:

  mitre_index.json        (~430 KB)
    Compact lookup table of all ATT&CK techniques + tactics across Enterprise,
    Mobile, ICS, and CAPEC.  Used by stage3c_mitre.py for TTP normalization
    and, through GET /api/attack/index, by the React frontend (ADR-0087).

  gazetteer.json          (~194 KB)
    Dictionary of 1,700+ known malware families, offensive tools, and APT group
    names (including all canonical names and aliases) extracted from the MITRE
    STIX bundles.  Used by stage2b_gazetteer.py for dictionary NER.

  mitre_embeddings.npy    (~2.3 MB)
  mitre_embeddings_meta.json
    Pre-computed sentence-transformer embeddings for all MITRE technique
    descriptions.  Used by stage2c_ttp_semantic.py for semantic TTP detection.

  attack_retrieval_corpus.json      (~7 MB)
  attack_retrieval_embeddings.npy   (~27 MB with all-MiniLM-L6-v2)
    The candidate-retrieval corpus of ADR-0072: one entry per technique
    (full description) and one per distinct ATT&CK procedure example (`uses`
    relationship description), with their embeddings.  Used by
    pipeline/ttp_retrieval.py (TTP_MODE=select) and `python -m evaluation
    retrieval`.  Only built with `--only retrieval`; committed, like the
    files above, since select mode became the default (2026-10-03).

Usage:
    # Auto-discover bundle files in the default locations
    python scripts/build_indexes.py

    # Specify bundle paths explicitly
    python scripts/build_indexes.py \\
        --enterprise  /path/to/enterprise-attack.json \\
        --mobile      /path/to/mobile-attack.json \\
        --ics         /path/to/ics-attack.json \\
        --capec       /path/to/stix-capec.json

    # Rebuild only specific indexes
    python scripts/build_indexes.py --only mitre
    python scripts/build_indexes.py --only gazetteer
    python scripts/build_indexes.py --only embeddings
    python scripts/build_indexes.py --only retrieval --mobile M --ics I [--keep-names] [--retrieval-out DIR]

    # Write to another directory (a release track, ADR-0087) instead of
    # pipeline/data/; --capec-index carries the CAPEC entries of an existing
    # mitre_index.json over when no CAPEC bundle is given
    python scripts/build_indexes.py --out-dir DIR [--capec-index mitre_index.json]

Prerequisites:
    pip install sentence-transformers numpy

The MITRE ATT&CK bundle files are NOT included in this repository.
Download them from:
    https://github.com/mitre/cti
or place them in ~/Downloads/ — the script will auto-detect them there.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_REPO_ROOT   = Path(__file__).parent.parent
_DATA_DIR    = _REPO_ROOT / "pipeline" / "data"

# File names; each builder writes them under its `out_dir` (default _DATA_DIR).
_INDEX_NAME      = "mitre_index.json"
_GAZ_NAME        = "gazetteer.json"
_ATTACK_REL_NAME = "attack_relationships.json"
_REVOKED_NAME    = "attack_revoked.json"
_EMB_NAME       = "mitre_embeddings.npy"
_META_NAME      = "mitre_embeddings_meta.json"
_MANIFEST_NAME  = "mitre_embeddings_manifest.json"

# Default bundle locations to search (in priority order).  /tmp is not one of
# them: it is world-writable, and a bundle picked up from there is an untrusted
# input to everything this script builds (security review of #976).
_DEFAULT_SEARCH_DIRS = [
    _REPO_ROOT / "data",
    Path.home() / "Downloads",
    Path.home() / "Documents",
]

_BUNDLE_NAMES = {
    "enterprise": ["enterprise-attack.json"],
    "mobile":     ["mobile-attack.json"],
    "ics":        ["ics-attack.json"],
    "capec":      ["stix-capec.json", "capec.json"],
}


def _find_bundle(key: str) -> Path | None:
    for search_dir in _DEFAULT_SEARCH_DIRS:
        for name in _BUNDLE_NAMES[key]:
            p = search_dir / name
            if p.exists():
                return p
    return None


_MANIFEST = "attack_manifest.json"


def check_bundle_sha(path: Path, out_dir: Path) -> None:
    """Fail closed when `out_dir`'s manifest does not pin the bundle found.

    A track's `attack_manifest.json` records the sha256 of every source bundle the
    committed index was built from (scripts/build_attack_release.py).  When such a
    manifest exists, EVERY bundle used must be pinned in it: a file whose sha256
    differs is refused, and so is a file with no entry at all — the default track's
    manifest pins Enterprise, Mobile and ICS but not CAPEC, and a capec.json picked
    up from a search directory must not be ingested silently (CWE-345, Sunfire scan
    of #976).  No manifest at all: nothing is checked.
    """
    try:
        manifest = json.loads((out_dir / _MANIFEST).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        # A damaged manifest must not switch the check off (#1594).
        raise SystemExit(f"ERROR: cannot read {out_dir / _MANIFEST} ({exc}): refusing to build "
                         f"from {path} without its sha256 pins.") from exc
    if not isinstance(manifest, dict):
        raise SystemExit(f"ERROR: {out_dir / _MANIFEST} is not a JSON object: refusing to build "
                         f"from {path} without its sha256 pins.")
    sources = manifest.get("sources")
    by_file = {str(s.get("file", "")).rsplit("/", 1)[-1]: s.get("sha256")
               for s in sources if isinstance(s, dict)} if isinstance(sources, list) else {}
    expected = by_file.get(path.name)
    if not isinstance(expected, str) or not expected:
        raise SystemExit(
            f"ERROR: {out_dir / _MANIFEST} pins no sha256 for {path.name}. Pin it there "
            f"(an entry under \"sources\" with the file's sha256, as "
            f"scripts/build_attack_release.py writes them), or pass --out-dir for a "
            f"directory without a manifest, before building from {path}.")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        raise SystemExit(
            f"ERROR: {path} has sha256 {digest}, but {out_dir / _MANIFEST} records "
            f"{expected} for {path.name}: the bundle found is not the one the index in "
            f"{out_dir} was built from. Download the release the manifest names, or pass "
            f"--out-dir for a new track.")


# ---------------------------------------------------------------------------
# MITRE index builder
# ---------------------------------------------------------------------------

def _load_bundle(path: Path) -> list[dict]:
    """Load a STIX bundle and return its objects list."""
    print(f"  Loading {path.name} ({path.stat().st_size / 1e6:.1f} MB)…", flush=True)
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("objects", [])


def _domain_of_key(key: str) -> str:
    """The domain of a bundle, from the option it came in by: a file name is not read (#1604)."""
    return {"enterprise": "enterprise-attack", "mobile": "mobile-attack",
            "ics": "ics-attack", "capec": "capec"}.get(key, "unknown")


def build_mitre_index(bundles: dict[str, Path | None], out_dir: Path | None = None,
                      capec_index: Path | None = None) -> None:
    """Build mitre_index.json (in `out_dir`, default pipeline/data/) from MITRE STIX bundles.

    Without a CAPEC bundle, `capec_index` (an existing mitre_index.json) gives
    the CAPEC techniques, taken over as they are.
    """
    out_dir = out_dir or _DATA_DIR
    index_path = out_dir / _INDEX_NAME
    print("\n[1/3] Building mitre_index.json…")

    techniques: list[dict] = []
    tactics: list[dict] = []
    seen_ids: set[str] = set()

    for key, path in bundles.items():
        if path is None:
            print(f"  WARN  {key} bundle not found — skipping")
            continue

        domain = _domain_of_key(key)
        objects = _load_bundle(path)

        # Tactics
        for obj in objects:
            if obj.get("type") == "x-mitre-tactic":
                mid = None
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack",
                                                   "mitre-ics-attack"):
                        mid = ref.get("external_id")
                        break
                if not mid or mid in seen_ids:
                    continue
                seen_ids.add(mid)
                tactics.append({
                    "id":        mid,
                    "name":      obj.get("name", ""),
                    "domain":    domain,
                    "shortname": obj.get("x_mitre_shortname", ""),
                })

        # Techniques (attack-pattern)
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("x_mitre_deprecated") or obj.get("revoked"):
                continue

            mid = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack",
                                               "mitre-ics-attack", "capec"):
                    mid = ref.get("external_id")
                    break
            if not mid or mid in seen_ids:
                continue
            seen_ids.add(mid)

            # Tactic phase names
            tactic_phases = [
                phase.get("phase_name", "")
                for phase in obj.get("kill_chain_phases", [])
            ]

            is_sub = bool(obj.get("x_mitre_is_subtechnique", False))
            parent_id: str | None = None
            if is_sub and "." in mid:
                parent_id = mid.rsplit(".", 1)[0]

            # Use full description for embeddings; truncate for compact index
            full_desc = obj.get("description", "")
            short_desc = full_desc[:300] if full_desc else ""

            techniques.append({
                "id":              mid,
                "name":            obj.get("name", ""),
                "domain":          domain,
                "tactics":         tactic_phases,
                "is_subtechnique": is_sub,
                "parent_id":       parent_id,
                "description":     short_desc,
                "shortname":       obj.get("name", "").lower().replace(" ", "-"),
                # x_mitre_platforms of MITRE's bundle, so an exported attack-pattern
                # can carry them (ADR-0107); indexes built before this field are
                # read without it.
                "platforms":       [p for p in (obj.get("x_mitre_platforms") or []) if isinstance(p, str)],
            })

    if capec_index is not None and bundles.get("capec") is None:
        carried = [t for t in json.loads(capec_index.read_text(encoding="utf-8")).get("techniques", [])
                   if t.get("domain") == "capec"]
        techniques += carried
        print(f"  Carried over {len(carried)} CAPEC techniques from {capec_index}")

    # Sort for determinism
    techniques.sort(key=lambda x: x["id"])
    tactics.sort(key=lambda x: x["id"])

    index = {"techniques": techniques, "tactics": tactics}
    out_dir.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")),
                          encoding="utf-8")

    size_kb = index_path.stat().st_size / 1024
    print(f"  DONE  {len(techniques)} techniques + {len(tactics)} tactics "
          f"→ {index_path.name} ({size_kb:.0f} KB)")


# ---------------------------------------------------------------------------
# Gazetteer builder
# ---------------------------------------------------------------------------

def build_gazetteer(bundles: dict[str, Path | None], out_dir: Path | None = None) -> None:
    """Build gazetteer.json (in `out_dir`, default pipeline/data/) from MITRE STIX bundles."""
    out_dir = out_dir or _DATA_DIR
    gaz_path = out_dir / _GAZ_NAME
    print("\n[2/3] Building gazetteer.json…")

    entries: list[dict] = []
    seen_canonicals: set[str] = set()  # "etype::canonical_lower::name_lower" dedup keys

    type_map = {
        "intrusion-set":  "threat_actor",
        "malware":        "malware",
        "tool":           "tool",
    }

    for key, path in bundles.items():
        if path is None:
            continue
        if key == "capec":
            continue   # CAPEC has attack patterns, not named groups/malware

        domain = _domain_of_key(key)
        objects = _load_bundle(path)

        for obj in objects:
            obj_type = obj.get("type", "")
            etype = type_map.get(obj_type)
            if not etype:
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            canonical_name: str = obj.get("name", "").strip()
            if not canonical_name:
                continue

            # Get MITRE ID from external references
            mitre_id: str | None = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack",
                                               "mitre-ics-attack"):
                    mitre_id = ref.get("external_id")
                    break

            canonical_lower = canonical_name.lower()

            # Build alias list (canonical + all known aliases)
            aliases: list[str] = obj.get("aliases", []) or obj.get("x_mitre_aliases", [])
            all_names: list[str] = [canonical_name] + [
                a for a in aliases if a and a.strip() and a.strip() != canonical_name
            ]

            for name in all_names:
                name = name.strip()
                if not name or len(name) < 4:
                    continue

                entry = {
                    "name":        name.lower(),    # match key (lowercase)
                    "canonical":   canonical_name,
                    "entity_type": etype,
                    "mitre_id":    mitre_id,
                    "domain":      domain,
                }

                # Avoid exact-duplicate entries (same canonical already added)
                entry_key = f"{etype}::{canonical_lower}::{name.lower()}"
                if entry_key in seen_canonicals:
                    continue
                seen_canonicals.add(entry_key)

                entries.append(entry)

    # Sort longest-first so longer names match before shorter overlapping names
    entries.sort(key=lambda e: len(e["name"]), reverse=True)

    out_dir.mkdir(parents=True, exist_ok=True)
    gaz_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2),
                        encoding="utf-8")

    size_kb = gaz_path.stat().st_size / 1024
    n_unique = len({e["canonical"].lower() for e in entries})
    print(f"  DONE  {len(entries)} name variants ({n_unique} unique entities) "
          f"→ {gaz_path.name} ({size_kb:.0f} KB)")


# ---------------------------------------------------------------------------
# ATT&CK curated-relationship builder  (ADR-0013 — reference grounding)
# ---------------------------------------------------------------------------

# ATT&CK relationship verbs worth grounding report edges in.  Structural or
# defensive edges (subtechnique-of, mitigates, detects, revoked-by) concern
# object kinds the pipeline doesn't emit, so they are skipped.
_REL_KEEP_VERBS = frozenset({"uses", "attributed-to", "targets", "delivers", "variant-of"})

# ATT&CK object types whose external_id (G/S/C/T…) we can resolve from report
# entities: groups via the gazetteer, techniques via their mitre_id.
_REL_ID_TYPES = frozenset({"intrusion-set", "malware", "tool", "campaign", "attack-pattern"})


def build_attack_relationships(bundles: dict[str, Path | None], out_dir: Path | None = None) -> None:
    """Build attack_relationships.json (in `out_dir`, default pipeline/data/) from MITRE STIX bundles.

    Emits the *curated* ATT&CK edge list as ATT&CK-ID triples:
        {"pairs": [["G0016", "uses", "S0154"], ...]}
    Stage 4b's reference-grounding engine adds one of these edges to a report
    bundle when BOTH endpoints appear in the report — an expert-maintained link,
    not an inference.
    """
    out_dir = out_dir or _DATA_DIR
    rel_path = out_dir / _ATTACK_REL_NAME
    print("\n[4/4] Building attack_relationships.json…")

    # Pass 1 — map STIX object id → ATT&CK external_id per bundle set.
    id_to_attack: dict[str, str] = {}
    domains: list[str] = []
    all_rel_objs: list[dict] = []

    for key, path in bundles.items():
        if path is None or key == "capec":
            continue
        domains.append(_domain_of_key(key))
        for obj in _load_bundle(path):
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            otype = obj.get("type", "")
            if otype == "relationship":
                all_rel_objs.append(obj)
                continue
            if otype not in _REL_ID_TYPES:
                continue
            for ref in obj.get("external_references", []):
                if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack",
                                              "mitre-ics-attack"):
                    ext = ref.get("external_id")
                    if ext:
                        id_to_attack[obj["id"]] = ext
                    break

    # Pass 2 — keep relationships whose endpoints both resolved.
    pairs: set[tuple[str, str, str]] = set()
    for rel in all_rel_objs:
        verb = rel.get("relationship_type", "")
        if verb not in _REL_KEEP_VERBS:
            continue
        src = id_to_attack.get(rel.get("source_ref", ""))
        tgt = id_to_attack.get(rel.get("target_ref", ""))
        if src and tgt and src != tgt:
            pairs.add((src, verb, tgt))

    out = {
        "generated_from": sorted(set(domains)),
        "pairs": sorted(pairs),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    rel_path.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    size_kb = rel_path.stat().st_size / 1024
    print(f"  DONE  {len(pairs)} curated ATT&CK edges "
          f"→ {rel_path.name} ({size_kb:.0f} KB)")


# ---------------------------------------------------------------------------
# Embedding builder
# ---------------------------------------------------------------------------

def _encoder(model_id: str):
    """The sentence-transformer model, at the revision and with the files of requirements/nlp-models.toml
    when that manifest knows it: the vectors committed here must come from the model the pipeline loads."""
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from sentence_transformers import SentenceTransformer

    from pipeline.model_pins import fetch
    return SentenceTransformer(model_id, local_files_only=True) if fetch(model_id) else SentenceTransformer(model_id)


def build_embeddings(bundles: dict[str, Path | None], out_dir: Path | None = None,
                     write_manifest: bool = True) -> None:
    """
    Build mitre_embeddings.npy + mitre_embeddings_meta.json + manifest, in
    `out_dir` (default pipeline/data/), from the mitre_index.json found there.
    The default release track has no manifest (ADR-0087): `write_manifest=False`
    builds a track that behaves the same in stage2c.

    The embedding model is read from the TTP_EMBEDDING_MODEL environment variable
    (or .env file).  Defaults to all-MiniLM-L6-v2 for backward compatibility.

    Recommended upgrade (ADR-004 P1-A — CTiKG paper):
      TTP_EMBEDDING_MODEL=ehsanaghaei/SecureBERT-Plus
      → security-domain BERT, +8-12% TTP F1 on cybersecurity text
    """
    import os

    from dotenv import load_dotenv
    load_dotenv()

    out_dir = out_dir or _DATA_DIR
    index_path = out_dir / _INDEX_NAME
    emb_path = out_dir / _EMB_NAME
    meta_path = out_dir / _META_NAME
    manifest_path = out_dir / _MANIFEST_NAME

    model_id = os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2")
    print(f"\n[3/3] Building mitre_embeddings.npy  (model: {model_id})…")

    # Require sentence-transformers + numpy
    try:
        import numpy as np
        import sentence_transformers  # noqa: F401 - only its presence is checked here
    except ImportError as e:
        print(f"  SKIP  Missing dependency: {e}")
        print("        Install with:  pip install sentence-transformers numpy")
        print("        If using the project venv, run:")
        print("          source .venv/bin/activate")
        print("          pip install sentence-transformers numpy")
        print("          python scripts/build_indexes.py --only embeddings")
        return

    # Load mitre_index.json (must already exist — built in step 1)
    if not index_path.exists():
        print("  SKIP  mitre_index.json not found — build the MITRE index first.")
        return

    index = json.loads(index_path.read_text(encoding="utf-8"))
    techniques: list[dict] = index.get("techniques", [])

    if not techniques:
        print("  SKIP  No techniques found in mitre_index.json.")
        return

    # Prepare texts to embed: "Name. Description" or just "Name" if no description
    texts: list[str] = []
    meta: list[dict] = []

    for t in techniques:
        desc  = (t.get("description") or "").strip()
        name  = t["name"]
        text  = f"{name}. {desc}" if desc else name
        texts.append(text)
        meta.append({
            "id":              t["id"],
            "name":            name,
            "domain":          t.get("domain", ""),
            "tactics":         t.get("tactics", []),
            "is_subtechnique": t.get("is_subtechnique", False),
        })

    print(f"  Loading model '{model_id}'…")
    try:
        model = _encoder(model_id)
    except Exception as e:
        print(f"  ERROR  Could not load model '{model_id}': {e}")
        if model_id != "all-MiniLM-L6-v2":
            print("  INFO   Retrying with fallback: all-MiniLM-L6-v2")
            try:
                model = _encoder("all-MiniLM-L6-v2")
                model_id = "all-MiniLM-L6-v2"
            except Exception as e2:
                print(f"  SKIP  Fallback also failed: {e2}")
                return
        else:
            return

    print(f"  Embedding {len(texts)} technique descriptions…")
    embeddings = model.encode(
        texts,
        batch_size=64,
        show_progress_bar=True,
        convert_to_numpy=True,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    np.save(str(emb_path), embeddings)
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, separators=(",", ":")),
                         encoding="utf-8")

    # Write manifest — records which model built this cache so stage2c can detect
    # stale caches when TTP_EMBEDDING_MODEL changes (ADR-004 P1-A), plus the
    # cosine thresholds calibrated for this model so the gate travels with the
    # cache instead of being hardcoded in stage2c (ADR precision §2).
    dims = int(embeddings.shape[1])
    if write_manifest:
        # Keep in sync with pipeline.stage2c_ttp_semantic._MODEL_THRESHOLDS
        _MODEL_THRESHOLDS = {
            "all-MiniLM-L6-v2":            (0.62, 0.48),
            "ehsanaghaei/SecureBERT-Plus": (0.70, 0.58),
        }
        high, medium = _MODEL_THRESHOLDS.get(model_id, (0.62, 0.48))
        manifest = {
            "model": model_id,
            "dims": dims,
            "num_techniques": len(texts),
            "thresholds": {"high": high, "medium": medium},
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    size_mb = emb_path.stat().st_size / 1e6
    print(f"  DONE  shape={embeddings.shape}  dims={dims}")
    print(f"        {emb_path.name}       ({size_mb:.1f} MB)")
    print(f"        {meta_path.name}  ({meta_path.stat().st_size / 1024:.0f} KB)")
    if write_manifest:
        print(f"        {manifest_path.name}  (model={model_id})")


# ---------------------------------------------------------------------------
# Retrieval corpus builder  (ADR-0072 — procedure examples)
# ---------------------------------------------------------------------------

def build_retrieval(bundles: dict[str, Path | None], *, neutralise: bool = True,
                    out_dir: Path | None = None, embed: bool = True) -> None:
    """Build attack_retrieval_corpus.json + attack_retrieval_embeddings.npy.

    Entries: one `description` per active technique (name + full description,
    citations and markup removed) and one `procedure` per distinct `uses`
    example whose target is an active technique.  With `neutralise` (the
    default), the actor, software and campaign names in the procedures become
    placeholders: recall is the same either way on AnnoCTR dev (ADR-0072), and
    the example the selector is shown then names no other report's actor.
    The manifest records the bundles' sha256 and ATT&CK version, the model and
    the options, so a result can always be tied to the corpus it came from.
    `embed=False` writes the corpus only (build_attack_release --skip-embeddings).
    """
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    import os

    from dotenv import load_dotenv

    from pipeline.ttp_retrieval import build_corpus_entries
    load_dotenv()

    out_dir = out_dir or _DATA_DIR
    corpus_path = out_dir / "attack_retrieval_corpus.json"
    emb_path = out_dir / "attack_retrieval_embeddings.npy"
    print(f"\n[retrieval] Building {corpus_path.name} (neutralise names: {neutralise})…")

    # Read each ATT&CK bundle in turn. The sha256 and the collection version of each bundle
    # go into `sources`, for the manifest. The CAPEC bundle is not part of retrieval.
    entries: list[dict] = []
    sources: list[dict] = []
    for key, path in bundles.items():
        if path is None or key == "capec":
            continue
        raw = path.read_bytes()
        objects = json.loads(raw).get("objects", [])
        versions = sorted({o.get("x_mitre_version", "") for o in objects
                           if o.get("type") == "x-mitre-collection"} - {""})
        sources.append({"bundle": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
                        "attack_version": versions[-1] if versions else None})
        entries += build_corpus_entries(objects, _domain_of_key(key), neutralise=neutralise)
    if not entries:
        print("  SKIP  no ATT&CK bundle — nothing to build")
        return
    entries.sort(key=lambda e: (e["id"], e["kind"], e["text"]))

    # The version is a digest of the source hashes and the neutralise option, so the same
    # sources built the same way always get the same version string.
    model_id = os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2")
    digest = hashlib.sha256(json.dumps([s["sha256"] for s in sources]).encode()
                            + (b"neutral" if neutralise else b"raw")).hexdigest()[:12]
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["kind"]] = counts.get(e["kind"], 0) + 1
    manifest = {"version": f"retrieval-{digest}", "model": model_id, "neutralise_names": neutralise,
                "sources": sources, "counts": counts,
                "techniques": len({e["id"] for e in entries})}

    out_dir.mkdir(parents=True, exist_ok=True)
    corpus_path.write_text(json.dumps({"manifest": manifest, "entries": entries},
                                      ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"  {counts} over {manifest['techniques']} techniques → {corpus_path}")

    # The corpus is written first. Embeddings are optional: without `embed`, or when the
    # embedding library is missing, the corpus stays and BM25 retrieval still works.
    if not embed:
        return
    try:
        import numpy as np
        import sentence_transformers  # noqa: F401 - only its presence is checked here
    except ImportError as e:
        print(f"  SKIP  embeddings — missing dependency: {e} (BM25 retrieval still works)")
        return
    model = _encoder(model_id)
    emb = model.encode([e["text"] for e in entries], batch_size=64,
                       show_progress_bar=True, convert_to_numpy=True)
    np.save(str(emb_path), emb.astype(np.float32))
    print(f"  DONE  embeddings {emb.shape} ({model_id}) → {emb_path} "
          f"({emb_path.stat().st_size / 1e6:.1f} MB)")


# ---------------------------------------------------------------------------
# Revoked techniques → their replacement
# ---------------------------------------------------------------------------

def build_revoked(bundles: dict[str, Path | None], out_dir: Path | None = None,
                  names_from: tuple[str, ...] = ("enterprise",)) -> None:
    """Build attack_revoked.json (in `out_dir`, default pipeline/data/): each
    revoked ATT&CK technique id and the active id its `revoked-by` chain ends on.

    The MITRE index leaves revoked techniques out, so an id a report still
    writes (T1562, revoked for T1685 in 2026) used to be resolved by its name
    instead, and "Impair Defenses" now only names the Mobile technique T1629.

    `revoked_by` covers every bundle given: the ids of the three domains do not
    overlap (issue #979).  `names` is read from the bundles keyed in `names_from`
    only, Enterprise by default (mitre_db.revoked_names): the active names of
    those bundles are the ones that hide a revoked name, so a Mobile name such as
    "Impair Defenses" (T1629) does not hide the revoked Enterprise name (#464).
    """
    out_dir = out_dir or _DATA_DIR
    revoked_path = out_dir / _REVOKED_NAME
    print("\n[revoked] Building attack_revoked.json…")
    revoked_by: dict[str, str] = {}
    revoked_names: dict[str, str] = {}
    active_names: set[str] = set()
    sources: dict[str, str] = {}
    for key, path in bundles.items():
        if path is None or key == "capec":
            continue
        named = key in names_from
        objects = _load_bundle(path)
        sources[path.name] = max((o.get("modified", "") for o in objects), default="")
        ext: dict[str, str] = {}
        names: dict[str, str] = {}
        active: set[str] = set()
        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            for ref in obj.get("external_references", []):
                if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                    if ref.get("external_id"):
                        ext[obj["id"]] = ref["external_id"]
                    break
            names[obj["id"]] = (obj.get("name") or "").strip().lower()
            if obj["id"] in ext and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
                active.add(obj["id"])
                if named:
                    active_names.add(names[obj["id"]])
        edges = {o["source_ref"]: o["target_ref"] for o in objects
                 if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"
                 and o.get("source_ref") in ext and o.get("target_ref") in ext}
        for src in edges:
            seen, cur = {src}, edges[src]
            while cur in edges and cur not in seen:      # follow the chain
                seen.add(cur)
                cur = edges[cur]
            if cur in active:
                revoked_by[ext[src]] = ext[cur]
                if named and names.get(src):
                    revoked_names[names[src]] = ext[cur]
    # A revoked name another active technique of the names' bundles still bears
    # keeps resolving to that one.
    names_out = {n: i for n, i in sorted(revoked_names.items()) if n and n not in active_names}
    out_dir.mkdir(parents=True, exist_ok=True)
    revoked_path.write_text(json.dumps({"sources": sources, "revoked_by": dict(sorted(revoked_by.items())),
                                        "names": names_out}, indent=1) + "\n", encoding="utf-8")
    print(f"  DONE  {len(revoked_by)} revoked techniques → {revoked_path.name}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--enterprise", type=Path, help="Path to enterprise-attack.json")
    parser.add_argument("--mobile",     type=Path, help="Path to mobile-attack.json")
    parser.add_argument("--ics",        type=Path, help="Path to ics-attack.json")
    parser.add_argument("--capec",      type=Path, help="Path to stix-capec.json")
    parser.add_argument(
        "--only", choices=["mitre", "gazetteer", "embeddings", "relationships", "revoked",
                           "retrieval"],
        help="Rebuild only the specified index (`retrieval` is never built by default)",
    )
    parser.add_argument("--keep-names", action="store_true",
                        help="retrieval: keep actor/software/campaign names in procedures "
                             "(default: replaced by placeholders)")
    parser.add_argument("--retrieval-out", type=Path,
                        help="retrieval: write the corpus here instead of pipeline/data/ "
                             "(default: --out-dir)")
    parser.add_argument("--out-dir", type=Path,
                        help="write every index here instead of pipeline/data/")
    parser.add_argument("--capec-index", type=Path,
                        help="mitre: without a CAPEC bundle, take the CAPEC techniques of this "
                             "mitre_index.json")
    args = parser.parse_args()
    out_dir = args.out_dir or _DATA_DIR

    # Resolve bundle paths
    bundles: dict[str, Path | None] = {
        "enterprise": args.enterprise or _find_bundle("enterprise"),
        "mobile":     args.mobile     or _find_bundle("mobile"),
        "ics":        args.ics        or _find_bundle("ics"),
        "capec":      args.capec      or _find_bundle("capec"),
    }
    # A bundle a search directory handed over must match the sha256 the output
    # track's manifest pins, when there is one (security review of #976).
    for path in bundles.values():
        if path is not None:
            check_bundle_sha(path, out_dir)

    print("cti-to-stix — Index Builder")
    print("=" * 42)
    for key, path in bundles.items():
        status = str(path) if path else "NOT FOUND"
        print(f"  {key:12s}: {status}")
    print()

    if not any(bundles.values()):
        print("ERROR: No MITRE bundle files found.")
        print()
        print("Download them from:  https://github.com/mitre/cti")
        print("Then place them in one of:")
        for d in _DEFAULT_SEARCH_DIRS:
            print(f"  {d}")
        print()
        print("Or pass paths explicitly:")
        print("  python scripts/build_indexes.py --enterprise /path/to/enterprise-attack.json")
        sys.exit(1)

    # Auto-discovery does not look in data/attack-stix/v<release>/, where the Mobile and ICS bundles
    # are: without them the corpus would be rewritten Enterprise-only (issue #979).
    if args.only == "retrieval":
        missing = [key for key in ("mobile", "ics") if bundles[key] is None]
        if missing:
            print(f"ERROR: --only retrieval needs the {' and '.join(missing)} bundle(s), none was found. "
                  "Pass --mobile and --ics (a release's bundles are under data/attack-stix/v<release>/).",
                  file=sys.stderr)
            sys.exit(1)

    out_dir.mkdir(parents=True, exist_ok=True)

    only = args.only
    if only is None or only == "mitre":
        build_mitre_index(bundles, out_dir, args.capec_index)
    if only is None or only == "gazetteer":
        build_gazetteer(bundles, out_dir)
    if only is None or only == "embeddings":
        # ADR-0087: the default track has no manifest. The model is read after the .env file is
        # loaded, as build_embeddings does, so the flag names the model that build_embeddings uses.
        from dotenv import load_dotenv
        load_dotenv()
        model_id = os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2")
        build_embeddings(bundles, out_dir, write_manifest=model_id != "all-MiniLM-L6-v2")
    if only is None or only == "relationships":
        build_attack_relationships(bundles, out_dir)
    if only is None or only == "revoked":
        # The three domains for the ids (issue #979); the names are Enterprise's (build_revoked),
        # so a Mobile or ICS active name does not hide a revoked Enterprise name ("Impair
        # Defenses", issue #464).
        build_revoked(bundles, out_dir)
    if only == "retrieval":
        build_retrieval(bundles, neutralise=not args.keep_names,
                        out_dir=args.retrieval_out or out_dir)

    print()
    print("Done.  Index files written to:", out_dir)


if __name__ == "__main__":
    main()
