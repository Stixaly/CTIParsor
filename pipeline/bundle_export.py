"""What the export stamps into a bundle, and the export-mode plumbing (ADR-0111, #929/#930).

Stage 4 maps rows to STIX objects; the *export* (the API's finalize and download
routes) then stamps the serialized bundle with what the review knows, so a
downloaded file says on its own:

* `x_ctiparsor_review_status` on every object built from a review row —
  `human` | `automatic` | `unreviewed` (pipeline.decisions.review_class);
* `x_ctiparsor_export_mode` on the Report — the mode this bundle was exported
  in (`all` | `reviewed_only` | `human_only`);
* `x_ctiparsor_review_summary` on the Report — the job's rows per state at
  build time (accepted / rejected / pending / held, entities and
  relationships);
* `x_ctiparsor_validation` on the Report — Stage 5's verdict for this bundle
  (validated / unverified / unknown / invalid), written after the verdict is
  known (issue #930, ADR-0111 option A: the HTTP behaviour is unchanged);
* `confidence` on every SDO built from a review row — the ADR-0144 value computed
  from the row (review decision, source, mentions). OpenCTI applies an import's
  change only when the applied confidence, min(the import's confidence, the
  importing user's maximum), is at least the stored object's (ADR-0090 §6), so a
  bundle exported without a confidence would get the user's maximum and could
  rewrite an analyst-curated object; with one, a less sure bundle cannot. Objects
  kept from a baseline ship as received, confidence included (ADR-0090 I2).

Stamping happens on the serialized JSON, after Stage 4, so Stage 4's reference
surface (contract/stix.json) does not move.  A stored bundle from before this
module exists is stamped on the fly by the download route with the stored
verdict (or `unknown`) and the stored export mode, so every served file is
self-describing.

`drop_unread_objects` is the human-only guarantee: Stage 4 also builds objects no
review row carries (targeted sectors, embedded rules, inferred edges…), which
nobody can have accepted, so they leave that export.

`drop_dangling_refs` is the reviewed-only guarantee (ADR-0111 §4): in mode
`reviewed_only` the unreviewed rows are filtered before Stage 4, and this
sweep drops anything that would still reference a missing id — an SRO's ends,
any `object_refs` — recording each drop in the ledger with reason
`dangling_ref`, so a reviewed-only bundle has no dangling reference.
"""
from __future__ import annotations

import json
from typing import Any

from pipeline import decisions
from pipeline.object_mentions import mentions_from_json

# The verdicts a bundle can carry (x_ctiparsor_validation and the
# X-Bundle-Validation header): Stage 5's three, plus `unknown` for a stored
# bundle built before the verdict was recorded.
BUNDLE_VALIDATIONS: tuple[str, ...] = ("validated", "unverified", "unknown", "invalid")

# ── ADR-0144 (#1149): the confidence stamped on exported SDOs ─────────────
#
# OpenCTI's upsert applies an import's change to a stored object only when the
# applied confidence — min(the import's confidence, the importing user's
# maximum) — is at least the stored object's confidence (ADR-0090 §6). An SDO
# exported without a confidence gets the importing user's maximum applied, so a
# high-ceiling import (admin: 100) renames, re-describes and re-aliases an
# object an analyst curated at 90 — measured live on OpenCTI 7.261215.0
# (ADR-0144 §Measurement). Every SDO the export builds from a review row now
# carries a confidence of its own, so the less sure bundle loses.

#: STIX 2.1 SDO types: the only objects a confidence is stamped on. SROs already
#: carry Stage 4's score; SCOs, sightings and marking-definitions never get one.
SDO_TYPES: frozenset[str] = frozenset({
    "attack-pattern", "campaign", "course-of-action", "identity", "incident",
    "indicator", "infrastructure", "intrusion-set", "location", "malware", "note",
    "opinion", "report", "threat-actor", "tool", "vulnerability",
})

#: A row an analyst accepted on its own (decision_origin human/human_bulk): the
#: one source allowed above the auto-accept tier — a person vouched for the name.
HUMAN_SDO_CONFIDENCE = 95
#: Defensive floor for a rejected row (such a row does not ship, ADR-0082).
REJECTED_SDO_CONFIDENCE = 10
#: Deterministic ATT&CK dictionaries: the name is a known object, spelled as
#: the dictionary spells it.
DICTIONARY_SOURCES: frozenset[str] = frozenset({"gazetteer", "cyner"})
DICTIONARY_BASE = 80
#: Every non-human cap sits below AUTO_ACCEPT_LEVEL (0.90), the same policy
#: ADR-0134 applies to inferred edges.
DICTIONARY_CAP = 89
LLM_BASE = 50
LLM_CAP = 69
#: An LLM name with no mention in the report text: "no proof" (#966).
LLM_UNCITED = 30
OTHER_BASE = 40
OTHER_CAP = 59
#: +5 per mention of the value in the report's original text.
MENTION_STEP = 5


def _row_get(row: Any, key: str) -> Any:
    """`row[key]` for a dict or a sqlite3.Row, None when the column is absent
    (a row stored before the column existed)."""
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def sdo_confidence(row: Any) -> int:
    """The ADR-0144 confidence (0-100) of the SDO an `entities` row ships as.

    The review decision first (a human acceptance: 95, a rejection: 10), else
    the row's `source` raised by MENTION_STEP per mention of the value in the
    report (`mentions_json`), capped per source below the auto-accept tier. A
    bounded policy value on OpenCTI's 0-100 axis — not a measured probability
    (#934, ADR-0134)."""
    accepted = _row_get(row, "accepted")
    origin = _row_get(row, "decision_origin")
    if accepted == 1 and origin in decisions.HUMAN_ORIGINS:
        return HUMAN_SDO_CONFIDENCE
    if accepted == 0:
        return REJECTED_SDO_CONFIDENCE
    source = str(_row_get(row, "source") or "").strip().lower()
    mentions = len(mentions_from_json(_row_get(row, "mentions_json")))
    if source in DICTIONARY_SOURCES:
        value = min(DICTIONARY_CAP, DICTIONARY_BASE + MENTION_STEP * mentions)
    elif source == "llm":
        value = LLM_UNCITED if mentions == 0 else min(LLM_CAP, LLM_BASE + MENTION_STEP * mentions)
    else:
        value = min(OTHER_CAP, OTHER_BASE + MENTION_STEP * mentions)
    return max(0, min(100, value))


def sdo_confidence_map(ledger: dict, entity_rows: list) -> dict[str, int]:
    """STIX id → ADR-0144 confidence, for every ledger entity that became an
    object (`emitted`/`merged`) and matches a shipping row — the same
    (value, entity_type) matching as the review-class map, with a fallback on
    the value alone. Several rows merged onto one id (an alias merge) keep the
    highest confidence: the best-sourced row vouches for the object."""
    by_key: dict[tuple[str, str], int] = {}
    by_value: dict[str, int] = {}
    for r in entity_rows:
        conf = sdo_confidence(r)
        value = str(_row_get(r, "value") or "").lower()
        key = (value, str(_row_get(r, "entity_type") or ""))
        by_key[key] = max(by_key.get(key, 0), conf)
        by_value[value] = max(by_value.get(value, 0), conf)
    out: dict[str, int] = {}
    for e in ledger.get("entities", []):
        if not isinstance(e, dict) or e.get("outcome") not in ("emitted", "merged"):
            continue
        sid = e.get("stix_id")
        if not isinstance(sid, str) or not sid:
            continue
        value = str(e.get("value") or "").lower()
        row_conf = by_key.get((value, str(e.get("entity_type") or "")), by_value.get(value))
        if row_conf is not None:
            out[sid] = max(out.get(sid, 0), row_conf)
    return out

# Custom properties this module writes (docs/stix-output.md).
PROP_REVIEW_STATUS = "x_ctiparsor_review_status"
PROP_EXPORT_MODE = "x_ctiparsor_export_mode"
PROP_REVIEW_SUMMARY = "x_ctiparsor_review_summary"
PROP_VALIDATION = "x_ctiparsor_validation"

# Ledger reasons for what the reviewed-only mode left out.
REASON_NOT_REVIEWED = "not_reviewed"
REASON_DANGLING = "dangling_ref"

# Precedence when one STIX id carries several rows (an alias merge): the most
# reviewed class wins.
_CLASS_RANK = {decisions.REVIEW_HUMAN: 0, decisions.REVIEW_AUTOMATIC: 1,
               decisions.REVIEW_UNREVIEWED: 2}


def stored_export_mode(build_json: str | None) -> str | None:
    """The export mode a stored build record names, or None when it names none
    (a bundle built before ADR-0111, or a run's own bundle)."""
    if not build_json:
        return None
    try:
        record = json.loads(build_json)
    except ValueError:
        return None
    mode = record.get("export_mode") if isinstance(record, dict) else None
    return mode if mode in decisions.REVIEW_EXPORT_MODES else None


def resolve_export_mode(mode: str | None, build_json: str | None = None) -> str:
    """The mode to build in: the caller's explicit `mode`, else the stored
    bundle's mode (the per-report setting sticks), else the installation
    default `EXPORT_MODE` (`all`)."""
    if mode is not None:
        if mode not in decisions.REVIEW_EXPORT_MODES:
            raise ValueError(f"unknown export mode {mode!r}; known: {', '.join(decisions.REVIEW_EXPORT_MODES)}")
        return mode
    return stored_export_mode(build_json) or decisions.export_mode_from_env()


_STATE_COUNT_SQL = (
    "SELECT "
    "COUNT(*) FILTER (WHERE accepted = 1) AS accepted, "
    "COUNT(*) FILTER (WHERE accepted = 0) AS rejected, "
    "COUNT(*) FILTER (WHERE accepted IS NULL AND held_reason IS NULL) AS pending, "
    "COUNT(*) FILTER (WHERE accepted IS NULL AND held_reason IS NOT NULL) AS held "
    "FROM {table} WHERE job_id=?"
)
_STATE_KEYS = ("accepted", "rejected", "pending", "held")


def review_counts(conn, job_id: str) -> dict:
    """The job's rows per review state, as the Report's `x_ctiparsor_review_summary`
    carries them: {"entities": {accepted, rejected, pending, held},
    "relationships": {…}}."""
    out: dict[str, dict[str, int]] = {}
    for table, key in (("entities", "entities"), ("relationships", "relationships")):
        row = conn.execute(_STATE_COUNT_SQL.format(table=table), (job_id,)).fetchone()
        out[key] = {k: int(row[k] or 0) for k in _STATE_KEYS}
    return out


def status_map_from_ledger(ledger: dict, entity_rows: list, rel_rows: list) -> dict[str, str]:
    """STIX id → review class, for every object the ledger tied to a review row.

    Entity entries are keyed by (value, entity_type) and relationship entries
    by (source, verb, target); both are matched against the rows that were read
    for the build.  An id several rows merged onto keeps the most reviewed
    class (human over automatic over unreviewed).

    The same rows give each emitted SDO its ADR-0144 export confidence: it is
    computed here and recorded on the ledger entry as `sdo_confidence`, where
    `stamp_export_props` reads it (the ledger is the channel the build's rows
    reach the stamping through — it is stored with the build)."""
    ent_class = {(r["value"].lower(), r["entity_type"]): decisions.review_class(r)
                 for r in entity_rows}
    rel_class = {(r["source_value"].lower(), r["relationship_type"], r["target_value"].lower()):
                 decisions.review_class(r)
                 for r in rel_rows}
    conf_map = sdo_confidence_map(ledger, entity_rows)
    for e in ledger.get("entities", []):
        if isinstance(e, dict) and isinstance(e.get("stix_id"), str) and e["stix_id"] in conf_map:
            e["sdo_confidence"] = conf_map[e["stix_id"]]
    out: dict[str, str] = {}

    def _keep(stix_id: str | None, cls: str | None) -> None:
        if not stix_id or not cls:
            return
        if stix_id not in out or _CLASS_RANK[cls] < _CLASS_RANK[out[stix_id]]:
            out[stix_id] = cls

    for e in ledger.get("entities", []):
        if e.get("stix_id") and e.get("outcome") in ("emitted", "merged"):
            _keep(e["stix_id"], ent_class.get((str(e["value"]).lower(), e["entity_type"])))
    for r in ledger.get("relationships", []):
        if r.get("stix_id"):
            _keep(r["stix_id"], rel_class.get((str(r["source_value"]).lower(), r["relationship_type"],
                                               str(r["target_value"]).lower())))
    return out


def stamp_export_props(doc: dict, *, mode: str, verdict: str | None = None,
                       summary: dict | None = None, status_map: dict[str, str] | None = None,
                       ledger: dict | None = None) -> dict:
    """Write ADR-0111's properties into a serialized bundle (in place, returned).

    Per object: `x_ctiparsor_review_status` when its id is in `status_map` —
    except objects kept from a baseline, which ship as received (ADR-0090
    invariant I2).  `confidence` (ADR-0144, #1149) when the ledger tied the
    object to a review row (`sdo_confidence`, attached by
    `status_map_from_ledger`) and the object is an SDO — again except baseline
    objects: a received confidence is never touched in enrich mode (ADR-0090
    I2).  On every Report: `x_ctiparsor_export_mode`, always;
    `x_ctiparsor_review_summary` when given; `x_ctiparsor_validation` when the
    verdict is known (it is stamped in a second pass, once Stage 5 has judged
    the bundle).  A Report kept from a baseline is skipped too (same invariant
    I2): a re-issued Report (ledger origin `baseline_report_upsert`, the ADR-0093
    precedent) is not in `baseline_ids` and is stamped."""
    baseline_ids = {oid for oid, rec in (ledger or {}).get("objects", {}).items()
                    if isinstance(rec, dict) and rec.get("origin") == "baseline"}
    conf_map = {e["stix_id"]: e["sdo_confidence"]
                for e in (ledger or {}).get("entities", [])
                if isinstance(e, dict) and isinstance(e.get("stix_id"), str)
                and isinstance(e.get("sdo_confidence"), int) and not isinstance(e["sdo_confidence"], bool)}
    for obj in doc.get("objects", []):
        if not isinstance(obj, dict):
            continue
        oid = obj.get("id")
        if not isinstance(oid, str):
            # A malformed id (list, dict, …) is unhashable: testing it against the
            # id sets would raise TypeError and turn the serving into a 500.  The
            # object is simply not stampable (#1098) — as GET /navigator already
            # ignores malformed report ids.
            continue
        if status_map and oid in status_map and oid not in baseline_ids:
            obj[PROP_REVIEW_STATUS] = status_map[oid]
        if (oid in conf_map and oid not in baseline_ids
                and obj.get("type") in SDO_TYPES):
            obj["confidence"] = conf_map[oid]
        if obj.get("type") == "report" and oid not in baseline_ids:
            obj[PROP_EXPORT_MODE] = mode
            if summary is not None:
                obj[PROP_REVIEW_SUMMARY] = summary
            if verdict is not None:
                obj[PROP_VALIDATION] = verdict
    return doc


def _ledger_removed(ledger: dict, stix_id: Any, kind: Any, reason: str, **info: Any) -> None:
    entry = {"stix_id": stix_id, "kind": kind, "reason": reason}
    entry.update({k: v for k, v in info.items() if v is not None})
    ledger.setdefault("removed", []).append(entry)


def _cut_dangling_refs(node: Any, ids: set, path: str, dangling: list) -> None:
    """Cut, in place, every reference naming an id not in `ids`, at any depth:
    a scalar key ending in `_ref` is removed, a list key ending in `_refs` is
    filtered.  Like baseline_stix.iter_refs, any key ending in `_ref`/`_refs`
    is a reference wherever it sits — `network-traffic.src_ref`/`dst_ref`,
    `resolves_to_refs`, `sample_refs`, and inside `extensions` at any depth.
    Appends `(path, [missing refs])` to `dangling`."""
    if isinstance(node, dict):
        for key in list(node):
            v = node[key]
            p = f"{path}.{key}" if path else key
            if key.endswith("_ref") and isinstance(v, str):
                if v and v not in ids:
                    dangling.append((p, [v]))
                    del node[key]
            elif key.endswith("_refs") and isinstance(v, list):
                missing = [r for r in v if isinstance(r, str) and r and r not in ids]
                if missing:
                    dangling.append((p, missing))
                    node[key] = [r for r in v if not (isinstance(r, str) and r and r not in ids)]
            else:
                _cut_dangling_refs(v, ids, p, dangling)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _cut_dangling_refs(item, ids, f"{path}[{i}]", dangling)


def drop_dangling_refs(doc: dict, ledger: dict) -> dict:
    """Drop every object that references an id not in the bundle, and cut the
    dangling refs out of every reference field — any key ending in `_ref` or
    `_refs`, at any depth — until nothing changes.  Each drop or cut is recorded
    in `ledger["removed"]` with reason `dangling_ref` and the missing refs.

    A relationship SRO with a missing end is dropped whole; an object left with
    no `object_refs` at all goes too (a Report keeps its remaining refs); a
    `granular_markings` entry that loses its `marking_ref` goes whole.  Objects
    kept from a baseline ship as received (ADR-0090 invariant I2, same as the
    stamping): the sweep does not touch them — their references were checked at
    intake.

    In mode `reviewed_only` this is the last line of the no-dangling-reference
    guarantee — the row filter and the refused triples should already have made
    it a no-op."""
    baseline_ids = {oid for oid, rec in (ledger or {}).get("objects", {}).items()
                    if isinstance(rec, dict) and rec.get("origin") == "baseline"}
    while True:
        # Only string ids join the set: a malformed id (list, dict, …) is unhashable
        # and would raise TypeError here, turning the export into a 500 (#1098).
        ids = {o["id"] for o in doc.get("objects", [])
               if isinstance(o, dict) and isinstance(o.get("id"), str) and o["id"]}
        kept: list = []
        changed = False
        for obj in doc.get("objects", []):
            if not isinstance(obj, dict):
                kept.append(obj)
                continue
            oid = obj.get("id")
            if isinstance(oid, str) and oid in baseline_ids:
                kept.append(obj)      # ADR-0090 I2: ship as received
                continue
            if obj.get("type") == "relationship":
                edge_dangling = [(f, [obj[f]]) for f in ("source_ref", "target_ref")
                                 if isinstance(obj.get(f), str) and obj[f] and obj[f] not in ids]
                if edge_dangling:
                    # An edge with a missing end says nothing: it goes whole.
                    _ledger_removed(ledger, oid, "relationship", REASON_DANGLING,
                                    missing_refs=sorted({r for _, rs in edge_dangling for r in rs}),
                                    fields=sorted({p for p, _ in edge_dangling}))
                    changed = True
                    continue
            markings = obj.get("granular_markings")
            lost_marking: set = set()
            if isinstance(markings, list):
                for i, e in enumerate(markings):
                    if (isinstance(e, dict) and isinstance(e.get("marking_ref"), str)
                            and e["marking_ref"] and e["marking_ref"] not in ids):
                        lost_marking.add(i)
            dangling: list = []
            _cut_dangling_refs(obj, ids, "", dangling)
            if lost_marking and isinstance(markings, list):
                entries = [e for i, e in enumerate(markings) if i not in lost_marking]
                changed = True
                if entries:
                    obj["granular_markings"] = entries
                else:
                    obj.pop("granular_markings", None)
            drop_object = (any(p.endswith("object_refs") for p, _ in dangling)
                           and obj.get("object_refs") == []
                           and obj.get("type") != "report")
            if dangling:
                _ledger_removed(ledger, oid, obj.get("type"), REASON_DANGLING,
                                missing_refs=sorted({r for _, rs in dangling for r in rs}),
                                fields=sorted({p for p, _ in dangling}))
                changed = True
            if not drop_object:
                kept.append(obj)
        doc["objects"] = kept
        if not changed:
            return doc


# The ledger origins an object of a `human_only` export may have.  The rows were
# filtered before Stage 4, so `entity` and `extracted` come from a row a person
# accepted; the others are derived from such a row one for one, or describe the
# bundle itself.  A baseline origin is the analyst's own object (ADR-0090).
_HUMAN_ONLY_ORIGINS = frozenset({
    "entity", "extracted", "ioc_indicator", "ioc_based_on", "network_traffic_endpoint",
    "report", "source_artifact", "author_identity", "marking",
})


def drop_unread_objects(doc: dict, ledger: dict, status_map: dict[str, str]) -> dict:
    """Drop from a `human_only` export every object that no accepted row carries
    and that says something about the report: an inferred or pinned edge, a
    targeted sector or country, a remediation, an embedded rule, an IoC
    association.  An end of a relationship the analyst accepted stays: "APT29
    targets France" needs its France.  Each is recorded in `ledger["removed"]` with reason
    `not_reviewed`.  Run before drop_dangling_refs, which cuts what pointed at them."""
    objects = ledger.get("objects", {})
    read_ends = {obj.get(end) for obj in doc.get("objects", [])
                 if obj.get("type") == "relationship" and status_map.get(obj.get("id")) == decisions.REVIEW_HUMAN
                 for end in ("source_ref", "target_ref")}
    kept = []
    for obj in doc.get("objects", []):
        oid = obj.get("id")
        origin = str((objects.get(oid) or {}).get("origin") or "")
        if (origin in _HUMAN_ONLY_ORIGINS or origin.startswith("baseline")
                or status_map.get(oid) == decisions.REVIEW_HUMAN
                or (oid in read_ends and obj.get("type") != "relationship")):
            kept.append(obj)
        else:
            _ledger_removed(ledger, oid, obj.get("type"), REASON_NOT_REVIEWED,
                            name=obj.get("name"), origin=origin or None)
    doc["objects"] = kept
    return doc


def drop_empty_reports(doc: dict, ledger: dict) -> dict:
    """Drop a Report the export left with nothing to reference: STIX requires a
    non-empty `object_refs`, so keeping it would make the whole file invalid.
    Same outcome as Stage 4, which builds no Report for an empty bundle
    (ADR-0111, known limit).  A baseline Report ships as received."""
    objects = ledger.get("objects", {})
    kept = []
    for obj in doc.get("objects", []):
        if (obj.get("type") == "report" and not obj.get("object_refs")
                and (objects.get(obj.get("id")) or {}).get("origin") != "baseline"):
            _ledger_removed(ledger, obj.get("id"), "report", REASON_NOT_REVIEWED, name=obj.get("name"))
        else:
            kept.append(obj)
    doc["objects"] = kept
    return doc


def _row_exclusion_reason(row: Any) -> str:
    """Why this row is left out of a `reviewed_only` or `human_only` export:
    rejected, held for review, or simply not read by anyone (the reason strings are stage4b's)."""
    from pipeline.stage4b_graph_completion import HELD_FOR_REVIEW, NOT_REVIEWED, REJECTED_BY_ANALYST
    if row["accepted"] == 0:
        return REJECTED_BY_ANALYST
    if row["accepted"] is None and row["held_reason"]:
        return HELD_FOR_REVIEW
    return NOT_REVIEWED


def record_mode_exclusions(ledger: dict, excluded_entity_rows: list, excluded_rel_rows: list) -> None:
    """Record in the ledger every row the export mode left out: entities as a
    `dropped` entry, relationships as a dropped entry (their refused triple is
    recorded separately, by Stage 4), each with its reason — `not_reviewed` for
    a row nobody read, the refusal reason otherwise.  Only the `reviewed_only` and
    `human_only` modes call this — mode `all` leaves the ledger exactly as it was."""
    for row in excluded_entity_rows:
        ledger.setdefault("entities", []).append({
            "value": row["value"], "entity_type": row["entity_type"],
            "outcome": "dropped", "reason": _row_exclusion_reason(row),
        })
    for row in excluded_rel_rows:
        ledger.setdefault("relationships", []).append({
            "source_value": row["source_value"], "relationship_type": row["relationship_type"],
            "target_value": row["target_value"], "outcome": "dropped",
            "reason": _row_exclusion_reason(row), "changes": [],
        })


PROP_SIZE_BYTES = "x_ctiparsor_size_bytes"


def omit_attachments(doc: dict) -> dict:
    """Replace the base64 of every attached file by its size in bytes (in place,
    returned): `payload_bin` of an artifact, `data` of each `x_opencti_files`
    entry (#1405).  For display only: the result is not a bundle to import."""
    def shrink(holder: dict, key: str) -> None:
        value = holder.get(key)
        if isinstance(value, str):
            del holder[key]
            value = "".join(value.split())     # an analyst's bundle may wrap its base64
            holder[PROP_SIZE_BYTES] = len(value) * 3 // 4 - value[-2:].count("=")

    objects = doc.get("objects")
    for obj in objects if isinstance(objects, list) else []:
        if not isinstance(obj, dict):
            continue
        shrink(obj, "payload_bin")
        files = obj.get("x_opencti_files")
        for entry in files if isinstance(files, list) else []:
            if isinstance(entry, dict):
                shrink(entry, "data")
    return doc
