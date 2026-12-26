"""funnel: pertes et bruit par étape et par couche, d'un run contre son gold.

Issue #967, ADR-0109.  For every layer (entities, IoCs, techniques, relations)
and every document of a run, two tables against the gold:

- **pertes** — a gold element absent from the run's output: the last stage where
  it existed and the reason it disappeared (jamais proposé, filtré 3b, non
  vérifié 3d / non retenu 3f, retiré ADR-0091, perdu au mappage, écart de
  normalisation, hors taxonomie ATT&CK);
- **bruit** — an output element absent from the gold: the stage and source that
  introduced it, and the barriers it passed.

Both tables are built from the two journals the pipeline already writes — the
stage report and the mapping ledger, both stored in every run record since #967
— plus the run's own predictions (evaluation.__main__._predictions).  Nothing is
journalled twice: a stage that removed without a trace (Stage 3b's hallucination
filter) now records its removals in the stage report, and
pipeline.funnel.audit_removals fails on any removal left without a reason.

Each row carries the element's "trace": the stages that proposed, modified,
merged, kept or removed it, with the reason.  Techniques are compared at parent
level (T1566.001 meets T1566), as ttp-errors and the score do; entities by
normalised surface forms (a gold label or alias meets the prediction); IoCs by
(type, refanged normalised value); relations by normalised (source, type, target).

The command (python -m evaluation funnel) writes funnel.json beside the run and
prints the tables; --markdown writes them for docs/eval/.  funnel-compare diffs
two funnel reports line by line.  Without a gold, the same journals give the
per-stage volumes (pipeline.funnel.stage_volumes), served by the API and shown
on the report page.
"""
from __future__ import annotations

from typing import Any, Callable

from evaluation import metrics
from evaluation.inhouse import ENTITY_LAYER_TYPES, HOST_ARTIFACT_IOC_TYPES, IOC_TYPES, _ioc_norm, stated_relations
from pipeline.funnel import aggregate_volumes, audit_removals, stage_of_source, stage_volumes

LAYERS = ("entities", "iocs", "techniques", "relations")

# The causes of a perte, as the issue names them.  "cause" is the stable key
# (funnel-compare diffs it); "reason" is the free text (ledger reason, review
# reason, the predicted form of a normalisation gap).
CAUSE_NEVER_PROPOSED = "jamais_proposé"
CAUSE_FILTERED_3B = "filtré_3b"
CAUSE_FILTERED_2 = "filtré_2"
CAUSE_NOT_VERIFIED_3D = "non_vérifié_3d"
CAUSE_NOT_SELECTED_3F = "non_retenu_3f"
CAUSE_REMOVED_ADR0091 = "retiré_adr0091"
CAUSE_LOST_AT_MAPPING = "perdu_au_mappage"
CAUSE_NORMALIZATION_GAP = "écart_de_normalisation"
CAUSE_OUT_OF_TAXONOMY = "hors_taxonomie"

# Ledger reason -> cause, for the mapping stage.  ADR-0091's "ambiguous_name"
# gets its own cause; every other mapping removal is a loss at the mapping.
_LEDGER_CAUSE = {"ambiguous_name": CAUSE_REMOVED_ADR0091}

# STIX SCO type -> gold IoC type (evaluation.bundle._SCO_TYPE), so the values of
# bundle_indicated compare with the predicted IoCs' keys.
_STIX_TO_GOLD = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain", "url": "url",
                 "email-addr": "email", "mac-addr": "mac_addr", "mutex": "mutex", "process": "command_line",
                 "windows-registry-key": "registry_key", "autonomous-system": "asn", "file": "file"}


def _norm(v: Any) -> str:
    return " ".join(str(v).lower().split())


# ── Gold, per set ────────────────────────────────────────────────────────────

def annoctr_gold(doc) -> dict:
    """One AnnoCTR document as {layer: [gold elements]}; techniques keep their
    raw gold ids (canonicalised later, with the run's release)."""
    out: dict[str, list[dict]] = {}
    if "cyber" in doc.layers:
        out["techniques"] = [{"element": gid, "kinds": sorted(kinds)}
                             for gid, kinds in sorted(doc.technique_kinds().items())]
    types = set(doc.evaluable()["entity_types"])
    ents = [{"key": (e.etype, _norm(e.label)), "element": e.label, "type": e.etype,
             "forms": metrics.norm_forms([e.label, *e.surfaces])}
            for e in doc.entities.values() if e.etype in types]
    if ents:
        out["entities"] = ents
    return out


def inhouse_gold(doc) -> dict:
    """One in-house report as {layer: [gold elements]}, only for the annotated
    layers (an absent annotation is not an absent fact)."""
    g = doc.gold
    out: dict[str, list[dict]] = {}
    if "iocs" in doc.layers:
        out["iocs"] = [{"key": _ioc_norm(i["type"], i["value"]), "element": f'{i["type"]} {i["value"]}'}
                       for i in g.get("iocs", [])]
    if "entities" in doc.layers:
        out["entities"] = [{"key": (e["type"], _norm(e["value"])), "element": e["value"],
                            "type": e["type"],
                            "forms": metrics.norm_forms([e["value"], *e.get("aliases", [])])}
                           for e in g.get("entities", [])]
    if "techniques" in doc.layers:
        kinds: dict[str, set[str]] = {}
        for t in g.get("techniques", []):
            kinds.setdefault(str(t["id"]).upper(), set()).add(t.get("kind", "explicit"))
        out["techniques"] = [{"element": gid, "kinds": sorted(ks)} for gid, ks in sorted(kinds.items())]
    if "relations" in doc.layers:
        # Stated relations only (issue #933): enrichments are scored in
        # relations.with_enrichment, not in the primary metric the funnel reports.
        out["relations"] = [{"key": metrics.norm_triple((r["source"], r["type"], r["target"])),
                             "element": f'{r["source"]} {r["type"]} {r["target"]}'}
                            for r in stated_relations(g)]
    return out


def annoctr_entity_types(doc) -> list[str]:
    return list(doc.evaluable()["entity_types"])


def inhouse_entity_types(_doc) -> list[str]:
    return sorted(ENTITY_LAYER_TYPES)


# ── Predictions, as views ────────────────────────────────────────────────────

def _stage_entry(pred: dict, stage: str) -> dict:
    for s in pred.get("stages") or []:
        if isinstance(s, dict) and str(s.get("stage")) == stage:
            return s
    return {}


def _dropped_by_3b(pred: dict) -> list[dict]:
    out = []
    for stage in ("3", "3doc"):
        out += [d for d in _stage_entry(pred, stage).get("dropped_by_3b") or [] if isinstance(d, dict)]
    return out


def _discard_examples(pred: dict) -> dict[str, list[str]]:
    entry = _stage_entry(pred, "2").get("discarded_ioc_examples") or {}
    return {str(k): list(v) for k, v in entry.items()}


def _pred_entities(pred: dict, types: set[str]) -> list[dict]:
    out = []
    for e in pred.get("entities") or []:
        t = e.get("type")
        if t not in types:
            continue
        out.append({"type": t, "value": e.get("value", ""), "norm": _norm(e.get("value", "")),
                    "source": e.get("source"), "stage": stage_of_source(e.get("source"))})
    return out


def _pred_iocs(pred: dict, gold_iocs: list[dict]) -> list[dict]:
    scored_types = (IOC_TYPES - HOST_ARTIFACT_IOC_TYPES) | {g["key"][0] for g in gold_iocs}
    out = []
    for e in pred.get("entities") or []:
        if e.get("type") in scored_types:
            t, v = _ioc_norm(e["type"], e.get("value", ""))
            out.append({"key": (t, v), "element": f"{t} {v}", "value": v,
                        "source": e.get("source"), "stage": stage_of_source(e.get("source"))})
    return out


def _pred_techniques(pred: dict, canonical: Callable[[str], str | None]) -> dict:
    def parents(ids) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for i in ids:
            c = canonical(str(i).upper())
            if c:
                out.setdefault(c.split(".", 1)[0], []).append(c)
        return out

    review: dict[str, str] = {}
    for rv in pred.get("ttp_review") or []:
        c = canonical(str(rv.get("mitre_id", "")).upper())
        if c:
            review[c.split(".", 1)[0]] = rv.get("reason") or ""
    return {"parents": parents(pred.get("ttp_ids") or []),
            "candidates": parents(pred.get("ttp_candidates") or []),
            "review": review}


def _pred_relations(pred: dict) -> dict:
    shipped_src = pred.get("bundle_relations")
    shipped = shipped_src if shipped_src is not None else (pred.get("relations") or [])

    def triples(rows) -> dict:
        return {metrics.norm_triple((r.get("source", ""), r.get("type", ""), r.get("target", ""))): r
                for r in rows or []}

    held: dict[tuple, str] = {}
    for h in pred.get("rel_review") or []:
        key = metrics.norm_triple((h.get("source", ""), h.get("type", ""), h.get("target", "")))
        held[key] = h.get("reason") or ""
    return {"shipped": triples(shipped), "proposed": triples(pred.get("relations") or []), "held": held}


def _ledger_entities(ledger: dict | None) -> dict[tuple, list[dict]]:
    idx: dict[tuple, list[dict]] = {}
    for e in (ledger or {}).get("entities") or []:
        if isinstance(e, dict):
            idx.setdefault((_norm(e.get("value", "")), str(e.get("entity_type", "")).lower()), []).append(e)
    return idx


def _ledger_ttps(ledger: dict | None) -> dict[str, list[dict]]:
    idx: dict[str, list[dict]] = {}
    for e in (ledger or {}).get("entities") or []:
        if isinstance(e, dict) and str(e.get("entity_type", "")).lower() == "ttp":
            mid = e.get("mitre_id")
            if mid:
                idx.setdefault(str(mid).upper(), []).append(e)
    return idx


def _ledger_relationships(ledger: dict | None) -> dict[tuple, list[dict]]:
    idx: dict[tuple, list[dict]] = {}
    for r in (ledger or {}).get("relationships") or []:
        if isinstance(r, dict):
            idx.setdefault(metrics.norm_triple((r.get("source_value", ""), r.get("relationship_type", ""),
                                                 r.get("target_value", ""))), []).append(r)
    return idx


def _ledger_cause(reason: str | None) -> str:
    return _LEDGER_CAUSE.get(str(reason or ""), CAUSE_LOST_AT_MAPPING)


# ── One element's trace ──────────────────────────────────────────────────────

def _trace_entity(g: dict, p: dict | None, ledger_idx: dict, dropped_3b: set[str]) -> list[dict]:
    trace = []
    if p is not None:
        trace.append({"stage": p["stage"], "event": "proposé", "source": p.get("source")})
    if g["key"][1] in dropped_3b:
        trace.append({"stage": "3b", "event": "retiré", "reason": "not_in_text"})
    for e in ledger_idx.get((g["key"][1], g["type"].lower()), []):
        stage = "4b" if e.get("reason") == "alias_merge" else "4"
        trace.append({"stage": stage, "event": e.get("outcome", ""), "reason": e.get("reason")})
    return trace


# ── Pertes / bruit, per layer ────────────────────────────────────────────────

def _pertes_entities(doc_id: str, golds: list[dict], preds: list[dict], pred: dict,
                     ledger_idx: dict) -> tuple[list[dict], list[dict]]:
    pertes, bruit = [], []
    dropped_3b = {_norm(d.get("value", "")) for d in _dropped_by_3b(pred) if d.get("kind") == "name"}
    # What the score counts as found, one prediction per gold entity (#1582): a second
    # name of an entity already found is a false positive there, so it is noise here.
    found = metrics.exact_entity_predictions([(p["type"], p["norm"]) for p in preds],
                                             [(g["type"], g["key"][1], set(g["forms"])) for g in golds])
    for g in golds:
        exact = [p for p in preds if p["type"] == g["type"] and p["norm"] in g["forms"]]
        partial = [p for p in preds if p["type"] == g["type"] and not exact
                   and any(p["norm"] and (p["norm"] in f or f in p["norm"]) for f in g["forms"])]
        if exact:
            p = exact[0]
            led = ledger_idx.get((g["key"][1], g["type"].lower()), [])
            dropped = next((e for e in led if e.get("outcome") == "dropped"), None)
            if dropped is not None:
                pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "entities",
                               "last_stage": "4b" if dropped.get("reason") == "alias_merge" else "4",
                               "cause": _ledger_cause(dropped.get("reason")),
                               "reason": str(dropped.get("reason") or ""),
                               "trace": _trace_entity(g, p, ledger_idx, dropped_3b)})
            continue
        if g["key"][1] in dropped_3b:
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "entities",
                           "last_stage": "3b", "cause": CAUSE_FILTERED_3B, "reason": "not_in_text",
                           "trace": _trace_entity(g, None, ledger_idx, dropped_3b)})
            continue
        if partial:
            p = partial[0]
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "entities",
                           "last_stage": p["stage"], "cause": CAUSE_NORMALIZATION_GAP,
                           "reason": f'forme prédite : « {p["value"]} »',
                           "trace": _trace_entity(g, p, ledger_idx, dropped_3b)})
            continue
        pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "entities",
                       "last_stage": None, "cause": CAUSE_NEVER_PROPOSED,
                       "reason": "aucune étape ne l'a proposé",
                       "trace": _trace_entity(g, None, ledger_idx, dropped_3b)})
    for p in preds:
        if (p["type"], p["norm"]) in found:
            continue
        if any(p["type"] == g["type"] and p["norm"] in g["forms"] for g in golds):
            barrier = "doublon d'une entité gold"
        elif any(p["type"] == g["type"] and any(p["norm"] in f or f in p["norm"] for f in g["forms"])
               for g in golds):
            barrier = "correspondance partielle au gold"
        else:
            barrier = "absent du gold"
        led = ledger_idx.get((p["norm"], p["type"].lower()), [])
        events = [{"stage": p["stage"], "event": "proposé", "source": p.get("source")}]
        events += [{"stage": "4b" if e.get("reason") == "alias_merge" else "4", "event": e.get("outcome", ""),
                    "reason": e.get("reason")} for e in led]
        bruit.append({"doc_id": doc_id, "element": p["value"], "layer": "entities",
                      "introduced_by": p["stage"], "source": p.get("source") or "",
                      "barriers": [barrier] + [e["event"] for e in events[1:]],
                      "trace": events})
    return pertes, bruit


def _pertes_iocs(doc_id: str, golds: list[dict], preds: list[dict], pred: dict) -> tuple[list[dict], list[dict]]:
    pertes, bruit = [], []
    pred_keys = {p["key"] for p in preds}
    examples = _discard_examples(pred)
    for g in golds:
        if g["key"] in pred_keys:
            continue
        gv = _norm(g["key"][1])

        def _refused_value(v: str, gv: str = gv) -> bool:
            nv = _norm(v)
            if nv == gv:
                return True
            # Containment only for long enough values: "3" must not match "1.2.3.4".
            return min(len(nv), len(gv)) >= 8 and (nv in gv or gv in nv)

        refused = next((reason for reason, values in examples.items()
                        if any(_refused_value(v) for v in values)), None)
        if refused is not None:
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "iocs",
                           "last_stage": "2", "cause": CAUSE_FILTERED_2,
                           "reason": f"refusé par le regex ({refused})",
                           "trace": [{"stage": "2", "event": "refusé", "reason": refused}]})
        else:
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "iocs",
                           "last_stage": "2", "cause": CAUSE_NEVER_PROPOSED,
                           "reason": "jamais extrait par le regex (2)",
                           "trace": []})
    gold_keys = {g["key"] for g in golds}
    indicated = pred.get("bundle_indicated")
    indicated_keys = ({_ioc_norm(_STIX_TO_GOLD.get(i.get("type", ""), i.get("type", "")), i.get("value", ""))
                       for i in indicated} if indicated is not None else None)
    for p in preds:
        if p["key"] in gold_keys:
            continue
        if indicated_keys is not None and p["key"] in indicated_keys:
            barrier = "4 : Indicator émis"
        else:
            barrier = "4 : observable seul (pas d'Indicator)"
        bruit.append({"doc_id": doc_id, "element": p["element"], "layer": "iocs",
                      "introduced_by": p["stage"], "source": p.get("source") or "",
                      "barriers": [barrier],
                      "trace": [{"stage": p["stage"], "event": "proposé", "source": p.get("source")}]})
    return pertes, bruit


def _pertes_techniques(doc_id: str, golds: list[dict], pred: dict, canonical: Callable,
                       ledger_ttps: dict) -> tuple[list[dict], list[dict]]:
    pertes, bruit = [], []
    view = _pred_techniques(pred, canonical)
    pred_parents = set(view["parents"])
    cand_parents = set(view["candidates"])
    # Gold, at parent level: one row per parent, with the gold ids it holds.
    gold_parents: dict[str, list[str]] = {}
    for g in golds:
        c = canonical(str(g["element"]).upper())
        if c is None:
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "techniques",
                           "last_stage": None, "cause": CAUSE_OUT_OF_TAXONOMY,
                           "reason": "hors taxonomie ATT&CK (mapping du gold)",
                           "trace": []})
        else:
            gold_parents.setdefault(c.split(".", 1)[0], []).append(c)
    for parent, ids in sorted(gold_parents.items()):
        element = ids[0] if len(ids) == 1 else parent
        if parent in pred_parents:
            dropped = None
            for gid in ids:
                for e in ledger_ttps.get(gid.upper(), []):
                    if e.get("outcome") == "dropped":
                        dropped = e
            if dropped is not None:
                pertes.append({"doc_id": doc_id, "element": element, "layer": "techniques",
                               "last_stage": "4", "cause": _ledger_cause(dropped.get("reason")),
                               "reason": str(dropped.get("reason") or ""),
                               "trace": [{"stage": "3f", "event": "retenu"},
                                         {"stage": "4", "event": "retiré", "reason": dropped.get("reason")}]})
            continue
        if parent in view["review"]:
            pertes.append({"doc_id": doc_id, "element": element, "layer": "techniques",
                           "last_stage": "3f", "cause": CAUSE_NOT_SELECTED_3F,
                           "reason": view["review"][parent],
                           "trace": [{"stage": "2c", "event": "candidat"},
                                     {"stage": "3f", "event": "non retenu", "reason": view["review"][parent]}]})
        elif parent in cand_parents:
            pertes.append({"doc_id": doc_id, "element": element, "layer": "techniques",
                           "last_stage": "3f", "cause": CAUSE_NOT_SELECTED_3F,
                           "reason": "candidat 2c non sélectionné par 3f",
                           "trace": [{"stage": "2c", "event": "candidat"},
                                     {"stage": "3f", "event": "non sélectionnée"}]})
        else:
            pertes.append({"doc_id": doc_id, "element": element, "layer": "techniques",
                           "last_stage": "2c", "cause": CAUSE_NEVER_PROPOSED,
                           "reason": "jamais de candidat (2c)",
                           "trace": []})
    for parent in sorted(pred_parents - set(gold_parents)):
        if parent in cand_parents:
            row = {"doc_id": doc_id, "element": parent, "layer": "techniques",
                   "introduced_by": "2c", "source": "candidat 2c retenu par 3f",
                   "barriers": ["2c candidat", "3f sélectionné"],
                   "trace": [{"stage": "2c", "event": "candidat"}, {"stage": "3f", "event": "sélectionné"}]}
        else:
            row = {"doc_id": doc_id, "element": parent, "layer": "techniques",
                   "introduced_by": "3", "source": "proposé hors candidats (LLM)",
                   "barriers": ["3f retenu"],
                   "trace": [{"stage": "3", "event": "proposé"}, {"stage": "3f", "event": "retenu"}]}
        bruit.append(row)
    return pertes, bruit


def _pertes_relations(doc_id: str, golds: list[dict], pred: dict,
                      ledger_idx: dict) -> tuple[list[dict], list[dict]]:
    pertes, bruit = [], []
    view = _pred_relations(pred)
    for g in golds:
        key = g["key"]
        if key in view["shipped"]:
            continue
        if key in view["held"]:
            # A claim 3d could not decide is in rel_review, not in the verified relations.
            pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "relations",
                           "last_stage": "3d", "cause": CAUSE_NOT_VERIFIED_3D,
                           "reason": view["held"][key],
                           "trace": [{"stage": "3", "event": "proposé"},
                                     {"stage": "3d", "event": "retenu pour review",
                                      "reason": view["held"][key]}]})
            continue
        if key in view["proposed"]:
            dropped = next((e for e in ledger_idx.get(key, []) if e.get("outcome") == "dropped"), None)
            if dropped is not None:
                pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "relations",
                               "last_stage": "4", "cause": _ledger_cause(dropped.get("reason")),
                               "reason": str(dropped.get("reason") or ""),
                               "trace": [{"stage": "3", "event": "proposé"},
                                         {"stage": "4", "event": "retiré", "reason": dropped.get("reason")}]})
            else:
                pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "relations",
                               "last_stage": "4", "cause": CAUSE_LOST_AT_MAPPING,
                               "reason": "absent du bundle, raison non enregistrée",
                               "trace": [{"stage": "3", "event": "proposé"}, {"stage": "4", "event": "retiré"}]})
            continue
        pertes.append({"doc_id": doc_id, "element": g["element"], "layer": "relations",
                       "last_stage": "3", "cause": CAUSE_NEVER_PROPOSED,
                       "reason": "jamais proposé (3)", "trace": []})
    gold_keys = {g["key"] for g in golds}
    for key, r in sorted(view["shipped"].items()):
        if key in gold_keys:
            continue
        element = f'{r.get("source", "")} {r.get("type", "")} {r.get("target", "")}'
        if r.get("policy_rule"):
            introduced, source = "4", f'policy_pin ({r.get("policy_rule")})'
            barriers = ["4 épinglé par la policy"]
            trace = [{"stage": "4", "event": "émis", "reason": "policy_pin"}]
        elif key in view["proposed"]:
            introduced, source = "3", "extraction LLM"
            barriers = ["3d vérifié" if key not in view["held"] else "3d retenu",
                        "4 émis" if any(e.get("outcome") in ("emitted", "merged")
                                        for e in ledger_idx.get(key, [])) else "4"]
            trace = [{"stage": "3", "event": "proposé"},
                     {"stage": "3d", "event": "vérifié" if key not in view["held"] else "retenu",
                      "reason": view["held"].get(key)}]
            trace += [{"stage": "4", "event": e.get("outcome", ""), "reason": e.get("reason")}
                      for e in ledger_idx.get(key, [])]
        else:
            introduced, source = "4b/4c", "complétion de graphe"
            barriers = ["4b/4c ajouté"]
            trace = [{"stage": "4b/4c", "event": "ajouté"}]
        bruit.append({"doc_id": doc_id, "element": element, "layer": "relations",
                      "introduced_by": introduced, "source": source,
                      "barriers": barriers, "trace": trace})
    return pertes, bruit


# ── One document, one run ────────────────────────────────────────────────────

def document_funnel(doc_id: str, pred: dict, gold: dict, canonical: Callable[[str], str | None],
                    entity_types: list[str] | None = None) -> dict:
    """The funnel of one document: per layer, the pertes and bruit rows against
    the gold, plus the no-gold half (stage volumes, removal audit)."""
    ledger = pred.get("ledger") or {}
    ledger_ent = _ledger_entities(ledger)
    ledger_rel = _ledger_relationships(ledger)
    ledger_ttp = _ledger_ttps(ledger)
    if entity_types is not None:
        types = set(entity_types)
    else:
        types = {g["type"] for g in gold.get("entities", [])} or set(ENTITY_LAYER_TYPES)
    layers: dict[str, dict] = {}
    if "entities" in gold:
        preds = _pred_entities(pred, types)
        p, b = _pertes_entities(doc_id, gold["entities"], preds, pred, ledger_ent)
        layers["entities"] = {"pertes": p, "bruit": b, "gold": len(gold["entities"]), "pred": len(preds)}
    if "iocs" in gold:
        preds = _pred_iocs(pred, gold["iocs"])
        p, b = _pertes_iocs(doc_id, gold["iocs"], preds, pred)
        layers["iocs"] = {"pertes": p, "bruit": b, "gold": len(gold["iocs"]), "pred": len(preds)}
    if "techniques" in gold:
        p, b = _pertes_techniques(doc_id, gold["techniques"], pred, canonical, ledger_ttp)
        layers["techniques"] = {"pertes": p, "bruit": b, "gold": len(gold["techniques"]),
                                "pred": len(_pred_techniques(pred, canonical)["parents"])}
    if "relations" in gold:
        p, b = _pertes_relations(doc_id, gold["relations"], pred, ledger_rel)
        layers["relations"] = {"pertes": p, "bruit": b, "gold": len(gold["relations"]),
                               "pred": len(_pred_relations(pred)["shipped"])}
    stages = pred.get("stages") or []
    return {"doc_id": doc_id,
            "layers": layers,
            "volumes": stage_volumes(stages, ledger),
            "removal_audit": audit_removals(stages, ledger)}


def run_funnel(name: str, set_kind: str, preds: dict[str, dict], golds: dict[str, dict],
               canonical: Callable[[str], str | None], attack_summary: dict,
               split: str | None = None) -> dict:
    """The funnel of a whole run: every document's rows aggregated per layer, the
    volumes summed over the documents, and the removal audit.  Documents the run
    recorded as an error, or with no gold, are listed, not funnelled.

    "golds": doc_id -> the layer dict of annoctr_gold / inhouse_gold, or
    {"layers": ..., "entity_types": [...]} to pin the entity types in scope.
    """
    per_doc: dict[str, dict] = {}
    layers: dict[str, dict[str, list]] = {layer: {"pertes": [], "bruit": []} for layer in LAYERS}
    volumes_rows: list[list[dict]] = []
    audit: list[str] = []
    failed: list[str] = []
    for doc_id in sorted(preds):
        pred = preds[doc_id]
        if "error" in pred:
            failed.append(doc_id)
            continue
        g = golds.get(doc_id)
        if g is None:
            continue
        gold = g["layers"] if isinstance(g, dict) and "layers" in g else g
        entity_types = g.get("entity_types") if isinstance(g, dict) else None
        f = document_funnel(doc_id, pred, gold, canonical, entity_types)
        per_doc[doc_id] = f
        volumes_rows.append(f["volumes"])
        audit += [f"{doc_id}: {p}" for p in f["removal_audit"]]
        for layer, row in f["layers"].items():
            layers[layer]["pertes"] += row["pertes"]
            layers[layer]["bruit"] += row["bruit"]
    out_layers: dict[str, dict] = {}
    for layer in LAYERS:
        if not layers[layer]["pertes"] and not layers[layer]["bruit"]:
            continue
        out_layers[layer] = {**layers[layer],
                             "totals": {"pertes": len(layers[layer]["pertes"]),
                                        "bruit": len(layers[layer]["bruit"])}}
    return {"format": "funnel/1", "run": name, "set": set_kind, "split": split,
            "documents": len(per_doc), "documents_failed": sorted(failed),
            "documents_without_gold": sorted(set(golds) - set(preds)),
            "attack_mapping": attack_summary,
            "layers": out_layers,
            "volumes": aggregate_volumes(volumes_rows),
            "removal_audit": audit,
            "per_document": per_doc}


# ── Markdown (docs/eval/) ────────────────────────────────────────────────────

def _md_cell(v: Any) -> str:
    """One Markdown table cell.  The values come from report content, so everything
    that could read as Markdown or HTML is escaped: backslash, pipe, <, >, [, ]."""
    s = str(v if v is not None else "—")
    bs = chr(92)
    out = s.replace(bs, bs + bs)
    for ch in ("|", "<", ">", "[", "]"):
        out = out.replace(ch, bs + ch)
    return out.replace(chr(10), " ").replace(chr(13), " ")


def _md_table(rows: list[dict], columns: list[tuple[str, str]]) -> list[str]:
    if not rows:
        return ["_Aucun._", ""]
    head = "| " + " | ".join(h for _, h in columns) + " |"
    sep = "| " + " | ".join("---" for _ in columns) + " |"
    lines = [head, sep]
    for r in rows:
        lines.append("| " + " | ".join(_md_cell(r.get(k)) for k, _ in columns) + " |")
    return lines + [""]


def markdown(report: dict) -> str:
    """The funnel report as Markdown: per layer the PERTES and BRUIT tables, then
    the per-stage volumes (the no-gold half)."""
    out = [f'# Funnel — run {report["run"]} ({report["set"]}'
           + (f', split {report["split"]}' if report.get("split") else "") + ')',
           "",
           f'{report["documents"]} documents funnelled'
           + (f', {len(report["documents_failed"])} failed' if report.get("documents_failed") else "")
           + f'. Gold mapped with ATT&CK {report["attack_mapping"].get("release")}.',
           ""]
    if report.get("removal_audit"):
        out += ["## Retraits sans raison enregistrée", ""]
        out += ["- " + _md_cell(p) for p in report["removal_audit"]] + [""]
    for layer in LAYERS:
        if layer not in report["layers"]:
            continue
        rows = report["layers"][layer]
        out += [f"## {layer} — {rows['totals']['pertes']} pertes, {rows['totals']['bruit']} bruit", ""]
        out += ["### Pertes (dans le gold, absent du run)", ""]
        out += _md_table(rows["pertes"], [("doc_id", "doc"), ("element", "élément"),
                                          ("last_stage", "dernière étape"), ("cause", "cause"),
                                          ("reason", "raison")])
        out += ["### Bruit (dans le run, absent du gold)", ""]
        out += _md_table(rows["bruit"], [("doc_id", "doc"), ("element", "élément"),
                                         ("introduced_by", "introduit par"), ("source", "source"),
                                         ("barriers", "barrières franchies")])
    out += ["## Volumes par étape (sans gold)", ""]
    cols = [("stage", "étape"), ("label", "nom"), ("status", "statut"), ("documents", "docs"),
            ("out", "sorties"), ("removed", "retraits par raison")]
    vol_rows = [{**v, "removed": ", ".join(f"{k}: {n}" for k, n in v["removed"].items()) or "—"}
                for v in report["volumes"]]
    out += _md_table(vol_rows, cols)
    return "\n".join(out)


# ── funnel-compare ───────────────────────────────────────────────────────────

_ROW_FIELDS = ("last_stage", "cause", "reason", "introduced_by", "source", "barriers")


def _rows_by_element(rows: list[dict]) -> dict[tuple, dict]:
    return {(r.get("doc_id", ""), r["element"]): r for r in rows}


def compare(a: dict, b: dict) -> dict:
    """Line-by-line diff of two funnel reports: per layer and per table (pertes /
    bruit), the rows only in a, only in b, and the rows whose stage, cause,
    reason, source or barriers changed."""
    out: dict = {"format": "funnel-compare/1", "a": a.get("run"), "b": b.get("run"), "layers": {}}
    for layer in LAYERS:
        la, lb = a.get("layers", {}).get(layer, {}), b.get("layers", {}).get(layer, {})
        diff: dict[str, dict] = {}
        for table in ("pertes", "bruit"):
            ra, rb = _rows_by_element(la.get(table, [])), _rows_by_element(lb.get(table, []))
            only_a = sorted(set(ra) - set(rb))
            only_b = sorted(set(rb) - set(ra))
            changed = []
            for k in sorted(set(ra) & set(rb)):
                delta = {f: (ra[k].get(f), rb[k].get(f)) for f in _ROW_FIELDS
                         if ra[k].get(f) != rb[k].get(f)}
                if delta:
                    changed.append({"doc_id": k[0], "element": k[1], "fields": delta})
            if only_a or only_b or changed:
                diff[table] = {
                    "only_a": [{"doc_id": k[0], "element": k[1],
                                **{f: ra[k].get(f) for f in _ROW_FIELDS}} for k in only_a],
                    "only_b": [{"doc_id": k[0], "element": k[1],
                                **{f: rb[k].get(f) for f in _ROW_FIELDS}} for k in only_b],
                    "changed": changed}
        if diff:
            out["layers"][layer] = diff
    return out
