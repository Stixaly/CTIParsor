"""The rules of the pipeline against the optional annotations of the in-house gold (#958, #974, #975).

    python -m evaluation.annotated_fields ANNOTATIONS [--json]

ANNOTATIONS is a directory with `<doc>/gold.json`, which carries `iocs[].role` (docs/eval/annotation-guide.md,
section 8), and `additions.json`, the list of the command lines, mutexes and properties of the reports, which the gold
has no field for.  The sources are read from `data/eval/inhouse/`.  No model is called: each measure runs a rule alone,
on the text of the report, and gives its numerator and its denominator.

- role: `pipeline.ioc_role` on each annotated IoC; without a decision an IoC is malicious, as in the pipeline.  The
  lists of `pipeline.benign`, which stop an Indicator before any role, are counted apart;
- artifacts: `pipeline.host_artifacts` against the annotated commands and mutexes;
- properties: the lexicon of `pipeline.object_properties` on the entities of the gold, so that a wrong entity does
  not count as a wrong property.

The text is the one of Stage 1, refanged as in a run, without what a run reads in the figures: an IoC absent from it is
counted apart.  A run also gives the role rules the sentence that the model quotes, which is not
available here.  The values that a person did not read are provisional: the output says how many were read.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from evaluation import inhouse
from evaluation.ioc_fp_958 import _entity_type, _source_text

#: The properties annotated, and the type of the entity that carries each.
PROPERTIES = {"malware_types": "malware", "is_family": "malware", "tool_types": "tool",
              "primary_motivation": "threat-actor"}
STIX_TYPES = {"malware": "malware", "tool": "tool", "threat_actor": "threat-actor"}
ARTIFACTS = ("command_line", "mutex")
#: Below this length, a value inside another one says nothing ("dir" is in many commands).
MIN_PARTIAL = 8


def _flat(value: str) -> str:
    """A command as one line: the gold keeps the line breaks of the page, which are no part of the command."""
    return "".join(inhouse._ioc_norm("command", value)[1].split()).casefold()


def role_counts(gold: dict, text: str) -> tuple[Counter, Counter]:
    """((annotated role, role of the rules) -> IoCs found in the text; those absent from the text or on a list)."""
    from models.schemas import RawEntity
    from pipeline import benign, ioc_role

    ctx = ioc_role.ReportContext(text)
    pairs: Counter = Counter()
    apart: Counter = Counter(absent=0, listed=0, malicious_listed=0)
    for ioc in gold.get("iocs", []):
        kind = _entity_type(ioc["type"])
        if "role" not in ioc or kind is None:
            continue
        if not ctx.mention_positions(ioc["value"]):
            apart["absent"] += 1
            continue
        if benign.benign_reason(kind, ioc["value"]):
            apart["malicious_listed" if ioc["role"] == "malicious" else "listed"] += 1
        decision = ioc_role.role_for_entity(RawEntity(value=ioc["value"], entity_type=kind), ctx)
        pairs[ioc["role"], decision.role if decision else ioc_role.MALICIOUS] += 1
    return pairs, apart


def role_summary(pairs: Counter) -> dict[str, int]:
    """What decides the Indicator: is the IoC malicious, or anything else?"""
    held = sum(n for (_, rule), n in pairs.items() if rule != "malicious")
    return {
        "annotated": sum(pairs.values()),
        "exact": sum(n for (gold, rule), n in pairs.items() if gold == rule),
        "not_malicious": sum(n for (gold, _), n in pairs.items() if gold != "malicious"),
        "held": held,
        "held_right": sum(n for (gold, rule), n in pairs.items() if "malicious" not in (gold, rule)),
        "malicious_held": sum(n for (gold, rule), n in pairs.items() if gold == "malicious" and rule != "malicious"),
    }


def artifact_counts(wanted: Iterable[str], found: Iterable[str]) -> dict[str, int]:
    """One report and one type.  `partial`: a value kept that holds an annotated one, or is held by it."""
    want, got = {_flat(v) for v in wanted}, {_flat(v) for v in found}
    right = want & got
    partial = {g for g in got - right for w in want - right
               if min(len(g), len(w)) >= MIN_PARTIAL and (g in w or w in g)}
    return {"annotated": len(want), "kept": len(got), "exact": len(right), "partial": len(partial)}


@contextmanager
def _rules_on() -> Iterator[None]:
    """The rules measured are switched on: a property without a published precision is off by default."""
    wanted = {"IOC_ROLE_FILTER": "true", "OBJECT_PROPERTIES": "true",
              **{f"OBJECT_PROPERTY_{p.upper()}": "true" for p in PROPERTIES}}
    before = {k: os.environ.get(k) for k in wanted}
    os.environ.update(wanted)
    try:
        yield
    finally:
        for key, value in before.items():
            if value is None:
                del os.environ[key]
            else:
                os.environ[key] = value


def lexicon_properties(gold: dict, text: str) -> dict[tuple[str, str], set[str]]:
    """(entity in lower case, property) -> the values that the lexicon gives to an entity of the gold."""
    from pipeline.object_mentions import find_mentions
    from pipeline.object_properties import collect_object_properties
    from pipeline.stage4_stix_mapping import _cased_forms

    objects = {f"{STIX_TYPES[e['type']]}--{i}": e["value"] for i, e in enumerate(gold.get("entities", []))
               if e["type"] in STIX_TYPES}
    mentions = find_mentions(text, {oid: [name] for oid, name in objects.items()}, cased=_cased_forms())
    found = collect_object_properties(
        [{"id": oid, "type": oid.partition("--")[0], "name": name} for oid, name in objects.items()], text,
        mention_sentences=mentions)
    return {(objects[oid].casefold(), prop): set(values) for oid, props in found.items()
            for prop, values in props.items() if prop in PROPERTIES and values}


def property_counts(wanted: dict[tuple[str, str], set[str]],
                    found: dict[tuple[str, str], set[str]]) -> dict[str, Counter]:
    out: dict[str, Counter] = {p: Counter(right=0, wrong=0, missing=0) for p in PROPERTIES}
    for key in wanted.keys() | found.keys():
        want, got = wanted.get(key, set()), found.get(key, set())
        out[key[1]].update(right=len(want & got), wrong=len(got - want), missing=len(want - got))
    return out


def measure(annotations: Path) -> dict[str, Any]:
    with _rules_on():
        return _measure(annotations)


def _measure(annotations: Path) -> dict[str, Any]:
    from pipeline.host_artifacts import extract_host_artifacts
    from pipeline.stage2_extraction import refang

    kept = [a for a in json.loads((annotations / "additions.json").read_text(encoding="utf-8"))
            if a["decision"] not in ("rejected", "skip")]
    pairs: Counter = Counter()
    apart: Counter = Counter()
    docs = by_person = 0
    artifacts = {t: Counter(annotated=0, kept=0, exact=0, partial=0) for t in ARTIFACTS}
    properties = {p: Counter(right=0, wrong=0, missing=0) for p in PROPERTIES}
    rows: list[dict] = []
    for path in sorted(annotations.glob("*/gold.json")):
        doc, gold = path.parent.name, json.loads(path.read_text(encoding="utf-8"))
        docs += 1
        text = refang(_source_text(doc, gold))
        got_pairs, got_apart = role_counts(gold, text)
        pairs += got_pairs
        apart.update(got_apart)
        mine = [a for a in kept if a["doc"] == doc]
        decisions = gold.get("optional_fields", {}).get("decisions", {})
        by_person += sum(k.startswith("iocs|") and "(person)" in v for k, v in decisions.items())
        by_person += sum(a["kind"] in ("artifacts", "properties") and a.get("decided_by") == "person" for a in mine)
        entities, _ = extract_host_artifacts(text)
        for kind in ARTIFACTS:
            want = [a["values"]["value"] for a in mine if a["kind"] == "artifacts" and a["values"]["type"] == kind]
            found = [e.value for e in entities if e.entity_type.value == kind]
            artifacts[kind].update(artifact_counts(want, found))
            rows += [{"doc": doc, "kind": kind, "kept": v} for v in found]
        wanted: dict[tuple[str, str], set[str]] = {}
        for a in mine:
            if a["kind"] == "properties" and a["values"]["property"] in PROPERTIES:
                wanted.setdefault((a["entity"].casefold(), a["values"]["property"]), set()).add(a["values"]["value"])
        found_props = lexicon_properties(gold, text)
        for prop, counts in property_counts(wanted, found_props).items():
            properties[prop].update(counts)
        rows += [{"doc": doc, "kind": k[1], "entity": k[0], "annotated": sorted(wanted.get(k, ())),
                  "lexicon": sorted(found_props.get(k, ()))} for k in sorted(wanted.keys() | found_props.keys())]
    return {"reports": docs, "decided_by_a_person": by_person,
            "role": {**role_summary(pairs), **apart,
                     "pairs": [[g, r, n] for (g, r), n in sorted(pairs.items())]},
            "artifacts": {k: dict(v) for k, v in artifacts.items()},
            "properties": {k: dict(v) for k, v in properties.items()}, "rows": rows}


def _share(n: int, total: int) -> str:
    return f"{n}/{total}" + (f" ({n / total:.2f})" if total else "")


def render(rep: dict[str, Any]) -> str:
    r = rep["role"]
    out = [f"{rep['reports']} reports; "
           f"{rep['decided_by_a_person']} of their annotated roles, artifacts and properties were read by a person", "",
           f"role: exact {_share(r['exact'], r['annotated'])}, absent from the text {r['absent']}",
           f"  held without an Indicator: right {_share(r['held_right'], r['held'])}, "
           f"found {_share(r['held_right'], r['not_malicious'])}, malicious ones held {r['malicious_held']}",
           f"  on a list of legitimate values: {r['listed']} not malicious, {r['malicious_listed']} malicious"]
    out += [f"  annotated {g}, rules {rule}: {n}" for g, rule, n in r["pairs"]]
    for kind, c in rep["artifacts"].items():
        out.append(f"{kind}: precision {_share(c['exact'], c['kept'])}, recall {_share(c['exact'], c['annotated'])}, "
                   f"cut or too long {c['partial']}")
    for prop, c in rep["properties"].items():
        out.append(f"{prop}: precision {_share(c['right'], c['right'] + c['wrong'])}, "
                   f"recall {_share(c['right'], c['right'] + c['missing'])}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("annotations", type=Path)
    ap.add_argument("--json", action="store_true", help="every count and every value, which quote the reports")
    args = ap.parse_args(argv)
    rep = measure(args.annotations)
    print(json.dumps(rep, ensure_ascii=False, indent=1) if args.json else render(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
