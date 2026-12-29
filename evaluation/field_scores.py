"""One score for each optional field of the in-house gold, against the bundle that ships (issue #933).

`python -m evaluation inhouse-score --from bundle` writes it under `fields`.  Each field has four numbers: `annotated`
(the entries that carry it), `compared` (those the bundle also holds with a value), `right`, and `default`: how many
the usual value alone would get right (affirmed, certain, current, report; no date; malicious).  `score` is
right / compared, and means little when `default` is as high.

**A field that cannot be compared has a null score, never zero**, and `why` says whether nobody annotated it, whether
the bundle has no such value, or whether no annotated entry is in the bundle.

- relations.status.*: the four words of `evaluation/assertion_accuracy.py`.  A relationship is read only when the bundle
  holds the annotated triple.
- relations.dates: right when `start_time` and `stop_time` are the annotated start and end, to the precision annotated.
  An empty annotation says that the report gives no date: a date in the bundle is then wrong.
- iocs.role: does the bundle make an Indicator of it?  Right when that says the same as the role: an Indicator for
  `malicious`, none for the others.  `undetermined` is left out.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from evaluation import assertion_accuracy, gold_fields, inhouse

NOT_ANNOTATED = "nobody annotated it"
NOT_SHIPPED = "the bundle has no such value"
NOT_FOUND = "no annotated entry is in the bundle with a value"
STATUS_FIELDS = tuple(f"relations.status.{d}" for d in assertion_accuracy.DIMENSIONS)
#: The fields that have a counterpart in the bundle.  The others are annotated for people, or for another measure.
COMPARABLE = (*STATUS_FIELDS, "relations.dates", "iocs.role")
NAMES = (*COMPARABLE, *(f.name for f in gold_fields.FIELDS if f.name not in (*COMPARABLE, "relations.status")))
Counts = dict[str, Counter]


def _dates_agree(annotated: list[dict], edge: dict) -> bool:
    for role, key in (("start", "start_time"), ("end", "stop_time")):
        wanted = {d["date"] for d in annotated if d["role"] == role}
        shipped = edge.get(key)
        if bool(wanted) != bool(shipped) or (shipped and not any(shipped.startswith(w) for w in wanted)):
            return False
    return True


def count(gold: dict, projection: dict) -> Counts:
    """{field: annotated, compared, right, default} of one report, from `evaluation.bundle.project`."""
    out: Counts = {name: Counter(annotated=0, compared=0, right=0, default=0) for name in NAMES}
    for name, c in gold_fields.coverage(gold).items():
        for field in STATUS_FIELDS if name == "relations.status" else (name,):
            out[field]["annotated"] = c["annotated"]
    edges = [{"quote": "", **r} for r in projection["relation_assertions"]]
    pairs, _ = assertion_accuracy.compare(gold, edges)
    for dimension, seen in pairs.items():
        out[f"relations.status.{dimension}"].update(
            compared=sum(seen.values()), right=sum(n for (want, got), n in seen.items() if want == got),
            default=sum(n for (want, _), n in seen.items()
                        if want == assertion_accuracy.DIMENSIONS[dimension][1]))
    for relation, found in assertion_accuracy.matched(gold, edges):
        if "dates" in relation and found:
            out["relations.dates"].update(
                compared=1, right=int(any(_dates_agree(relation["dates"], e) for e in found)),
                default=int(_dates_agree(relation["dates"], {})))
    held = {inhouse._ioc_norm(i["type"], i["value"]) for i in projection["iocs"]}
    indicated = {inhouse._obs_key(i["type"], i["value"]) for i in projection["indicated"]}
    for ioc in gold.get("iocs", []):
        kind, value = inhouse._ioc_norm(ioc["type"], ioc["value"])
        if ioc.get("role", "undetermined") != "undetermined" and (kind, value) in held:
            shipped, malicious = inhouse._obs_key(kind, value) in indicated, ioc["role"] == "malicious"
            out["iocs.role"].update(compared=1, right=int(shipped == malicious), default=int(malicious))
    return out


def total(counts: Iterable[Counts]) -> dict[str, dict]:
    """The scores over reports, or of one."""
    summed: Counts = {name: Counter(annotated=0, compared=0, right=0, default=0) for name in NAMES}
    for one in counts:
        for name, c in one.items():
            summed[name].update(c)
    out = {}
    for name, c in summed.items():
        why = (NOT_ANNOTATED if not c["annotated"] else NOT_SHIPPED if name not in COMPARABLE
               else None if c["compared"] else NOT_FOUND)
        out[name] = {**c, "score": None if why else round(c["right"] / c["compared"], 4), "why": why}
    return out
