"""One score for each optional field of the in-house gold, against the bundle that ships (issue #933).

`python -m evaluation inhouse-score --from bundle` writes it under `fields`.  Each field has four numbers: `annotated`
(the entries that carry it), `compared` (those the bundle also holds with a value), `right`, and `default`: how many
the usual value alone would get right (affirmed, certain, current, report; no date; malicious).  `score` is
right / compared, and means little when `default` is as high.

**A field that cannot be compared has a null score, never zero**, and `why` says whether nobody annotated it, whether
the bundle has no such value, or whether no annotated entry is in the bundle.

- relations.status.*: the four words of `evaluation/assertion_accuracy.py`.  A relationship is read only when the bundle
  holds the annotated triple.
- relations.dates: right when the bundle gives the annotated dates and no other, to the precision annotated.  They are
  read in `x_temporal_assertions`: `start_time` and `stop_time` hold only an exact instant by default (ADR-0063).  An
  empty annotation says that the report gives no date: a date in the bundle is then wrong.  When the bundle holds the
  relationship twice, one of the two is enough.
- iocs.role: does the bundle make an Indicator of it?  Right when that says the same as the role: an Indicator for
  `malicious`, none for the others.  `undetermined` is left out, and so is a CVE: no Indicator holds one.  The value
  must be in the pattern: a file name beside the hash that the pattern holds is not indicated.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from evaluation import assertion_accuracy, gold_fields, inhouse
from evaluation import bundle as bundle_eval

NOT_ANNOTATED = "nobody annotated it in the reports scored"
NOT_SHIPPED = "the bundle has no such value"
NOT_FOUND = "no annotated entry is in the bundle with a value"
STATUS_FIELDS = tuple(f"relations.status.{d}" for d in assertion_accuracy.DIMENSIONS)
#: The fields that have a counterpart in the bundle.  The others are annotated for people, or for another measure.
COMPARABLE = (*STATUS_FIELDS, "relations.dates", "iocs.role")
NAMES = (*COMPARABLE, *(f.name for f in gold_fields.FIELDS if f.name not in (*COMPARABLE, "relations.status")))
#: Roles of `pipeline/temporal.py` that the guide calls otherwise.
_DATE_ROLE = {"within": "during", "throughout": "during"}
Counts = dict[str, Counter]


def _new() -> Counts:
    return {name: Counter(annotated=0, compared=0, right=0, default=0) for name in NAMES}


def _dates_agree(annotated: list[dict], times: list[dict]) -> bool:
    shipped = [(_DATE_ROLE.get(str(t.get("role")), t.get("role")), str(t["value"])) for t in times if t.get("value")]
    wanted = [(d["role"], d["date"]) for d in annotated]

    def same(want: tuple, got: tuple) -> bool:
        # An interval ("2022-01/2022-04") agrees when both its bounds do.
        return want[0] == got[0] and all(bound.startswith(want[1]) for bound in got[1].split("/"))
    return (all(any(same(w, s) for s in shipped) for w in wanted)
            and all(any(same(w, s) for w in wanted) for s in shipped))


def count(gold: dict, bundle: dict) -> Counts:
    """{field: annotated, compared, right, default} of one report.  The optional values of the gold must be valid
    (`gold_fields.problems`)."""
    out = _new()
    for name, c in gold_fields.coverage(gold).items():
        for field in STATUS_FIELDS if name == "relations.status" else (name,):
            out[field]["annotated"] = c["annotated"]
    edges = assertion_accuracy.claims(bundle)
    pairs, _ = assertion_accuracy.compare(gold, edges)
    for dimension, seen in pairs.items():
        out[f"relations.status.{dimension}"].update(
            compared=sum(seen.values()), right=sum(n for (want, got), n in seen.items() if want == got),
            default=sum(n for (want, _), n in seen.items() if want == assertion_accuracy.DIMENSIONS[dimension][1]))
    for relation, found in assertion_accuracy.matched(gold, edges):
        if "dates" in relation and found:
            out["relations.dates"].update(
                compared=1, right=int(any(_dates_agree(relation["dates"], e["times"]) for e in found)),
                default=int(not relation["dates"]))

    def key(row: dict) -> str:
        return inhouse._obs_key(*inhouse._ioc_norm(row["type"], row["value"]))
    held = {key(i) for i in bundle_eval.project(bundle)["iocs"]}
    indicated = {inhouse._obs_key(kind, value) for o in bundle["objects"] if o.get("type") == "indicator"
                 for kind, value in bundle_eval._pattern_values(o.get("pattern"), o.get("pattern_type"))[1]}
    for ioc in gold.get("iocs", []):
        if ioc["type"] != "cve" and ioc.get("role", "undetermined") != "undetermined" and key(ioc) in held:
            shipped, malicious = key(ioc) in indicated, ioc["role"] == "malicious"
            out["iocs.role"].update(compared=1, right=int(shipped == malicious), default=int(malicious))
    return out


def total(counts: Iterable[Counts]) -> dict[str, dict]:
    """The scores over reports, or of one."""
    summed = _new()
    for one in counts:
        for name, c in one.items():
            summed[name].update(c)
    out = {}
    for name, c in summed.items():
        why = (NOT_ANNOTATED if not c["annotated"] else NOT_SHIPPED if name not in COMPARABLE
               else None if c["compared"] else NOT_FOUND)
        out[name] = {**c, "score": None if why else round(c["right"] / c["compared"], 4), "why": why}
    return out
