"""Optional fields of the in-house gold, and the source files it was made from (issue #933).

    python -m evaluation.gold_fields check                  # the values written, and each source against the manifest
    python -m evaluation.gold_fields coverage               # how many entries carry each field, report by report
    python -m evaluation.gold_fields compare A.json B.json  # two annotators of one report, field by field

The fields are extra keys on the entries of `gold.json` (docs/eval/annotation-guide.md, section 8).
Two lists stand beside the layers (section 8.1): the organisations with their part in the story, and the advice to
defenders.  `evaluation/inhouse.py` ignores all of them, so no score of a layer moves when one is added.
`evaluation/field_scores.py` compares the fields that a bundle can answer, and publishes them apart.

**A field nobody annotated is not scored: its score is null, never zero.**  So is one that the other side does not
carry.  An entry without the field is left out and counted, because it was not annotated: it is not an error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evaluation import inhouse

#: The words of the pipeline (`pipeline/ioc_role.py`, `AssertionStatus` in `models/schemas.py`): a test compares them.
IOC_ROLES = ("malicious", "victim", "legitimate_abused", "neutralized", "reference", "undetermined")
ENTITY_ROLES = ("subject", "secondary", "mention")
STATUS = {
    "polarity": ("affirmed", "denied"),
    "modality": ("certain", "probable", "hypothetical"),
    "epoch": ("current", "past"),
    "source": ("report", "named_third_party"),
}
#: The part of an organisation, a sector or a country in the report, and what a piece of advice is aimed at.
ORGANISATION_ROLES = ("targeted_organisation", "targeted_sector", "targeted_country", "report_author", "vendor",
                      "source")
ADVICE_KINDS = ("explicit_target", "general")
#: How the quote carries the ATT&CK id: it does; another id fits as well; only the table of the report gives the id.
LEVEL_FITS = ("supported", "ambiguous", "listed")
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?", re.ASCII)
DATE_ROLES = ("start", "end", "during", "observed")
_DATE = re.compile(r"\d{4}(-(0[1-9]|1[0-2])(-(0[1-9]|[12]\d|3[01]))?)?", re.ASCII)
CHUNK = 1 << 20


def _one_of(values: tuple[str, ...]) -> Callable[[Any], bool]:
    return lambda v: isinstance(v, str) and v in values


def _text(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def _status(v: Any) -> bool:
    return (isinstance(v, dict) and set(STATUS) <= set(v) <= {*STATUS, "source_name"}
            and all(_one_of(allowed)(v[key]) for key, allowed in STATUS.items())
            and (v["source"] == "report" or _text(v.get("source_name"))))


def _dates(v: Any) -> bool:
    return isinstance(v, list) and all(
        isinstance(d, dict) and set(d) == {"role", "date"} and _one_of(DATE_ROLES)(d["role"])
        and isinstance(d["date"], str) and bool(_DATE.fullmatch(d["date"])) for d in v)


def _anaphora(v: Any) -> bool:
    return v is False or (isinstance(v, dict) and set(v) == {"end", "words"}
                          and _one_of(("source", "target"))(v["end"]) and _text(v["words"]))


def _level(v: Any) -> bool:
    if not (isinstance(v, dict) and _one_of(LEVEL_FITS)(v.get("fit"))):
        return False
    if v["fit"] != "ambiguous":
        return set(v) == {"fit"}
    return set(v) == {"fit", "other"} and isinstance(v["other"], str) and bool(_TECHNIQUE.fullmatch(v["other"]))


def _places(v: Any) -> bool:
    return (isinstance(v, list) and len(v) > 1
            and all(isinstance(p, dict) and set(p) == {"quote", "role", "dates"} and _text(p["quote"])
                    and _one_of(IOC_ROLES)(p["role"]) and _dates(p["dates"]) for p in v))


@dataclass(frozen=True)
class Field:
    layer: str
    key: str
    valid: Callable[[Any], bool]
    expected: str
    #: The part two annotators must agree on; None for free text, which is only counted.
    value: Callable[[Any], Any] | None = lambda v: v

    @property
    def name(self) -> str:
        return f"{self.layer}.{self.key}"


def _date_set(v: list[dict]) -> frozenset:
    return frozenset((d["role"], d["date"]) for d in v)


_DATES_EXPECTED = f"a list of {{role, date}}, role in {DATE_ROLES}, date YYYY[-MM[-DD]]"
FIELDS = (
    Field("relations", "status", _status, "polarity, modality, epoch and source, and source_name for a third party",
          lambda v: tuple(v[key] for key in STATUS)),
    Field("relations", "dates", _dates, _DATES_EXPECTED, _date_set),
    Field("relations", "anaphora", _anaphora, "false, or {end: source|target, words}",
          lambda v: v["end"] if v else False),
    Field("entities", "dates", _dates, _DATES_EXPECTED, _date_set),
    Field("entities", "role", _one_of(ENTITY_ROLES), f"one of {ENTITY_ROLES}"),
    Field("entities", "type_quote", lambda v: v is False or _text(v), "the sentence, or false without one", None),
    Field("iocs", "role", _one_of(IOC_ROLES), f"one of {IOC_ROLES}"),
    Field("iocs", "places", _places, "two or more {quote, role, dates}, one for each place, in order",
          lambda v: tuple((p["role"], _date_set(p["dates"])) for p in v)),
    Field("techniques", "level", _level, f"{{fit, other}}, fit in {LEVEL_FITS}, other (an ATT&CK id) with ambiguous",
          lambda v: (v["fit"], v.get("other"))),
)


def _organisation(v: Any) -> bool:
    return (isinstance(v, dict) and set(v) == {"name", "role", "quote"} and _text(v["name"]) and _text(v["quote"])
            and _one_of(ORGANISATION_ROLES)(v["role"]))


def _advice(v: Any) -> bool:
    return (isinstance(v, dict) and set(v) == {"action", "kind", "target", "quote"} and _text(v["action"])
            and _text(v["quote"]) and _one_of(ADVICE_KINDS)(v["kind"])
            and (_text(v["target"]) if v["kind"] == "explicit_target" else v["target"] is None))


@dataclass(frozen=True)
class Extra:
    """A list beside the layers.  An absent list was not annotated; an empty one says that the report has none."""
    key: str
    valid: Callable[[Any], bool]
    expected: str
    #: What makes two entries the same one for two annotators.
    same: tuple[str, ...]


LISTS = (
    Extra("organisations", _organisation, f"{{name, role, quote}}, role in {ORGANISATION_ROLES}", ("name", "role")),
    Extra("recommendations", _advice, f"{{action, kind, target, quote}}, kind in {ADVICE_KINDS}, target only with "
          "explicit_target", ("quote", "kind", "target")),
)


def _list(gold: dict, extra: Extra) -> list[Any] | None:
    rows = gold.get(extra.key)
    return rows if isinstance(rows, list) else None


def _entries(gold: dict, layer: str) -> list[dict]:
    rows = gold.get(layer)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _identity(layer: str, row: dict) -> tuple:
    keys = {"relations": ("source", "type", "target"), "entities": ("type", "value"), "iocs": ("type", "value"),
            "techniques": ("id",)}[layer]
    return tuple(str(row.get(k, "")).strip().casefold() for k in keys)


def problems(gold: dict, doc_id: str) -> list[str]:
    """Each optional value that does not follow the guide.  An absent field is no problem."""
    return [f"{doc_id}: {f.layer}[{i}].{f.key} is not {f.expected}"
            for f in FIELDS for i, row in enumerate(_entries(gold, f.layer))
            if f.key in row and not f.valid(row[f.key])] + [
        f"{doc_id}: techniques[{i}].level.other is the id of the entry itself"
        for i, row in enumerate(_entries(gold, "techniques"))
        if isinstance(row.get("level"), dict) and row["level"].get("other") == row.get("id", "")] + [
        f"{doc_id}: {x.key} is not a list" for x in LISTS if x.key in gold and _list(gold, x) is None] + [
        f"{doc_id}: {x.key}[{i}] is not {x.expected}"
        for x in LISTS for i, row in enumerate(_list(gold, x) or []) if not x.valid(row)]


def coverage(gold: dict) -> dict[str, dict[str, int]]:
    return {f.name: {"entries": len(rows), "annotated": sum(f.key in r for r in rows)}
            for f in FIELDS for rows in [_entries(gold, f.layer)]}


def list_coverage(gold: dict) -> dict[str, int | None]:
    """The number of entries of each list beside the layers; None when the report was not annotated for it."""
    return {x.key: None if (rows := _list(gold, x)) is None else len(rows) for x in LISTS}


def compare_lists(a: dict, b: dict) -> dict[str, dict[str, Any] | None]:
    """The entries that two annotators both give, and F1 of the one against the other; None when one gave no list."""
    out: dict[str, dict[str, Any] | None] = {}
    for x in LISTS:
        one, other = _list(a, x), _list(b, x)
        if one is None or other is None:
            out[x.key] = None
            continue
        left, right = ({tuple(" ".join(str(r[k]).split()).casefold() for k in x.same) for r in side}
                       for side in (one, other))
        both, total = len(left & right), len(left) + len(right)
        out[x.key] = {"a": len(left), "b": len(right), "both": both,
                      "f1": round(2 * both / total, 4) if total else None}
    return out


def compare(a: dict, b: dict) -> dict[str, dict]:
    """The share of entries on which two golds of one report give the same value, among those both annotated."""
    out = {}
    for f in FIELDS:
        sides: list[dict[tuple, Any]] = []
        for gold in (a, b):
            sides.append({_identity(f.layer, r): r[f.key] for r in _entries(gold, f.layer) if f.key in r})
        both = sides[0].keys() & sides[1].keys()
        same = None if f.value is None else sum(f.value(sides[0][k]) == f.value(sides[1][k]) for k in both)
        out[f.name] = {"a": len(sides[0]), "b": len(sides[1]), "both": len(both), "same": same if both else None,
                       "agreement": round(same / len(both), 4) if both and same is not None else None}
    return out


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(CHUNK):
            digest.update(block)
    return digest.hexdigest()


def source_problems(root: Path) -> list[str]:
    """Each source file that is missing, or is not the one the gold was made from."""
    try:
        docs = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["docs"]
        wanted = [(str(d["doc_id"]), str(d["source"]["file"]), str(d["source"]["sha256"])) for d in docs]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"manifest.json cannot be read: {type(exc).__name__}"]
    out = []
    for doc_id, name, sha256 in wanted:
        path = root / doc_id / name
        if Path(doc_id).name != doc_id or Path(name).name != name:
            out.append(f"{doc_id}: the manifest names a path, not a file")
        elif not path.is_file():
            out.append(f"{doc_id}: {name} is missing")
        elif _sha256(path) != sha256:
            out.append(f"{doc_id}: {name} is not the file the gold was made from (sha256)")
    return out


def _valid_gold(path: Path) -> dict:
    gold = inhouse.read_gold(path)
    if bad := problems(gold, path.parent.name):
        sys.exit("\n".join(bad))
    return gold


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "coverage"):
        sub.add_parser(name).add_argument("--root", type=Path, default=inhouse.ROOT)
    p = sub.add_parser("compare")
    p.add_argument("a", type=Path)
    p.add_argument("b", type=Path)
    args = parser.parse_args()
    if args.command == "compare":
        one, other = _valid_gold(args.a), _valid_gold(args.b)
        print(json.dumps({**compare(one, other), **compare_lists(one, other)}, indent=1))
        return
    golds = {path.parent.name: inhouse.read_gold(path) for path in sorted(args.root.glob("*/gold.json"))}
    if not golds:
        sys.exit(f"no gold under {args.root}")
    if args.command == "coverage":
        print(json.dumps({doc_id: coverage(gold) | list_coverage(gold) for doc_id, gold in golds.items()}, indent=1))
        return
    found = [p for doc_id, gold in golds.items() for p in problems(gold, doc_id)] + source_problems(args.root)
    if found:
        sys.exit("\n".join(found))
    print(f"ok: {len(golds)} golds, their optional fields and their source files")


if __name__ == "__main__":
    main()
