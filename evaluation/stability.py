"""Presentation stability of entities and citations (#1393).

The same report, written in another layout, must give the same bundle.  This bench
runs a base text and a variant through `run_document` (Stages 1, 2, 3r and 4 only:
no LLM, no model, no network, no analyst lists from the database) and compares what
each stage keeps:

  ingestion   the value is in the text the pipeline read (RunResult.text)
  extraction  the union of the entities found chunk by chunk
  merge       RunResult.entities
  export      every observable of the bundle, by value (SCO fields and file hashes)

Indicator patterns and relationships (type, source, target, by value, never by id)
are compared too.  A citation, the sentence that names an observable, is kept per
observable: a shifted sentence is not a loss, and a quote missing from the text read
is an error.

A variant may carry a known defect: `known_lost` names the values the defect loses
in the variant.  Each difference is `licit` (allowed for this variant), `known` (one
of the `known_lost` values) or `UNEXPECTED`.  The status of a variant is:

  unexpected difference  an UNEXPECTED difference or a missing expected value
  known defect           a `known_lost` value is missing from the variant
  stale mark             a known issue is marked, and nothing it loses is lost any more
  conforming             otherwise

A citation names its value when the sentence quoted holds the value whole.  A
variant's `named` values must be named in both texts.

Three groups of long or opposed texts (#1406, #1408, #1413) are checked beside the
variants: the merge of a statement and its denial, the prompt's list of indicators,
and the bundle of long lists.  Each reports its own line.

Run from the repository root with the project interpreter:
`python -m evaluation.stability`.  Exit code 0 when no difference is unexpected, no
mark is stale, the negation witness changes its output, and the opposed assertions
and the prompt list are as they must be; 1 otherwise.
"""
from __future__ import annotations

import functools
import hashlib
import logging
import re
import sys
from collections.abc import Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import zip_longest
from typing import Any
from unittest.mock import patch

from models.schemas import AssertionStatus, EntityType, RawEntity
from pipeline import host_artifacts, llm_stats, overrides, stage2_extraction
from pipeline.decisions import DENIED_PRESENCE_REASON, OPPOSITE_ASSERTION_REASON
from pipeline.entity_negation import hold_denied_names
from pipeline.orchestrator import STAGES, Document, RunOptions, RunResult, run_document
from pipeline.stage3_llm import (
    LLMEnrichmentResult,
    RelationshipExtracted,
    _merge_results,
    enrich_chunk,
)
from pipeline.temporal import TemporalAssertion

Pair = tuple[str, str]

STAGE_ORDER = ("ingestion", "extraction", "merge", "export")
# The stages that run: no LLM (3), no gazetteer, CyNER or GLiNER, no Stage 5.
RUN_STAGES = frozenset({"1", "2", "3r", "4"})

# STIX observable -> (the pipeline's entity type, the fields holding its value).
SCO_KINDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "ipv4-addr": ("ipv4", ("value",)),
    "ipv6-addr": ("ipv6", ("value",)),
    "domain-name": ("domain", ("value",)),
    "url": ("url", ("value",)),
    "email-addr": ("email", ("value",)),
    "mac-addr": ("mac_addr", ("value",)),
    "autonomous-system": ("asn", ("number", "name")),
    "file": ("file", ("name",)),
    "windows-registry-key": ("registry_key", ("key",)),
    "mutex": ("mutex", ("name",)),
    "process": ("command_line", ("command_line",)),
    "user-account": ("user_account", ("user_id",)),
}
# A file's hashes are observables of their own: each one is an entity of its own type.
HASH_KINDS = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-512": "sha512"}

FAILING = frozenset({"unexpected difference", "stale mark"})


def _norm(pair: Pair) -> Pair:
    """An AS number reads the same with or without its "AS" prefix (#779)."""
    kind, value = pair
    return (kind, value.upper().removeprefix("AS")) if kind == "asn" else pair


class CitationNotFound(Exception):
    """A citation the bundle quotes is not in the text the pipeline read: an error."""


def locate_citation(quote: str, text: str) -> None:
    """Check that `quote` is in `text`, whatever the runs of whitespace.

    A quote that is not there is an error.  Its offset is not kept: a shifted
    citation is not a loss.  Whitespace is not compared either: a sentence the
    pipeline joined across a line break reads the same words in the same order.
    An excerpt of a long sentence starts or ends with "…" where it is cut: the words
    between the cuts must be in the text.
    """
    kept = " ".join(quote.split()).removeprefix("…").removesuffix("…")
    if kept not in " ".join(text.split()):
        raise CitationNotFound(f"citation not in the text read: {quote!r}")


@dataclass(frozen=True)
class Snapshot:
    """What one text gives at each stage.  Ids and timestamps are not kept."""

    text: str
    chunks: int
    extraction: frozenset[Pair]
    merge: frozenset[Pair]
    export: frozenset[Pair]
    patterns: frozenset[str]
    relations: frozenset[tuple[str, str, str]]
    # The observables a located citation supports, as pairs.
    cited: frozenset[Pair]
    # The observables whose located citation holds their value whole.
    named: frozenset[Pair] = frozenset()


def _whole(value: str) -> re.Pattern[str]:
    """`value` as a whole: not inside a longer value, as in "C2_192.0.2.1" or next to a
    Chinese character.  "192.0.2.1" is not in "192.0.2.10" (#1622): only what would make
    the value longer counts, a digit after a digit."""
    before, after = ("0-9" if value[at:][:1].isdigit() else "A-Za-z0-9" for at in (0, -1))
    return re.compile(f"(?<![{before}]){re.escape(value)}(?![{after}])")


def _pair(entity: Any) -> Pair:
    return _norm((entity.entity_type.value, entity.value))


def _label(obj: Any) -> str:
    """What an object stands for: its pattern, its value, else its name."""
    return obj.get("pattern") or obj.get("value") or obj.get("name") or obj["type"]


def _sco_pairs(obj: Any) -> frozenset[Pair]:
    """The (entity type, value) pairs one observable carries: its value fields, and a
    file's hashes.  An object type with no value of its own gives none."""
    kind, fields = SCO_KINDS.get(obj["type"], ("", ()))
    if not kind:
        return frozenset()
    pairs = {_norm((kind, str(obj[field]))) for field in fields if field in obj}
    for algorithm, value in (obj.get("hashes") or {}).items():
        pairs.add((HASH_KINDS.get(algorithm, algorithm.lower()), value))
    return frozenset(pairs)


def _bundle_facts(result: RunResult) -> tuple[frozenset[Pair], frozenset[str],
                                              frozenset[tuple[str, str, str]], frozenset[Pair],
                                              frozenset[Pair]]:
    objects = list(result.bundle.objects) if result.bundle is not None else []
    by_id = {obj["id"]: obj for obj in objects}
    labels = {obj["id"]: _label(obj) for obj in objects}
    export = frozenset(pair for obj in objects for pair in _sco_pairs(obj))
    patterns = frozenset(obj["pattern"] for obj in objects if obj["type"] == "indicator")
    relations = frozenset((obj["relationship_type"], labels.get(obj["source_ref"], "?"),
                           labels.get(obj["target_ref"], "?"))
                          for obj in objects if obj["type"] == "relationship")
    based_on = {obj["source_ref"]: obj["target_ref"] for obj in objects
                if obj["type"] == "relationship" and obj["relationship_type"] == "based-on"}
    cited: set[Pair] = set()
    named: set[Pair] = set()
    for obj in objects:
        for mention in obj.get("x_ctiparsor_mentions") or []:
            sentence = mention.get("sentence") or ""
            if not sentence:
                continue
            locate_citation(sentence, result.text)
            # An Indicator's citation is the citation of the observable it is based on.
            target = by_id.get(based_on.get(obj["id"])) if obj["type"] == "indicator" else obj
            if target is not None:
                cited |= _sco_pairs(target)
                named |= {pair for pair in _sco_pairs(target) if _whole(pair[1]).search(sentence)}
    return export, patterns, relations, frozenset(cited), frozenset(named)


def _read(result: RunResult) -> Snapshot:
    export, patterns, relations, cited, named = _bundle_facts(result)
    return Snapshot(
        text=result.text,
        chunks=len(result.chunks),
        extraction=frozenset(_pair(e) for chunk in result.entities_per_chunk for e in chunk),
        merge=frozenset(_pair(e) for e in result.entities),
        export=export,
        patterns=patterns,
        relations=relations,
        cited=cited,
        named=named,
    )


@contextmanager
def _isolated() -> Iterator[None]:
    """The run reads no model, no host-artifact switch, no analyst list and no database.

    spaCy (`_nlp`), the host-artifact pass and the analyst overrides (read from the
    database when one is configured) are switched off, and put back on exit, also
    when the run raises.
    """
    with ExitStack() as stack:
        stack.enter_context(patch.object(stage2_extraction, "_nlp", None))
        stack.enter_context(patch.object(host_artifacts, "enabled", lambda: False))
        stack.enter_context(patch.object(overrides, "_load_active", lambda: (frozenset(), ())))
        yield


@functools.cache
def snapshot(text: str) -> Snapshot:
    """Run `text` through Stages 1, 2, 3r and 4, and read each stage's result.

    RunOptions is built here, not with RunOptions.from_env(): the environment does
    not choose the stages.
    """
    options = RunOptions(disabled=frozenset(STAGES) - RUN_STAGES)
    with _isolated():
        result = run_document(Document(text=text), options)
    return _read(result)


@dataclass(frozen=True)
class Variant:
    """A text and a presentation of it.

    `expected` pairs must be in the bundle of BOTH texts.  `expected_variant` pairs
    must be in the bundle of the variant only (a value the variant writes
    differently).  `allowed_added` and `allowed_lost` are the licit differences.
    `known_lost` are the values the known defect `known_issue` loses in the variant;
    `known_issue` is None when the variant must conform.  `named` values must be named
    by their citation in both texts.
    """

    name: str
    transformation: str
    base: str
    variant: str
    expected: frozenset[Pair] = frozenset()
    expected_variant: frozenset[Pair] = frozenset()
    allowed_added: frozenset[Pair] = frozenset()
    allowed_lost: frozenset[Pair] = frozenset()
    known_lost: frozenset[Pair] = frozenset()
    known_issue: int | None = None
    named: frozenset[Pair] = frozenset()


@dataclass(frozen=True)
class Change:
    """One difference between the base and the variant.

    `kind` is "lost" (present in the base at that stage, absent in the variant),
    "added" (the reverse), "type" (the same value under another type, for information),
    or "motif", "relation" or "citation" followed by "lost" or "added".  `stage` is the
    first stage where the value diverges.  `verdict` is "licit", "known",
    "UNEXPECTED", or "" for information.
    """

    kind: str
    subject: str
    stage: str
    pair: Pair | None
    verdict: str

    @property
    def value(self) -> str:
        """The value of the pair, or "" for a motif, a relation or a type note."""
        return self.pair[1] if self.pair else ""


@dataclass(frozen=True)
class Missing:
    """An expected value that a text does not export."""

    text: str
    pair: Pair
    verdict: str


@dataclass(frozen=True)
class Diagnosis:
    variant: Variant
    base: Snapshot
    var: Snapshot
    changes: tuple[Change, ...]
    missing: tuple[Missing, ...]
    status: str


def _mentions(label: str, value: str) -> bool:
    """Whether a pattern or a relation end quotes `value` (a URL without scheme is
    quoted as "'%://value%'": the LIKE of Stage 4, see _present)."""
    return label == value or f"'{value}'" in label or f"'%://{value}%'" in label


def _present(snap: Snapshot, pair: Pair) -> dict[str, bool]:
    kind, value = pair
    # A URL without a scheme has no observable of its own: Stage 4 exports it as the
    # motif that quotes it.  Only the whole value counts: "/guide" is not "/guide2".
    in_motif = kind == "url" and any(f"'%://{value}%'" in p for p in snap.patterns)
    whole = _whole(value)
    return {
        "ingestion": whole.search(snap.text) is not None,
        "extraction": pair in snap.extraction,
        "merge": pair in snap.merge,
        "export": pair in snap.export or in_motif,
    }


def _first_absent(snap: Snapshot, pair: Pair) -> str:
    present = _present(snap, pair)
    return next((s for s in STAGE_ORDER if not present[s]), "export")


def _quoted_verdict(labels: tuple[str, ...], changed: list[Change]) -> str:
    """The verdict of a motif or a relation: that of the changed values it quotes.

    It is UNEXPECTED when it quotes no changed value, or one whose change is unexpected;
    "known" when every quoted change is known; "licit" when all of them are licit."""
    verdicts = {c.verdict for c in changed if any(_mentions(label, c.value) for label in labels)}
    if not verdicts or "UNEXPECTED" in verdicts:
        return "UNEXPECTED"
    return "licit" if verdicts == {"licit"} else "known"


def _pair_verdict(kind: str, pair: Pair, variant: Variant) -> str:
    if (kind == "lost" and pair in variant.allowed_lost) or (kind == "added" and pair in variant.allowed_added):
        return "licit"
    if kind == "lost" and pair in variant.known_lost:
        return "known"
    return "UNEXPECTED"


def diagnose(variant: Variant, base: Snapshot, var: Snapshot) -> Diagnosis:
    """Compare two snapshots, stage by stage, and give the status of the variant."""
    pairs = (base.extraction | base.merge | base.export | var.extraction | var.merge | var.export
             | variant.expected | variant.expected_variant | variant.known_lost)
    changes: list[Change] = []
    for pair in sorted(pairs):
        before, after = _present(base, pair), _present(var, pair)
        stage = next((s for s in STAGE_ORDER if before[s] != after[s]), None)
        if stage is not None:
            kind = "lost" if before[stage] else "added"
            changes.append(Change(kind, f"{pair[0]} {pair[1]}", stage, pair, _pair_verdict(kind, pair, variant)))

    # The same value under another type: both losses and additions stay listed.
    for value in sorted({c.value for c in changes if c.pair}):
        group = [c for c in changes if c.pair and c.value == value]
        lost = sorted({c.pair[0] for c in group if c.kind == "lost" and c.pair})
        added = sorted({c.pair[0] for c in group if c.kind == "added" and c.pair})
        if lost and added:
            stage = next(c.stage for c in group if c.kind == "lost")
            changes.append(Change("type", f"{value}: {', '.join(lost)} -> {', '.join(added)}", stage, None, ""))

    # A citation can go while its observable stays: a loss at the export.
    for c_kind, c_old, c_new in (("lost", base.cited, var.cited), ("added", var.cited, base.cited)):
        for pair in sorted(c_old - c_new):
            if pair in base.export and pair in var.export:
                changes.append(Change(f"citation {c_kind}", f"{pair[0]} {pair[1]}", "export", pair,
                                      _pair_verdict(c_kind, pair, variant)))

    # A motif or a relation takes the verdict of the values it quotes.
    changed = [c for c in changes if c.kind in ("lost", "added") and c.pair]
    for m_kind, m_old, m_new in (("lost", base.patterns, var.patterns), ("added", var.patterns, base.patterns)):
        for pattern in sorted(m_old - m_new):
            changes.append(Change(f"motif {m_kind}", pattern, "export", None,
                                  _quoted_verdict((pattern,), changed)))
    for r_kind, r_old, r_new in (("lost", base.relations, var.relations), ("added", var.relations, base.relations)):
        for relation in sorted(r_old - r_new):
            changes.append(Change(f"relation {r_kind}", " | ".join(relation), "export", None,
                                  _quoted_verdict((relation[1], relation[2]), changed)))

    missing: list[Missing] = []
    for pair in sorted(variant.expected):
        if not _present(base, pair)["export"]:
            missing.append(Missing(f"in the base: {pair[0]} {pair[1]}", pair, "UNEXPECTED"))
    for pair in sorted(variant.expected | variant.expected_variant):
        if not _present(var, pair)["export"]:
            verdict = "known" if pair in variant.known_lost else "UNEXPECTED"
            missing.append(Missing(f"in the variant: {pair[0]} {pair[1]}, first absent at "
                                   f"{_first_absent(var, pair)}", pair, verdict))

    # A value that must be named by its citation, in either text: one line per text, all the unnamed values.
    for snap, where in ((base, "in the base"), (var, "in the variant")):
        unnamed = sorted(pair for pair in variant.named if pair not in snap.named)
        if unnamed:
            missing.append(Missing(f"citation {where}: {len(unnamed)} of {len(variant.named)} not named, "
                                   f"first {unnamed[0][0]} {unnamed[0][1]}", unnamed[0], "UNEXPECTED"))

    unexpected = any(c.verdict == "UNEXPECTED" for c in changes) or any(m.verdict == "UNEXPECTED" for m in missing)
    known_hit = any(not _present(var, pair)["export"] for pair in variant.known_lost)
    if unexpected:
        status = "unexpected difference"
    elif known_hit:
        status = "known defect"
    elif variant.known_issue is not None:
        status = "stale mark"
    else:
        status = "conforming"
    return Diagnosis(variant, base, var, tuple(changes), tuple(missing), status)


def compare(variant: Variant) -> Diagnosis:
    """The diagnosis of a variant, from the snapshots of its two texts."""
    return diagnose(variant, snapshot(variant.base), snapshot(variant.variant))


def render(d: Diagnosis) -> str:
    """The diagnosis as read in a terminal."""
    v = d.variant
    title = f"{v.name}  [{d.status}]" + (f"  (#{v.known_issue})" if v.known_issue else "")
    lines = [title,
             f"  transformation : {v.transformation}",
             f"  base           : {v.base[:110]!r}",
             f"  variant        : {v.variant[:110]!r}",
             f"  chunks         : base {d.base.chunks}, variant {d.var.chunks}"]
    for c in d.changes:
        verdict = f"  [{c.verdict}]" if c.verdict else ""
        lines.append(f"  {c.kind:<18} {c.subject} : first stage {c.stage}{verdict}")
    lines += [f"  absent  {m.text}  [{m.verdict}]" for m in d.missing]
    if not d.changes and not d.missing:
        lines.append("  no difference")
    return "\n".join(lines)


def names_kept(text: str, names: tuple[str, ...]) -> frozenset[str]:
    """The LLM names of `text` that pipeline.entity_negation keeps (the worker's rule).

    `hold_denied_names` runs in api/worker.py before Stage 4, on the names of the
    LLM and of the NAMED_TYPES entities.  Without a model these names are supplied
    by hand; the rule itself is the real function.
    """
    llm = LLMEnrichmentResult(malware_families=list(names))
    hold_denied_names([], llm, text, DENIED_PRESENCE_REASON)
    return frozenset(llm.malware_families)


NEGATION_AFFIRMED = "We observed Emotet in the intrusion."
NEGATION_DENIED = "We did not observe Emotet in the intrusion."

PLAIN_LINES = ("WellMess was downloaded from https://cdn-sync-portal.example.com/update/ms.bin.",
               "The C2 server is 192.0.2.10 and the alias is info@demo.example.com.")
PLAIN = "\n".join(PLAIN_LINES)
PLAIN_EXPECTED = frozenset({("url", "https://cdn-sync-portal.example.com/update/ms.bin"),
                            ("ipv4", "192.0.2.10"), ("email", "info@demo.example.com")})
# Neutral filler, long enough for more than one chunk (Stage 1 cuts at 3 000 characters).
FILLER = " ".join(["This paragraph only describes the layout of the report and names no indicator."] * 60)

SAME_CHUNK = "WellMess was downloaded from https://demo.example.com/A and https://demo.example.com/a."
TWO_CHUNKS = ("WellMess was downloaded from https://demo.example.com/A.\n\n" + FILLER
              + "\n\nThe same host also served https://demo.example.com/a.")
URL_A = ("url", "https://demo.example.com/A")
URL_LOWER_A = ("url", "https://demo.example.com/a")

PATH = "Host demo.example.com/guide"
PATH_THEN_MAIL = PATH + "\nMail info@demo.example.com"
MAIL_THEN_PATH = "Mail info@demo.example.com\n" + PATH
PATH_PAIR = ("url", "demo.example.com/guide")
PATH_EXPECTED = frozenset({PATH_PAIR, ("domain", "demo.example.com")})
MAIL = frozenset({("email", "info@demo.example.com")})

ASP_BASE = "The panel runs asp.net.\n\nIndicators\n- demo[.]example.com"
ASP_PAIR = ("domain", "asp.net")

SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SCO_TEXT = f"Dropper hash {SHA256} and host 2001:db8::1 and mac 00:1A:2B:3C:4D:5E."
SCO_EXPECTED = frozenset({("sha256", SHA256), ("ipv6", "2001:db8::1"), ("mac_addr", "00:1a:2b:3c:4d:5e")})

# File names in another script and with spaces (#1376).  Spaces need sure bounds: quotes, code, a "File name" row.
CYRILLIC_FILE = "Матеріали_конференції_pdf.exe"
SPACED_FILES = ("Форма заявки.zip", "K-Lite Codec Pack.exe")
SPACED_PAIRS = frozenset(("file", name) for name in SPACED_FILES)
QUOTED_FILES = "\n".join(f'The malware dropped "{name}" on the host.' for name in SPACED_FILES)

# A dotted name whose last label is no top-level domain is no domain, however it is laid out (#1374).
DOTTED_NAMES = ("agent.pdb", "net.webclient", "demo.example.com", "files.example.org")
DOTTED_TEXT = f"The implant logs {', '.join(DOTTED_NAMES)} at start."
DOTTED_EXPECTED = frozenset({("domain", "demo.example.com"), ("domain", "files.example.org")})


def _bullets(title: str, values: Iterable[str]) -> str:
    """A heading and one bullet per value, one line each."""
    return "\n".join([title, *(f"- {value}" for value in values)])


def _by_turns(*groups: tuple[str, ...]) -> list[str]:
    """The values of several groups dealt one at a time: the first of each, then the second of each."""
    return [value for turn in zip_longest(*groups) for value in turn if value is not None]


# #1408: more than 30 indicators, the cap of the prompt (Stage 3 shows 30, counts the rest).
# RFC 5737 addresses and example.com names.
LIST_IPS = tuple(f"192.0.2.{i}" for i in range(1, 21))
LIST_DOMAINS = tuple(f"host{i:02d}.example.com" for i in range(1, 16))
LIST_HASHES = tuple(hashlib.sha256(f"sample-{i}".encode()).hexdigest() for i in range(10))
LIST_CAP = 30
LIST_PAIRS = frozenset([("ipv4", v) for v in LIST_IPS] + [("domain", v) for v in LIST_DOMAINS]
                       + [("sha256", v) for v in LIST_HASHES])
# A documentation address gets no Indicator, so no citation.
LIST_NAMED = frozenset(pair for pair in LIST_PAIRS if pair[0] != "ipv4")
LIST_TEXT = _bullets("Indicators", (*LIST_IPS, *LIST_DOMAINS, *LIST_HASHES))

# #1413: 120 URLs and 120 e-mails.  Some share a host, some have paths that differ only in
# case (#1390), some e-mails sit on the host of a URL (#1391).
LONG_URLS = (*(f"https://demo.example.com/a/{i}" for i in range(60)),
             *(f"https://demo.example.com/{case}{i}" for i in range(10) for case in ("Case", "case")),
             *(f"https://h{i:02d}.example.com/x" for i in range(40)))
LONG_MAILS = (*(f"user{i}@demo.example.com" for i in range(60)),
              *(f"user{i}@h{i % 40:02d}.example.com" for i in range(60)))
LONG_PAIRS = frozenset([("url", u) for u in LONG_URLS] + [("email", m) for m in LONG_MAILS])
LONG_TEXT = _bullets("Links", (*LONG_URLS, *LONG_MAILS))

VARIANTS: tuple[Variant, ...] = (
    Variant("line breaks", "newlines replaced by spaces", PLAIN, PLAIN.replace("\n", " "),
            expected=PLAIN_EXPECTED),
    Variant("chunk limit", "neutral filler between the two lines (several chunks)", PLAIN,
            f"{PLAIN_LINES[0]}\n\n{FILLER}\n\n{PLAIN_LINES[1]}", expected=PLAIN_EXPECTED),
    Variant("repeated page header", "page header repeated before each line", PLAIN,
            f"ACME CTI Report, page 1\n{PLAIN_LINES[0]}\nACME CTI Report, page 2\n{PLAIN_LINES[1]}",
            expected=PLAIN_EXPECTED),
    Variant("table", "one row with separators against one cell per line",
            "Infrastructure | 192.0.2.10 | info@demo.example.com",
            "Infrastructure\n192.0.2.10\ninfo@demo.example.com",
            expected=frozenset({("ipv4", "192.0.2.10"), ("email", "info@demo.example.com")})),
    Variant("#1390 same chunk", "the two URLs of two chunks put in one chunk (fixed by #1428)", TWO_CHUNKS, SAME_CHUNK,
            expected=frozenset({URL_A, URL_LOWER_A})),
    Variant("#1391 e-mail before the path", "e-mail line added before the path (fixed by #1428)", PATH, MAIL_THEN_PATH,
            expected=PATH_EXPECTED, allowed_added=MAIL),
    Variant("#1391 e-mail after the path", "e-mail line added after the path (fixed by #1428)", PATH, PATH_THEN_MAIL,
            expected=PATH_EXPECTED, allowed_added=MAIL),
    Variant("#1392 defanged domain", "defanged domain added next to a technology name (fixed)", ASP_BASE,
            ASP_BASE + "\n- asp[.]net", expected=frozenset({("domain", "demo.example.com")}),
            expected_variant=frozenset({ASP_PAIR}), allowed_added=frozenset({ASP_PAIR})),
    Variant("observables: hash, IPv6, MAC", "the same observables, one per line", SCO_TEXT,
            SCO_TEXT.replace(" and ", "\n"), expected=SCO_EXPECTED),
    Variant("#1374 code names and domains, one per line", "commas replaced by line breaks", DOTTED_TEXT,
            "The implant logs at start:\n" + "\n".join(DOTTED_NAMES), expected=DOTTED_EXPECTED),
    Variant("#1374 code names and domains in a table", "one row per name", DOTTED_TEXT,
            "| Value | Note |\n|---|---|\n" + "\n".join(f"| {name} | seen |" for name in DOTTED_NAMES),
            expected=DOTTED_EXPECTED),
    Variant("#1376 Cyrillic file name", "the name on its own line", f"The archive {CYRILLIC_FILE} was sent.",
            f"The archive\n{CYRILLIC_FILE}\nwas sent.", expected=frozenset({("file", CYRILLIC_FILE)})),
    Variant("#1376 spaced file names in code", "quotes replaced by Markdown code", QUOTED_FILES,
            QUOTED_FILES.replace('"', "`"), expected=SPACED_PAIRS),
    Variant("#1376 spaced file names in table rows", "one \"File name\" row per name", QUOTED_FILES,
            "\n".join(f"| File name | {name} |" for name in SPACED_FILES), expected=SPACED_PAIRS),
    Variant("#1376 spaced file names in a table column", "the same names under a \"File name\" heading", QUOTED_FILES,
            "| File name | Note |\n|---|---|\n" + "\n".join(f"| {name} | opened |" for name in SPACED_FILES),
            expected=SPACED_PAIRS),
    # Without bounds the whole name is lost, as decided; a fragment ("Pack.exe") would be an unexpected addition.
    Variant("#1376 spaced file names without bounds", "quotes removed", QUOTED_FILES, QUOTED_FILES.replace('"', ""),
            allowed_lost=SPACED_PAIRS),
    Variant("#1408 30+ indicators reversed", "the list in reverse order", LIST_TEXT,
            _bullets("Indicators", reversed((*LIST_IPS, *LIST_DOMAINS, *LIST_HASHES))),
            expected=LIST_PAIRS, named=LIST_NAMED),
    Variant("#1408 30+ indicators dealt by type", "the list dealt one value per type in turn", LIST_TEXT,
            _bullets("Indicators", _by_turns(LIST_IPS, LIST_DOMAINS, LIST_HASHES)),
            expected=LIST_PAIRS, named=LIST_NAMED),
    Variant("#1413 120 URLs and 120 e-mails reversed", "the list in reverse order", LONG_TEXT,
            _bullets("Links", reversed((*LONG_URLS, *LONG_MAILS))), expected=LONG_PAIRS,
            named=LONG_PAIRS),
    Variant("#1413 120 URLs and 120 e-mails dealt by kind", "URLs and e-mails dealt in turn", LONG_TEXT,
            _bullets("Links", _by_turns(LONG_URLS, LONG_MAILS)), expected=LONG_PAIRS,
            named=LONG_PAIRS),
)


def render_negation() -> tuple[str, bool]:
    """The witness whose meaning changes: a denied name is held, an affirmed one is not.

    Returns the text and whether the two outputs differ, as they must.
    """
    affirmed = names_kept(NEGATION_AFFIRMED, ("Emotet",))
    denied = names_kept(NEGATION_DENIED, ("Emotet",))
    text = "\n".join([
        "negation witness (the meaning changes, so the output must differ)",
        f"  affirmed : {NEGATION_AFFIRMED!r} -> names kept {sorted(affirmed)}",
        f"  denied   : {NEGATION_DENIED!r} -> names kept {sorted(denied)}",
        "  differs  : " + ("yes" if affirmed != denied else "NO (unexpected difference)"),
    ])
    return text, affirmed != denied


# #1406: a statement and its denial of one relationship, with the dates of each (ADR-0156).
# The relationships are given by hand, as the negation witness does; the merge is the real one.
OPPOSED_STATED = "APT-X used Nacre in 2021."
OPPOSED_DENIED = "APT-X did not use Nacre in 2024."
OPPOSED_NAMES = {"threat_actors": ["APT-X"], "malware_families": ["Nacre"]}


def _opposed_rel(quote: str, *, denied: bool, year: str) -> RelationshipExtracted:
    return RelationshipExtracted(
        source_value="APT-X", relationship_type="uses", target_value="Nacre", evidence_text=quote,
        times=[TemporalAssertion(role="within", time_text=year, value=year, status="verified")],
        assertion=AssertionStatus(polarity="denied" if denied else "affirmed"))


def _claims(rels: Iterable[Any]) -> list[tuple[str, str, list[str]]]:
    return [(r.assertion.polarity.value, r.evidence_text, [t.value for t in r.times]) for r in rels]


def opposed_merges() -> dict[str, LLMEnrichmentResult]:
    """The merge of the two passages, in one chunk or in two, the statement first or the denial first."""
    stated = _opposed_rel(OPPOSED_STATED, denied=False, year="2021")
    denied = _opposed_rel(OPPOSED_DENIED, denied=True, year="2024")
    merges = {}
    for label, order in (("statement first", (stated, denied)), ("denial first", (denied, stated))):
        merges[f"one chunk, {label}"] = _merge_results(
            [LLMEnrichmentResult(relationships=list(order), **OPPOSED_NAMES)])
        merges[f"two chunks, {label}"] = _merge_results(
            [LLMEnrichmentResult(relationships=[rel], **OPPOSED_NAMES) for rel in order])
    return merges


def opposed_problems(merged: LLMEnrichmentResult) -> list[str]:
    """What a merge got wrong about the two passages; none when the statement ships with its
    own date and the denial waits for review with its own date."""
    problems = []
    if _claims(merged.relationships) != [("affirmed", OPPOSED_STATED, ["2021"])]:
        problems.append("statement")
    if _claims(merged.rel_review) != [("denied", OPPOSED_DENIED, ["2024"])]:
        problems.append("denial")
    elif merged.rel_review[0].reason != OPPOSITE_ASSERTION_REASON:
        problems.append("reason")
    return problems


def render_opposed() -> tuple[str, bool]:
    """Each layout and order of #1406, and whether each keeps polarity and dates."""
    lines = ["opposed assertions (#1406): a statement and its denial, one chunk or two, either order"]
    ok = True
    for label, merged in opposed_merges().items():
        problems = opposed_problems(merged)
        ok = ok and not problems
        lines.append(f"  {label:<26}: " + ("polarity and dates kept" if not problems
                                           else "NOT kept (" + ", ".join(problems) + ")"))
    return "\n".join(lines), ok


def ioc_prompt() -> tuple[int, int, frozenset[str]]:
    """What Stage 3 sends for the indicator list: the values it lists, the count it leaves out,
    and the types it lists.  The provider is a fake that keeps the prompt."""
    sent: list[str] = []

    def answer(system: str, user: str, provider: str | None = None) -> str:
        sent.append(user)
        return ""

    entities = [RawEntity(value=value, entity_type=kind) for kind, values in (
        (EntityType.IPV4, LIST_IPS), (EntityType.DOMAIN, LIST_DOMAINS), (EntityType.SHA256, LIST_HASHES))
        for value in values]
    before = llm_stats.snapshot()
    with patch("pipeline.stage3_llm._call_llm", side_effect=answer), \
         patch("pipeline.stage3_llm._provider_ready", return_value=True):
        enrich_chunk(LIST_TEXT, entities)
    omitted = llm_stats.delta(before, llm_stats.snapshot()).get("ioc_omitted", 0)
    listed = re.findall(r"^- \[(\w+)\] ", sent[0] if sent else "", re.MULTILINE)
    return len(listed), omitted, frozenset(listed)


def render_prompt() -> tuple[str, bool]:
    """The prompt's list of #1408: the cap holds, the rest is counted, and every type has a place."""
    listed, omitted, types = ioc_prompt()
    total = len(LIST_PAIRS)
    ok = listed == LIST_CAP and omitted == total - LIST_CAP and types == {"ipv4", "domain", "sha256"}
    text = "\n".join([
        f"prompt list (#1408): {listed} of {total} values listed, {omitted} counted as omitted, "
        f"types listed {sorted(types)}",
        "  " + ("as it must be" if ok else "NOT as it must be (unexpected difference)"),
    ])
    return text, ok


def main() -> int:
    """Print the diagnosis of every variant and the witnesses.

    The pipeline's own log lines are cut while the variants run; the report is the
    only output.  The previous logging level is put back afterwards.
    """
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        code = 0
        blocks = []
        for variant in VARIANTS:
            diagnosis = compare(variant)
            blocks.append(render(diagnosis))
            if diagnosis.status in FAILING:
                code = 1
        witness, differs = render_negation()
        opposed, opposed_ok = render_opposed()
        prompt, prompt_ok = render_prompt()
    finally:
        logging.disable(previous)
    print("\n\n".join(blocks))
    print()
    print(witness)
    print()
    print(opposed)
    print()
    print(prompt)
    return code if differs and opposed_ok and prompt_ok else 1


if __name__ == "__main__":
    sys.exit(main())
