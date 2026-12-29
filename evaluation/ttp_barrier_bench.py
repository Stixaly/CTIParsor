"""What Stage 3f keeps and refuses, on true and false (passage, technique) pairs (issue #960).

    python -m evaluation.ttp_barrier_bench --mode select --out docs/eval/ttp-barrier-bench.json

`verifier_bench` measures the barriers on relationships (3b, 3d, 3e).  Stage 3f judges techniques, so its
pairs and its table are apart.  Measurement only: `select_ttps` and `verify_ttps` are called as they are.

A passage is the text around a quote of the gold, which the annotators gave as the evidence of a technique.
Each passage is judged in one call, as in a run, with its true techniques and false ones made by rules:

- **near**: the technique of the same tactic whose definition shares the most words with the true one;
- **parent_or_sub**: the parent of the true technique, or the nearest of its sub-techniques;
- **other_tactic**: a technique that shares no tactic with the true one;
- **elsewhere**: a technique the report states, but in another passage;
- **not_stated**: a technique the annotators refused for this passage (negated, recommended or generic).

A false technique is never one of the gold of the report, except `elsewhere`, and `not_stated` when the
report states it in another place.  A `not_stated` technique is judged alone, in a passage of its own.
An id that ATT&CK revoked makes no pair: `_resolve` replaces it before Stage 3f, which never reads one.

A rule can still make a pair that a reader would accept: every false pair that is kept is written in the
local file (`--pairs`), to be read.  The published file has counts only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from evaluation import inhouse
from pipeline.evidence_span import locate, stated_in, words

TRUE = "true"
FALSE = ("near", "parent_or_sub", "other_tactic", "elsewhere", "not_stated")
KEPT, REFUSED, REVIEW, ERROR = "kept", "refused", "review", "error"
MODES = ("select", "verify")
#: The text on each side of a quote.  With the quote, a passage is about a third of a chunk of a report.
CONTEXT = 600

_WORD = re.compile(r"[a-z]{4,}")


@dataclass
class Passage:
    doc_id: str
    text: str
    pairs: dict[str, str] = field(default_factory=dict)      # ATT&CK id → category


def find_passage(text: str, quote: str) -> tuple[int, int] | None:
    """Where the quote is in the text, line breaks and typography aside; None when less than nine words in
    ten are there."""
    span = locate(quote, text, min_coverage=0.9)
    return (span.start, span.end) if span else None


def _holds(passage_words: str, quote: str | None) -> bool:
    return bool(quote) and stated_in(quote or "", passage_words)


def _window(text: str, start: int, end: int) -> str:
    low, high = max(0, start - CONTEXT), min(len(text), end + CONTEXT)
    while 0 < low < start and not text[low - 1].isspace():      # never a word cut in two
        low += 1
    while end < high < len(text) and not text[high].isspace():
        high -= 1
    return text[low:high]


class Catalogue:
    """The techniques of the ATT&CK index: names, tactics, families, and which definition is the nearest."""

    def __init__(self, techniques: dict[str, dict]):
        self.techniques = techniques
        self.words = {tid: set(_WORD.findall(f"{t['name']} {t.get('description', '')}".lower()))
                      for tid, t in techniques.items()}

    def tactics(self, tid: str) -> set[str]:
        return set(self.techniques[tid].get("tactics") or [])

    def nearest(self, tid: str, among: list[str]) -> str | None:
        """The technique of `among` whose definition is the closest (shared words over all words)."""
        mine = self.words[tid]
        scored = [(len(mine & self.words[o]) / (len(mine | self.words[o]) or 1), o) for o in sorted(among)]
        return max(scored, key=lambda s: s[0])[1] if scored else None

    def false_ones(self, tid: str, forbidden: set[str]) -> dict[str, str]:
        """One false technique per rule for the true `tid`, none of them in `forbidden`."""
        family = tid.split(".")[0]
        others = [o for o in self.techniques if o not in forbidden and o != tid]
        out: dict[str, str] = {}
        near = self.nearest(tid, [o for o in others if self.tactics(o) & self.tactics(tid)
                                  and not (o == family or o.startswith(f"{tid}."))])
        if near:
            out[near] = "near"
        grain = ([family] if family != tid and family in others else
                 [o for o in others if o.startswith(f"{tid}.")] if family == tid else [])
        level = self.nearest(tid, [o for o in grain if o not in out])
        if level:
            out[level] = "parent_or_sub"
        apart = sorted(o for o in others if self.tactics(o) and not self.tactics(o) & self.tactics(tid))
        if apart:
            pick = apart[int(hashlib.sha256(tid.encode()).hexdigest(), 16) % len(apart)]
            out.setdefault(pick, "other_tactic")
        return out


def load_catalogue() -> Catalogue:
    """The catalogue of the Enterprise techniques, from the index the pipeline uses."""
    from pipeline.mitre_db import get_techniques

    techniques = {t["id"]: t for t in get_techniques() if t.get("domain") == "enterprise-attack"}
    if not techniques:
        raise SystemExit("the ATT&CK index of the pipeline did not load")
    return Catalogue(techniques)


def build(docs: list[tuple[str, dict, str]], catalogue: Catalogue) -> tuple[list[Passage], dict[str, int]]:
    """The passages of the reports (`doc_id`, gold, text) with their pairs, and what could not be used."""
    skipped = {"quote_not_found": 0, "technique_not_in_attack": 0}
    passages: list[Passage] = []
    for doc_id, gold, text in docs:
        stated: list[tuple[str, int, int]] = []
        for t in gold.get("techniques", []):
            place = find_passage(text, t.get("quote") or "")
            if t["id"] not in catalogue.techniques:
                skipped["technique_not_in_attack"] += 1
            elif place is None:
                skipped["quote_not_found"] += 1
            else:
                stated.append((t["id"], *place))
        gold_ids = {t["id"] for t in gold.get("techniques", [])}
        mine: list[Passage] = []
        for start, end in sorted({(s, e) for _, s, e in stated}):
            passage = Passage(doc_id, _window(text, start, end))
            inside = words(passage.text)
            for tid, _, _ in stated:                      # another quote can be in the same window
                if any(_holds(inside, t.get("quote")) for t in gold["techniques"] if t["id"] == tid):
                    passage.pairs[tid] = TRUE
            here = sorted(t for t, s, e in stated if (s, e) == (start, end))
            passage.pairs.update(dict.fromkeys(here, TRUE))      # its own quote can be there at 90 % only
            # The rules start from the techniques of this quote, not from those of its neighbours.
            for tid in here:
                for other, category in catalogue.false_ones(tid, gold_ids).items():
                    passage.pairs.setdefault(other, category)
            mine.append(passage)
        for number, passage in enumerate(mine):
            far = mine[(number + len(mine) // 2) % len(mine)]
            families = {t.split(".")[0] for t, c in passage.pairs.items() if c == TRUE}
            for tid in sorted(t for t, c in far.pairs.items() if c == TRUE and t.split(".")[0] not in families)[:1]:
                passage.pairs.setdefault(tid, "elsewhere")
        for n in gold.get("negatives", []):
            if n.get("kind") != "technique" or n.get("id") not in catalogue.techniques:
                continue
            place = find_passage(text, n.get("quote") or "")
            if place is None:
                skipped["quote_not_found"] += 1
                continue
            passage = Passage(doc_id, _window(text, *place), {n["id"]: "not_stated"})
            # A quote of the gold for the same technique in this window would make the pair true.
            inside = words(passage.text)
            if not any(t["id"] == n["id"] and _holds(inside, t.get("quote")) for t in gold.get("techniques", [])):
                mine.append(passage)
        passages += mine
    return passages, skipped


def judge_select(passage: Passage, catalogue: Catalogue, llm_fn: Callable[[str, str], str]) -> dict[str, str]:
    """The decision of `select_ttps` on each pair of the passage."""
    from pipeline.stage3f_ttp_select import OK, TRUNCATED, select_ttps
    from pipeline.ttp_retrieval import TtpCandidate

    candidates = [TtpCandidate(attack_id=tid, name=catalogue.techniques.get(tid, {}).get("name", ""))
                  for tid in shuffled(passage)]
    answer = select_ttps(passage.text, candidates, llm_fn)
    if answer.status not in (OK, TRUNCATED):
        return {tid: ERROR for tid in passage.pairs}
    kept = {(t.mitre_id or "").upper() for t in answer.selected}
    review = {r.attack_id.upper() for r in answer.review}
    return {tid: KEPT if tid in kept else REVIEW if tid in review else REFUSED for tid in passage.pairs}


def judge_verify(passage: Passage, catalogue: Catalogue, llm_fn: Callable[[str, str], str]) -> dict[str, str]:
    """The decision of `verify_ttps` on each pair.  It holds every claim when its call fails: that is an error."""
    from pipeline.llm_parse import parse_numbered_claims
    from pipeline.stage3_llm import LLMEnrichmentResult, TTPExtracted
    from pipeline.stage3f_ttp_verify import verify_ttps

    order = shuffled(passage)
    answers: list[str] = []

    def call(system: str, user: str) -> str:
        answers.append(llm_fn(system, user))
        return answers[-1]

    claims = LLMEnrichmentResult(ttps=[
        TTPExtracted(technique_name=catalogue.techniques.get(tid, {}).get("name") or tid, mitre_id=tid)
        for tid in order])
    result = verify_ttps(passage.text, claims, call, enabled=True)
    if not answers or not answers[0] or parse_numbered_claims(answers[0], len(order)) is None:
        return {tid: ERROR for tid in order}
    kept = {(t.mitre_id or "").upper() for t in result.ttps}          # type: ignore[attr-defined]
    review = {r.attack_id.upper() for r in result.ttp_review}         # type: ignore[attr-defined]
    return {tid: KEPT if tid in kept else REVIEW if tid in review else REFUSED for tid in order}


def shuffled(passage: Passage) -> list[str]:
    """The candidates in an order that says nothing of their category, the same at each run."""
    order = sorted(passage.pairs)
    random.Random(hashlib.sha256(passage.text.encode()).hexdigest()).shuffle(order)  # noqa: S311
    return order


def interval(rows: list[tuple[str, bool]], draws: int = 2000) -> list[float] | None:
    """The 95 % interval of a share, over events drawn with replacement: two reports of one event are drawn
    together.  None with one event."""
    from evaluation.relation_readings_1022 import family_of

    by_event: dict[str, list[bool]] = defaultdict(list)
    for doc_id, value in rows:
        by_event[family_of(doc_id)].append(value)
    names = sorted(by_event)
    if len(names) < 2:
        return None
    rng = random.Random(960)  # noqa: S311 - a sample, not a secret
    shares = []
    for _ in range(draws):
        values = [v for name in rng.choices(names, k=len(names)) for v in by_event[name]]
        shares.append(sum(values) / len(values))
    shares.sort()
    return [round(shares[int(draws * 0.025)], 3), round(shares[int(draws * 0.975) - 1], 3)]


def table(judged: list[tuple[Passage, dict[str, str]]]) -> dict[str, dict]:
    """Per category: the pairs, each decision, and the share kept, the pairs in error left out of it."""
    out = {}
    for category in (TRUE, *FALSE):
        rows = [(p.doc_id, d[tid]) for p, d in judged for tid, c in p.pairs.items() if c == category]
        decided = [(doc, decision == KEPT) for doc, decision in rows if decision != ERROR]
        out[category] = {
            "pairs": len(rows),
            **{name: sum(1 for _, d in rows if d == name) for name in (KEPT, REFUSED, REVIEW, ERROR)},
            "kept_share": round(sum(k for _, k in decided) / len(decided), 3) if decided else None,
            "ci95": interval(decided) if decided else None}
    return out


def run(passages: list[Passage], catalogue: Catalogue, mode: str, llm_fn: Callable[[str, str], str]) -> dict:
    """Judge every passage in `mode`; the counts, the calls and their duration, and the pairs under `judged`."""
    judge = judge_select if mode == "select" else judge_verify
    judged, seconds = [], []
    for number, passage in enumerate(passages, start=1):
        begin = time.monotonic()
        judged.append((passage, judge(passage, catalogue, llm_fn)))
        seconds.append(time.monotonic() - begin)
        if number % 25 == 0:
            print(f"{mode}: {number}/{len(passages)} passages", file=sys.stderr, flush=True)
    seconds.sort()
    return {"mode": mode, "passages": len(passages), "calls": len(seconds),
            "median_call_seconds": round(seconds[len(seconds) // 2], 1) if seconds else None,
            "categories": table(judged), "judged": judged}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--gold", type=Path, default=None, help="folder of the in-house gold")
    parser.add_argument("--mode", choices=MODES, action="append", help="repeatable (default: both)")
    parser.add_argument("--limit", type=int, default=None, help="first N passages only")
    parser.add_argument("--out", type=Path, required=True, help="counts, without any text of a report")
    parser.add_argument("--pairs", type=Path, default=None, help="local file with the passages: not to be published")
    parser.add_argument("--dry-run", action="store_true", help="build the pairs and call no model")
    args = parser.parse_args(argv)

    from evaluation.verifier_bench import _texte_doc

    docs = inhouse.load(args.gold or inhouse.ROOT)
    if not docs:
        print("no gold report to measure", file=sys.stderr)
        return 2
    catalogue = load_catalogue()
    passages, skipped = build([(d.doc_id, d.gold, _texte_doc(d)) for d in docs], catalogue)
    passages = passages[:args.limit]
    report: dict = {"format": "ttp-barrier-bench/1", "reports": len(docs), "passages": len(passages),
                    "skipped": skipped, "context_characters": CONTEXT, "modes": {}}
    if args.dry_run:
        report["pairs"] = {c: sum(1 for p in passages for x in p.pairs.values() if x == c) for c in (TRUE, *FALSE)}
    else:
        from pipeline.stage3_llm import _call_llm

        local = []
        for mode in args.mode or MODES:
            result = run(passages, catalogue, mode, _call_llm)
            for passage, decisions in result.pop("judged"):
                local += [{"mode": mode, "doc_id": passage.doc_id, "text": passage.text, "id": tid,
                           "name": catalogue.techniques.get(tid, {}).get("name", ""),
                           "category": passage.pairs[tid], "decision": decisions[tid]} for tid in sorted(decisions)]
            report["modes"][mode] = result
        if args.pairs:
            args.pairs.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in local), encoding="utf-8")
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
