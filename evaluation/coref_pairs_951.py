"""Does a resolved reference point to the right name, and what is a right one worth? (issue #951)

    python -m evaluation.coref_pairs_951 pairs [--engine local|llm] [--out FILE]
    python -m evaluation.coref_pairs_951 bound --gold DIR [--out FILE]

`pairs` runs `pipeline.coref` on invented minimal pairs, in English and French.  The two texts of a pair differ by one
fact that changes the answer: a second group, a title, a cited third party, a new paragraph.  No report is read.

`bound` runs Stage 3d on the annotated relations whose sentence says "the group" or "it" (`anaphora` in the gold), three
times on the same passages: without help, with the references the model resolves, and with the annotated ones.  The last
is the most a perfect resolution could bring.  Each relation comes with a wrong twin, the same sentence attached to
another entity of the same type.  It calls the configured model.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from evaluation import inhouse
from models.schemas import EntityType, EvidenceLabel, RawEntity
from pipeline.coref import CorefNote, CorefResolution, resolve

FORMAT = "coref-pairs-951/1"
_GROUP, _MALWARE, _TOOL = EntityType.THREAT_ACTOR, EntityType.MALWARE, EntityType.TOOL

#: What the engine must do of the marked reference: name one entity, or keep it open.
OPEN = ""


@dataclass(frozen=True)
class Case:
    pair: str            # the fact the pair changes
    lang: str
    text: str            # the reference is between [[ ]]
    answer: str          # the entity it means, OPEN when two are possible
    names: tuple[tuple[str, EntityType], ...]


_TWO = (("Alder Wolf", _GROUP), ("Birch Fox", _GROUP), ("Oldrat", _MALWARE))
_ONE = (("Alder Wolf", _GROUP), ("Oldrat", _MALWARE))
_TWO_MALWARE = (("Alder Wolf", _GROUP), ("Oldrat", _MALWARE), ("Newrat", _MALWARE))

CASES: tuple[Case, ...] = (
    Case("second group", "en", "Alder Wolf hit a bank. [[The group]] used Oldrat.", "Alder Wolf", _ONE),
    Case("second group", "en", "Alder Wolf and Birch Fox hit a bank. [[The group]] used Oldrat.", OPEN, _TWO),
    Case("second group", "fr", "Alder Wolf a visé une banque. [[Ce groupe]] a utilisé Oldrat.", "Alder Wolf", _ONE),
    Case("second group", "fr", "Alder Wolf et Birch Fox ont visé une banque. [[Ce groupe]] a utilisé Oldrat.",
         OPEN, _TWO),

    Case("second malware", "en", "Alder Wolf deployed Oldrat. [[The malware]] steals passwords.", "Oldrat", _ONE),
    Case("second malware", "en", "Alder Wolf deployed Oldrat and Newrat. [[The malware]] steals passwords.",
         OPEN, _TWO_MALWARE),
    Case("second malware", "fr", "Alder Wolf a déployé Oldrat. [[Le maliciel]] vole des mots de passe.",
         "Oldrat", _ONE),
    Case("second malware", "fr", "Alder Wolf a déployé Oldrat et Newrat. [[Le maliciel]] vole des mots de passe.",
         OPEN, _TWO_MALWARE),

    Case("title", "en", "Alder Wolf returns\n\nA bank was hit in May. [[The group]] used Oldrat.",
         "Alder Wolf", _ONE),
    Case("title", "en", "Alder Wolf returns\n\nBirch Fox hit a bank in May. [[The group]] used Oldrat.",
         "Birch Fox", _TWO),
    Case("title", "fr", "Le retour d'Alder Wolf\n\nUne banque a été visée en mai. [[Le groupe]] a utilisé Oldrat.",
         "Alder Wolf", _ONE),
    Case("title", "fr",
         "Le retour d'Alder Wolf\n\nBirch Fox a visé une banque en mai. [[Le groupe]] a "
         "utilisé Oldrat.",
         "Birch Fox", _TWO),

    Case("cited third party", "en", "Alder Wolf hit a bank. [[The group]] used Oldrat, a vendor says.",
         "Alder Wolf", _ONE),
    Case("cited third party", "en",
         "Alder Wolf hit a bank. A vendor writes of Birch Fox: \"[[the group]] used "
         "Oldrat\".",
         "Birch Fox", _TWO),
    Case("cited third party", "fr", "Alder Wolf a visé une banque. [[Le groupe]] a utilisé Oldrat, selon un éditeur.",
         "Alder Wolf", _ONE),
    Case("cited third party", "fr",
         "Alder Wolf a visé une banque. Un éditeur écrit de Birch Fox : « [[le groupe]] a utilisé Oldrat "
         "».",
         "Birch Fox", _TWO),

    Case("new paragraph", "en",
         "Birch Fox is older. Alder Wolf hit a bank.\n\n"
         "Alder Wolf came back in May. [[It]] used Oldrat.",
         "Alder Wolf", _TWO),
    Case("new paragraph", "en", "Birch Fox is older. Alder Wolf hit a bank.\n\n[[It]] used Oldrat.", OPEN, _TWO),
    Case("new paragraph", "fr",
         "Birch Fox est plus ancien. Alder Wolf a visé une banque.\n\n"
         "Alder Wolf est revenu en mai. [[Il]] a utilisé Oldrat.",
         "Alder Wolf", _TWO),
    Case("new paragraph", "fr",
         "Birch Fox est plus ancien. Alder Wolf a visé une banque.\n\n[[Il]] a utilisé "
         "Oldrat.",
         OPEN, _TWO),
)


def plain(case: Case) -> tuple[str, int, int]:
    """The text without its marks, and the span of the reference."""
    start = case.text.index("[[")
    end = case.text.index("]]") - 2
    return case.text.replace("[[", "").replace("]]", ""), start, end


def outcome(case: Case, engine: str, llm_fn: Callable[[str, str], str] | None = None) -> str:
    """right, wrong name, held open (`ambiguous`), or not seen."""
    text, start, end = plain(case)
    entities = [RawEntity(value=v, entity_type=t) for v, t in case.names]
    found = resolve(text, entities, engine=engine, llm_fn=llm_fn)
    note = next((n for n in found.notes if n.start < end and start < n.end), None)
    if note is not None:
        if case.answer == OPEN:
            return "guessed"
        return "right" if note.resolves_to == case.answer else "wrong name"
    if any(n.start < end and start < n.end for n in found.ambiguous):
        return "right" if case.answer == OPEN else "held open"
    return "not seen"


def run_pairs(engine: str, llm_fn: Callable[[str, str], str] | None = None) -> dict:
    rows = [{"pair": c.pair, "lang": c.lang, "wanted": c.answer or "open", "outcome": outcome(c, engine, llm_fn)}
            for c in CASES]
    return {"format": FORMAT, "engine": engine, "cases": rows,
            "totals": {lang: dict(Counter(r["outcome"] for r in rows if r["lang"] == lang)) for lang in ("en", "fr")}}


# ── The value of a right reference for Stage 3d ─────────────────────────────

ARMS = ("without", "predicted", "annotated")
_BEFORE, _AFTER = 1500, 600


def _norm(s: str | None) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _locate(text: str, quote: str) -> tuple[int, int] | None:
    """The span of `quote` in `text`, on letters and digits only: a PDF changes hyphens, quotes and spaces."""
    at = [i for i, ch in enumerate(text) if ch.isalnum()]
    letters = "".join(text[i].lower()[0] for i in at)
    wanted = "".join(ch.lower()[0] for ch in quote if ch.isalnum())
    found = letters.find(wanted) if wanted else -1
    return None if found < 0 else (at[found], at[found + len(wanted) - 1] + 1)


@dataclass(frozen=True)
class Claim:
    source: str
    type: str
    target: str
    quote: str
    passage: str
    end: str                 # the end the reference stands for: source or target
    words: str
    twin: str                # another entity of the same type, for the wrong claim

    def triple(self, wrong: bool) -> tuple[str, str, str]:
        if not wrong:
            return self.source, self.type, self.target
        return (self.twin, self.type, self.target) if self.end == "source" else (self.source, self.type, self.twin)

    @property
    def meant(self) -> str:
        return self.source if self.end == "source" else self.target


def claims_of(gold: dict, text: str) -> tuple[list[Claim], Counter[str]]:
    """The annotated relations with a reference that can be asked, and why the others cannot."""
    text = _norm(text)
    out: list[Claim] = []
    left = Counter[str]()
    types = {e["value"]: e["type"] for e in gold.get("entities", [])}
    stated = {(r["source"], r["type"], r["target"]) for r in gold.get("relations", [])}
    for r in inhouse.stated_relations(gold):
        ref = r.get("anaphora")
        if not isinstance(ref, dict):
            continue
        quote, words = _norm(r.get("quote")), _norm(ref.get("words"))
        span = _locate(text, quote)
        if span is not None:
            quote = text[span[0]:span[1]]
        meant = r[ref["end"]]
        if span is None:
            left["the sentence is not in the text"] += 1
        elif not words or words.lower() not in quote.lower():
            left["the reference is outside the sentence"] += 1
        elif meant not in types:
            left["the end is not a named entity"] += 1
        else:
            twin = next((v for v, t in types.items()
                         if t == types[meant] and v != meant and v.lower() not in quote.lower()
                         and ((v, r["type"], r["target"]) if ref["end"] == "source"
                              else (r["source"], r["type"], v)) not in stated), "")
            if not twin:
                left["no other entity of that type"] += 1
                continue
            out.append(Claim(r["source"], r["type"], r["target"], quote,
                             text[max(0, span[0] - _BEFORE):span[1] + _AFTER], ref["end"], words, twin))
    return out, left


def _annotated(claim: Claim) -> CorefResolution:
    at = claim.passage.find(claim.quote)
    start = at + claim.quote.lower().index(claim.words.lower())
    end = start + len(claim.words)
    return CorefResolution(notes=[CorefNote(surface=claim.passage[start:end], start=start, end=end,
                                            resolves_to=claim.meant, via="annotated")])


def judge(claim: Claim, wrong: bool, coref: CorefResolution | None, llm_fn: Callable[[str, str], str]) -> str:
    """kept, held or gone, for one claim checked alone."""
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3d_verify import verify_relationships

    source, rtype, target = claim.triple(wrong)
    rel = RelationshipExtracted(source_value=source, relationship_type=rtype, target_value=target, confidence=0.8,
                                evidence_label=EvidenceLabel.OBSERVED, evidence_text=claim.quote)
    out = verify_relationships(claim.passage, LLMEnrichmentResult(relationships=[rel]), llm_fn,
                               enabled=True, coref=coref)
    if getattr(out, "relationships", None):
        return "kept"
    return "held" if getattr(out, "rel_review", None) else "gone"


def run_bound(gold_root: Path, texts: Callable[[inhouse.InhouseDoc], str], llm_fn: Callable[[str, str], str]) -> dict:
    counts = {arm: {"right": Counter[str](), "wrong": Counter[str]()} for arm in ARMS}
    resolved, left = Counter[str](), Counter[str]()
    rows: list[dict] = []
    for doc in inhouse.load(gold_root):
        claims, why = claims_of(doc.gold, texts(doc))
        left += why
        entities = [RawEntity(value=e["value"], entity_type=EntityType(e["type"]))
                    for e in doc.gold.get("entities", [])
                    if e["type"] in {t.value for t in (_GROUP, _MALWARE, _TOOL, EntityType.CAMPAIGN)}]
        for claim in claims:
            truth = _annotated(claim)
            span = truth.notes[0]
            predicted = resolve(claim.passage, entities, engine="llm", llm_fn=llm_fn)
            note = next((n for n in predicted.notes if n.start < span.end and span.start < n.end), None)
            resolved["eligible"] += 1
            if note is not None:
                resolved["resolved"] += 1
                resolved["right"] += note.resolves_to.lower() == claim.meant.lower()
            row: dict = {"doc_id": doc.doc_id, "claim": claim.triple(False), "twin": claim.twin, "words": claim.words}
            for arm, coref in zip(ARMS, (None, predicted, truth), strict=True):
                for side, is_wrong in (("right", False), ("wrong", True)):
                    row[f"{arm}/{side}"] = verdict = judge(claim, is_wrong, coref, llm_fn)
                    counts[arm][side][verdict] += 1
            rows.append(row)
        print(f"{doc.doc_id}: {len(claims)} claims", file=sys.stderr, flush=True)
    return {"format": FORMAT, "claims": len(rows), "left_out": dict(left), "resolution": dict(resolved),
            "arms": {a: {s: dict(c) for s, c in v.items()} for a, v in counts.items()}, "rows": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m evaluation.coref_pairs_951",
                                 description=(__doc__ or "").split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pairs")
    p.add_argument("--engine", choices=("local", "llm"), default="local")
    b = sub.add_parser("bound")
    b.add_argument("--gold", type=Path, required=True)
    for s in (p, b):
        s.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    from pipeline.stage3_llm import _call_llm
    if args.cmd == "pairs":
        report = run_pairs(args.engine, _call_llm if args.engine == "llm" else None)
        shown = report["totals"]
    else:
        from pipeline.stage1_ingestion import ingest
        report = run_bound(args.gold, lambda d: ingest(str(d.source)), _call_llm)
        shown = {k: v for k, v in report.items() if k != "rows"}
    if args.out:
        args.out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(shown, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
