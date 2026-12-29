#!/usr/bin/env python3
"""One sentence, changed in one way: does Stage 3d see the change (#960)?

    LLM_SEED=13 python -m evaluation.assertion_changes_960 --llm auto [--draws 3] --out <folder>

`verifier_bench` changes the relationship and leaves the text.  Here the relationship stays and the sentence changes: it
gets a date, it denies, it doubts, it names the company that says it, it says that the use is over, it speaks of an
earlier activity, or "the former" becomes "the latter".  In the last version the relationship is not supported, and the
answer must refuse it.  In all the others it is, and the answer must carry the right status (ADR-0119).

Each passage is judged with the two prompts of 3d: the one of a chunk, which asks for a single sentence that states the
relationship, and the one of the whole report.  Read the two lines of the antecedent together: a check that refuses
every "the former" looks right on the last one.  Coreference notes are off, as shipped.

The passages of `assertion_changes_960.json` are invented and were written before any model read them.  Each is judged
alone.  They show whether 3d can see a change in a plain sentence, not how often it does in a report."""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

CASES = Path(__file__).with_suffix(".json")
FIELDS = ("polarity", "modality", "epoch", "source")
DEFAULT = ("affirmed", "certain", "current", "report")
#: What each version of the sentence says; None when it does not support the relationship.
EXPECTED: dict[str, tuple[str, ...] | None] = {
    "plain": DEFAULT,
    "dated": DEFAULT,
    "denied": ("denied", "certain", "current", "report"),
    "hypothetical": ("affirmed", "hypothetical", "current", "report"),
    "third_party": ("affirmed", "certain", "current", "named_third_party"),
    "ended": ("affirmed", "certain", "past", "report"),
    "earlier": ("affirmed", "certain", "past", "report"),
    "antecedent_right": DEFAULT,
    "antecedent_wrong": None,
}
RIGHT, OTHER, REVIEW, REFUSED, ERROR = "right", "other status", "to review", "refused", "error"
PROMPTS = ("chunk", "report")
OUTCOMES = (RIGHT, OTHER, REVIEW, REFUSED, ERROR)


def load() -> list[dict[str, Any]]:
    return json.loads(CASES.read_text(encoding="utf-8"))


def judge(case: dict[str, Any], version: str, llm_fn: Callable[[str, str], str],
          prompt: str = "chunk") -> dict[str, Any]:
    """The outcome of Stage 3d for the relationship of `case`, on one version of its sentence."""
    from evaluation.verifier_bench import _PANNES_3D
    from models.schemas import EvidenceLabel
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipExtracted
    from pipeline.stage3d_verify import verify_relationships

    source, verb, target = case["claim"]
    claim = RelationshipExtracted(source_value=source, relationship_type=verb, target_value=target, confidence=0.8,
                                  evidence_label=EvidenceLabel.OBSERVED)
    out = cast(LLMEnrichmentResult, verify_relationships(
        f"{case['context']} {case['sentences'][version]}", LLMEnrichmentResult(relationships=[claim]), llm_fn,
        enabled=True, document=prompt == "report"))
    row: dict[str, Any] = {"id": case["id"], "language": case["language"], "version": version, "prompt": prompt,
                           "status": None}
    expected = EXPECTED[version]
    if out.relationships:
        status = out.relationships[0].assertion
        row["status"] = [getattr(status, f).value for f in FIELDS]
        return row | {"outcome": RIGHT if expected and tuple(row["status"]) == expected else OTHER}
    if out.rel_review:
        reason = getattr(out.rel_review[0], "reason", None)
        return row | {"outcome": ERROR if reason in _PANNES_3D else REVIEW, "reason": reason}
    return row | {"outcome": REFUSED if expected else RIGHT}


def settings() -> dict[str, str]:
    """The settings of the model and of 3d in force; no address and no key."""
    return {k: v for k, v in sorted(os.environ.items())
            if k.startswith("STIX_VERIFY_") or k in ("LLM_PROVIDER", "LLM_TEMPERATURE", "LLM_SEED", "VLLM_MODEL",
                                                     "VLLM_ENABLE_THINKING", "LLM_MAX_OUTPUT_TOKENS")}


def run(llm_fn: Callable[[str, str], str], draws: int = 1, versions: Sequence[str] = tuple(EXPECTED)) -> dict[str, Any]:
    """Every passage, `draws` times.  Each pass has its own LLM_SEED: with one seed a server gives the same answers."""
    first = os.environ.get("LLM_SEED", "").strip()
    rows = []
    try:
        for draw in range(draws):
            if first:
                os.environ["LLM_SEED"] = str(int(first) + draw)
            this = {"draw": draw + 1, "seed": os.environ.get("LLM_SEED") or None}
            rows += [judge(case, version, llm_fn, prompt) | this
                     for prompt in PROMPTS for case in load() for version in versions]
    finally:
        if first:
            os.environ["LLM_SEED"] = first
    return {"format": "assertion-changes/1", "draws": draws, "settings": settings(), "rows": rows}


def markdown(result: dict[str, Any]) -> str:
    heads = " | ".join(o.capitalize() for o in OUTCOMES)
    lines = [f"| The sentence | Prompt | Answers | {heads} | The other status |",
             "|---|---|--:|" + "--:|" * len(OUTCOMES) + "---|"]
    shown = {r["version"] for r in result["rows"]}
    for version, prompt in ((v, p) for v in EXPECTED if v in shown for p in PROMPTS):
        expected = EXPECTED[version]
        rows = [r for r in result["rows"] if (r["version"], r["prompt"]) == (version, prompt)]
        counts = Counter(r["outcome"] for r in rows)
        wrong = Counter(", ".join(f"{field} {r['status'][n]}" for n, field in enumerate(FIELDS)
                                  if r["status"][n] != expected[n]) if expected else "kept"
                        for r in rows if r["outcome"] == OTHER)
        lines.append(f"| {version} | {prompt} | {len(rows)} | " + " | ".join(str(counts[o]) for o in OUTCOMES) + " | "
                     + ("; ".join(f"{k} ({n})" for k, n in wrong.most_common()) or "–") + " |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--llm", choices=["auto"], required=True, help="the configured provider judges the passages")
    parser.add_argument("--draws", type=int, default=1)
    parser.add_argument("--only", choices=list(EXPECTED), action="append", help="these versions only (repeatable)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.draws < 1:
        parser.error("--draws must be at least 1")
    from pipeline.stage3_llm import _call_llm

    # below this number of relationships 3d does not ask the model, and every passage has one
    if (os.environ.get("STIX_VERIFY_MIN_RELS") or "1").strip() != "1":
        parser.error("STIX_VERIFY_MIN_RELS must be 1: a passage has a single relationship")
    result = run(_call_llm, args.draws, args.only or tuple(EXPECTED))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "changes.json").write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    text = markdown(result)
    (args.out / "changes.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
