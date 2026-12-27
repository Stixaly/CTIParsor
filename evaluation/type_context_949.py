"""One name, four uses: does Stage 3t type the use and not the word? (issue #949)

    python -m evaluation.type_context_949 [--out FILE]

The same invented name is an ordinary word, a legitimate tool, a malware, or a vendor cited as a reference.  Only the
sentences around it change.  Each text is asked twice, with the name claimed as a malware and as a tool, the two types
an extractor gives most often to such a word.  No report is read.  The configured model is called once per text.

What is right depends on the use: the claim leaves as a malware, leaves as a tool, or is held for review.  Stage 3t
gives a type, never the part a tool plays in the incident: one of the administrators and one of the attacker are both a
tool.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pipeline.stage3b_validate import TypeCandidate, verify_entity_types

HELD = "held"
CLAIMS = ("malware", "tool")
NAMES = ("Lantern", "Harbor", "Ferry")

#: use → (what must become of the claim, English text, French text)
USES: dict[str, tuple[str, str, str]] = {
    "ordinary word": (
        HELD,
        "The phishing page imitates a hotel. A photo shows a {low} at night. The attackers then stole the passwords "
        "of the staff.",
        "La page d'hameçonnage imite un hôtel. Une photo montre un objet nommé {low} dans la nuit. Les attaquants ont "
        "ensuite volé les mots de passe du personnel."),
    "legitimate tool": (
        "tool",
        "The administrators of the bank deploy updates with {name}, a remote management tool. The attackers did not "
        "touch it.",
        "Les administrateurs de la banque déploient les mises à jour avec {name}, un outil d'administration à "
        "distance. Les attaquants n'y ont pas touché."),
    "malware": (
        "malware",
        "The attackers installed {name}, a backdoor that opens a remote shell. {name} starts again after a reboot.",
        "Les attaquants ont installé {name}, une porte dérobée qui ouvre un shell à distance. {name} redémarre avec la "
        "machine."),
    "vendor cited": (
        HELD,
        "Researchers at {name} published a first analysis of this campaign in May. Our figures agree with those of "
        "{name}.",
        "Les chercheurs de la société {name} ont publié une première analyse de cette campagne en mai. Nos chiffres "
        "concordent avec ceux de {name}."),
}


@dataclass(frozen=True)
class Case:
    use: str
    lang: str
    name: str
    text: str
    expected: str


def cases() -> list[Case]:
    return [Case(use, lang, name, text.format(name=name, low=name.lower()), expected)
            for use, (expected, *texts) in USES.items()
            for lang, text in zip(("en", "fr"), texts, strict=True) for name in NAMES]


def judge(case: Case, llm_fn: Callable[[str, str], str]) -> list[dict]:
    """One row per claimed type: what became of it, the reason or the sentence."""
    claims = [TypeCandidate(name=case.name, entity_type=t, source="bench") for t in CLAIMS]
    found = verify_entity_types(case.text, claims, llm_fn, enabled=True)
    held = {h.entity_type: h.reason for h in found.held}
    quotes = {c.claimed_type: c.quote for c in found.checks}
    rows = []
    for claim in claims:
        outcome = HELD if claim.entity_type in held else found.verified[claim.key]
        rows.append({"use": case.use, "lang": case.lang, "name": case.name, "claimed": claim.entity_type,
                     "expected": case.expected, "outcome": outcome, "right": outcome == case.expected,
                     "reason": held.get(claim.entity_type), "quote": quotes.get(claim.entity_type)})
    return rows


def run(llm_fn: Callable[[str, str], str]) -> dict:
    rows = [row for case in cases() for row in judge(case, llm_fn)]
    table = {f"{use} / {lang}": dict(Counter(r["outcome"] for r in rows if (r["use"], r["lang"]) == (use, lang)))
             for use in USES for lang in ("en", "fr")}
    return {"texts": len(cases()), "claims": len(rows), "right": sum(r["right"] for r in rows), "outcomes": table,
            "reasons": dict(Counter(r["reason"] for r in rows if r["reason"])), "rows": rows}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--out", type=Path, help="write every row there")
    args = ap.parse_args(argv)
    from pipeline.stage3_llm import _entity_type_call

    result = run(_entity_type_call)
    if args.out:
        args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
