"""Issue #1220 (Part B): the 11 ADRs whose code is delivered must not stay
"Proposed", and the promised-but-never-opened follow-ups must be tracked in a
dated document.

- every ADR listed in the issue (0115, 0117, 0118, 0119, 0121, 0133, 0136,
  0137, 0138, 0139, 0140) has an explicit, dated status: `Accepted` (or
  `Amended`) with the decision date 2026-12-19 (ADR-0060: a decision is
  explicit — accept, amend or reject), and the index `docs/adr/README.md`
  agrees;
- ADR-0119 records, as a dated amendment, that #1047 asked for the opposite
  (a denied relation must not ship) and why that is not retained;
- `docs/eval/follow-ups-2026-12-19.md` exists and references every issue
  number of #1220's measurement and feature lines.

Documentation-only test: no database, no LLM.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADR_DIR = ROOT / "docs" / "adr"
ADR_README = ADR_DIR / "README.md"
FOLLOW_UPS = ROOT / "docs" / "eval" / "follow-ups-2026-12-19.md"

#: The 11 ADRs of issue #1220 section 1.
ADR_NUMBERS = ["0115", "0117", "0118", "0119", "0121", "0133",
               "0136", "0137", "0138", "0139", "0140"]
DECISION_DATE = "2026-12-19"
STATUS_RE = re.compile(r"^\*\*Status:\*\*\s*(?P<status>.+?)\s*$", re.MULTILINE)

#: Every issue number the follow-ups document must reference (#1220 sections
#: 2 and 3: promised measurements and announced-but-undelivered features).
FOLLOW_UP_ISSUES = ["#1006", "#666", "#967", "#934", "#970", "#975", "#670",
                    "#935", "#981", "#958", "#960", "#951", "#969", "#966",
                    "#976", "#1142", "#1040", "ADR-0090"]


def _adr_file(number: str) -> Path:
    matches = sorted(ADR_DIR.glob(f"{number}-*.md"))
    assert len(matches) == 1, f"ADR-{number}: expected one file, got {matches}"
    return matches[0]


def _status_line(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    found = STATUS_RE.findall(text)
    assert len(found) == 1, f"{path.name}: expected exactly one Status line, got {found}"
    return found[0]


def test_every_listed_adr_has_an_explicit_dated_status():
    for number in ADR_NUMBERS:
        status = _status_line(_adr_file(number))
        assert status.startswith(("Accepted", "Amended")), (
            f"ADR-{number}: status must be Accepted/Amended, got {status!r}"
        )
        assert DECISION_DATE in status, (
            f"ADR-{number}: the decision must be dated {DECISION_DATE}, got {status!r}"
        )


def test_adr_index_agrees():
    index = ADR_README.read_text(encoding="utf-8")
    for number in ADR_NUMBERS:
        rows = [line for line in index.splitlines() if f"[{number}]" in line]
        assert len(rows) == 1, f"ADR-{number}: expected one index row, got {len(rows)}"
        assert "Accepted" in rows[0], f"ADR-{number}: index row not Accepted: {rows[0][:120]}"
        assert DECISION_DATE in rows[0], f"ADR-{number}: index row not dated {DECISION_DATE}"


def test_adr_0119_documents_the_1047_contradiction_as_a_dated_amendment():
    text = _adr_file("0119").read_text(encoding="utf-8")
    assert re.search(r"^## Amendment \(2026-12-19", text, re.MULTILINE), (
        "ADR-0119 must carry a dated amendment (2026-12-19)"
    )
    amendment = text.split("## Amendment (2026-12-19", 1)[1]
    assert "#1047" in amendment, "the amendment must name issue #1047"
    assert "#1194" in amendment, "the amendment must name PR #1194 (effectivity)"


def test_followups_document_exists_and_references_every_issue():
    assert FOLLOW_UPS.is_file(), f"missing {FOLLOW_UPS.relative_to(ROOT)}"
    text = FOLLOW_UPS.read_text(encoding="utf-8")
    assert "#1220" in text, "the document must name its parent issue #1220"
    assert DECISION_DATE in text, f"the document must be dated {DECISION_DATE}"
    for ref in FOLLOW_UP_ISSUES:
        assert ref in text, f"{FOLLOW_UPS.name}: missing reference {ref}"
