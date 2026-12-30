"""Issue #948 — the backlog conventions stay documented.

Static and offline checks on the two files that define how the backlog is
triaged (no network, no database):

1. `CONTRIBUTING.md` documents every label of the convention — the priorities
   `P0`–`P3`, the nine `area:*`, `needs-adr`, `needs-eval`, `blocked`, and the
   reserved `v1-required` / `v1-quality-review` — plus the language rule for
   new issues and the exceptions that publish outside a milestone
   (#1156, #932, #672). It must also document every label the issue forms in
   `.github/ISSUE_TEMPLATE/` apply on their own (none today: triage sets the
   labels on the Projects board).
2. `ROADMAP.md` links every GitHub milestone and names the columns of the
   Projects board.

Removing a convention from either file fails a test here.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
ROADMAP = ROOT / "ROADMAP.md"
TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"

#: The priority labels, as created on the repository (P0 = critical blocker, do first).
PRIORITY_LABELS = ["P0", "P1", "P2", "P3"]
#: The area labels, as created on the repository (exactly one per ticket).
AREA_LABELS = [
    "area:api",
    "area:ci",
    "area:community",
    "area:deploy",
    "area:detection",
    "area:eval",
    "area:frontend",
    "area:pipeline",
    "area:security",
]
#: The triage labels, as created on the repository.
TRIAGE_LABELS = ["needs-adr", "needs-eval", "blocked"]
#: Reserved to the history of the closed 1.0 tickets.
RESERVED_LABELS = ["v1-required", "v1-quality-review"]
CONVENTION_LABELS = PRIORITY_LABELS + AREA_LABELS + TRIAGE_LABELS + RESERVED_LABELS

#: Milestone title -> milestone number, as
#: `gh api repos/Stixaly/CTIParsor/milestones` returned them on 2026-12-22 (all open).
MILESTONES = {
    "1.2": 1,
    "1.3": 2,
    "1.4": 3,
    "1.5": 5,
    "2.0": 4,
    "Plus tard": 6,
}

#: The columns of the GitHub Projects board the triage goes through.
BOARD_COLUMNS = ["À trier", "Prêt", "En cours", "En revue", "Fait"]

#: Issues that publish their results outside any milestone (exceptions documented in CONTRIBUTING.md).
OUT_OF_MILESTONE_ISSUES = ["#1156", "#932", "#672"]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _labels_applied_by_issue_forms() -> list[str]:
    """The labels the issue forms apply on their own (their `labels:` key), if any."""
    labels: list[str] = []
    for form in sorted(TEMPLATES.glob("*.yml")):
        data = yaml.safe_load(form.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"{form.name} is not a YAML mapping"
        declared = data.get("labels") or []
        labels.extend(str(label) for label in declared)
    return labels


def test_contributing_documents_every_convention_label() -> None:
    text = _read(CONTRIBUTING)
    for label in CONVENTION_LABELS:
        assert f"`{label}`" in text, f"CONTRIBUTING.md no longer documents the label `{label}`"


def test_contributing_documents_every_label_the_issue_forms_apply() -> None:
    text = _read(CONTRIBUTING)
    applied = _labels_applied_by_issue_forms()
    for label in applied:
        assert f"`{label}`" in text, f"the issue forms apply `{label}` but CONTRIBUTING.md does not document it"
    assert not applied or all(label in CONVENTION_LABELS or label in text for label in applied)


def test_contributing_documents_the_language_rule_and_the_exceptions() -> None:
    text = _read(CONTRIBUTING)
    assert "French" in text and "English" in text, "CONTRIBUTING.md no longer states the language convention"
    for issue in OUT_OF_MILESTONE_ISSUES:
        assert issue in text, f"CONTRIBUTING.md no longer names the out-of-milestone exception {issue}"


def test_roadmap_links_every_milestone() -> None:
    text = _read(ROADMAP)
    for name, number in MILESTONES.items():
        pattern = rf"\[{re.escape(name)}\]\(https://github\.com/Stixaly/CTIParsor/milestone/{number}\)"
        assert re.search(pattern, text), f"ROADMAP.md no longer links the milestone {name} (milestone/{number})"


def test_roadmap_names_the_projects_board_and_its_columns() -> None:
    text = _read(ROADMAP)
    assert "https://github.com/Stixaly/CTIParsor/projects" in text, "ROADMAP.md no longer links the Projects board"
    for column in BOARD_COLUMNS:
        assert column in text, f"ROADMAP.md no longer names the board column «{column}»"


def test_the_changelog_entry_exists_and_opens_with_a_bold_bullet() -> None:
    # A release moves the entry from changelog.d/ to CHANGELOG.md.
    entry = ROOT / "changelog.d" / "948.md"
    text = entry.read_text(encoding="utf-8") if entry.is_file() else _read(ROOT / "CHANGELOG.md")
    assert re.search(r"^- \*\*[^*]*\(#948\)", text, re.MULTILINE), "no entry opens with a bold bullet that names #948"
