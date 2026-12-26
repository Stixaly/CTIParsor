"""The Makefile's .secrets/db_password comment (#1602) states the modes the recipe sets:
644 for the file and 700 for the directory, as setup.sh does."""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MAKEFILE = REPO / "Makefile"


def _comment_above_the_target() -> str:
    lines = MAKEFILE.read_text(encoding="utf-8").splitlines()
    start = lines.index(".secrets/db_password: $(CTI_ENV_FILE)")
    block: list[str] = []
    for line in reversed(lines[:start]):
        if not line.startswith("#"):
            break
        block.insert(0, line)
    return " ".join(line[1:].strip() for line in block)


def test_the_comment_states_the_modes_the_recipe_sets():
    comment = _comment_above_the_target()

    assert "The file is 600" not in comment
    assert "The file is 644 and the directory 700" in comment
    recipe = MAKEFILE.read_text(encoding="utf-8")
    assert "chmod 700 .secrets" in recipe and "chmod 644 .secrets/db_password" in recipe
