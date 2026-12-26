"""scripts/check_requirement_floors.py (#1676): two files with different floors for the
same package must not let one of them go unchecked."""
from __future__ import annotations

import pytest

from scripts import check_requirement_floors as crf


def test_two_different_floors_for_one_package_are_refused(tmp_path):
    (tmp_path / "requirements.txt").write_text("httpx>=0.27\n", encoding="utf-8")
    (tmp_path / "requirements-full.txt").write_text("httpx>=0.20\n", encoding="utf-8")

    with pytest.raises(SystemExit, match="httpx"):
        crf.floors(tmp_path)


def test_the_same_floor_in_two_files_is_one_floor(tmp_path):
    (tmp_path / "requirements.txt").write_text("httpx>=0.27\n", encoding="utf-8")
    (tmp_path / "requirements-full.txt").write_text("httpx>=0.27\n", encoding="utf-8")

    assert crf.floors(tmp_path)["httpx"][0] == "0.27"
