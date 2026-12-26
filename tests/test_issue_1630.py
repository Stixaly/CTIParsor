"""scripts/check_requirement_floors.py (#1630): every non-lock requirements file is
read, not a fixed list of five, so the floors of the OpenCTI and API files are checked."""
from __future__ import annotations

from pathlib import Path

from scripts import check_requirement_floors as crf

REQUIREMENTS = Path(__file__).resolve().parent.parent / "requirements"


def test_the_api_and_opencti_floors_are_read():
    found = crf.floors(REQUIREMENTS)

    assert found["playwright"][0] == "1.44"
    assert found["pycti"] == ("7.261215.0", "requirements-opencti.txt")
    assert found["opentelemetry-api"][1] == "requirements-opencti-overrides.txt"
    assert found["setuptools"] == ("84.1.0", "requirements-opencti-overrides.txt")


def test_a_lock_file_is_not_read(tmp_path):
    (tmp_path / "requirements.txt").write_text("httpx>=0.27\n", encoding="utf-8")
    (tmp_path / "requirements-api.lock.txt").write_text("httpx==0.1.0\n", encoding="utf-8")

    assert crf.floors(tmp_path) == {"httpx": ("0.27", "requirements.txt")}
