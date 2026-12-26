"""The Makefile runs its lock and audit containers from the Dockerfile's digest-pinned
images, not from a tag (#1587)."""
from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def test_the_makefile_names_no_image_tag():
    makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
    assert not re.search(r"\b(?:python|node):[\w.-]+", makefile)


def test_the_dockerfile_pins_by_digest_the_images_the_makefile_reads():
    makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
    dockerfile = (_ROOT / "Dockerfile").read_text(encoding="utf-8")
    for name in ("PY_IMAGE", "NODE_IMAGE"):
        assert f"$({name})" in makefile
        assert re.search(rf'^ARG {name}="[^"@]+@sha256:[0-9a-f]{{64}}"$', dockerfile, re.M), name
