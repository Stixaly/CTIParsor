"""scripts/build_indexes.py (#1594): an unreadable or malformed attack_manifest.json
must fail closed, not turn the sha256 check off."""
from __future__ import annotations

import hashlib

import pytest

from scripts import build_indexes as bi


def test_a_truncated_manifest_fails_closed(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"bundle")
    out = tmp_path / "out"
    out.mkdir()
    (out / "attack_manifest.json").write_text('{"sources": [{"file": "enter', encoding="utf-8")
    with pytest.raises(SystemExit):
        bi.check_bundle_sha(bundle, out)


def test_a_manifest_that_is_not_a_dict_fails_closed(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"bundle")
    out = tmp_path / "out"
    out.mkdir()
    (out / "attack_manifest.json").write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(SystemExit):
        bi.check_bundle_sha(bundle, out)


def test_an_unreadable_manifest_fails_closed(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"bundle")
    out = tmp_path / "out"
    (out / "attack_manifest.json").mkdir(parents=True)     # a directory: OSError on read
    with pytest.raises(SystemExit):
        bi.check_bundle_sha(bundle, out)


def test_a_valid_manifest_still_pins_the_bundle(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"bundle")
    out = tmp_path / "out"
    out.mkdir()
    (out / "attack_manifest.json").write_text(
        '{"sources": [{"file": "x/enterprise-attack.json", "sha256": "%s"}]}'
        % hashlib.sha256(b"bundle").hexdigest(), encoding="utf-8")
    bi.check_bundle_sha(bundle, out)                        # no error
