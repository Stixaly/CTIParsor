"""scripts/build_indexes.py (security review of #976): /tmp is not a bundle
search directory, and a bundle found in one must match the sha256 the output
track's attack_manifest.json pins."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts import build_indexes as bi


def test_tmp_is_not_a_bundle_search_directory():
    assert Path("/tmp") not in bi._DEFAULT_SEARCH_DIRS


def _manifest_with_sha(out: Path, digest: str) -> None:
    out.mkdir(exist_ok=True)
    (out / "attack_manifest.json").write_text(json.dumps({
        "release": "20.0",
        "sources": [{"domain": "enterprise-attack", "file": "data/enterprise-attack.json",
                     "sha256": digest}],
    }), encoding="utf-8")


def test_a_bundle_matching_the_manifest_sha_passes(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"bundle")
    out = tmp_path / "out"
    _manifest_with_sha(out, hashlib.sha256(b"bundle").hexdigest())
    bi.check_bundle_sha(bundle, out)          # no error


def test_a_bundle_not_matching_the_manifest_sha_fails(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"tampered")
    out = tmp_path / "out"
    _manifest_with_sha(out, hashlib.sha256(b"bundle").hexdigest())
    with pytest.raises(SystemExit, match="sha256"):
        bi.check_bundle_sha(bundle, out)


def test_a_manifest_without_an_entry_for_the_bundle_fails_closed(tmp_path):
    # CWE-345 (Sunfire scan of #976): the default track's manifest pins Enterprise,
    # Mobile and ICS but not CAPEC — a capec.json from a search directory must not be
    # ingested silently.  Manifest present, entry missing → refuse and say to pin it.
    bundle = tmp_path / "capec.json"
    bundle.write_bytes(b"anything")
    out = tmp_path / "out"
    _manifest_with_sha(out, hashlib.sha256(b"enterprise").hexdigest())   # pins enterprise only
    with pytest.raises(SystemExit, match="pins no sha256"):
        bi.check_bundle_sha(bundle, out)


def test_without_a_manifest_nothing_is_checked(tmp_path):
    bundle = tmp_path / "enterprise-attack.json"
    bundle.write_bytes(b"anything")
    bi.check_bundle_sha(bundle, tmp_path / "no-such-out")      # no manifest: no error
    out = tmp_path / "out"
    out.mkdir()
    (out / "attack_manifest.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(SystemExit, match="cannot read"):        # a damaged manifest is not an absent one (#1594)
        bi.check_bundle_sha(bundle, out)
