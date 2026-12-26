"""scripts/check_migration_from.py (#1589): a file the migration or the first start
writes into the state directory is a difference, as the contract's step 8 says."""
from __future__ import annotations

import scripts.check_migration_from as cmf


def test_a_file_added_to_the_state_directory_is_reported(tmp_path):
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "a.txt").write_bytes(b"kept")
    before = cmf.state_files(tmp_path)

    (tmp_path / "output").mkdir()
    (tmp_path / "output" / "new_bundle.json").write_bytes(b"{}")

    assert cmf.file_differences(tmp_path, before, {}, 13) == ["output/new_bundle.json: added"]


def test_the_identity_file_being_written_is_not_an_addition(tmp_path):
    before = cmf.state_files(tmp_path)
    (tmp_path / "db-identity.json").write_text("{}", encoding="utf-8")

    assert cmf.file_differences(tmp_path, before, {}, 13) == []
