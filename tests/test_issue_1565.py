"""The cluster record never stops a migration that has committed (#1565).

`db_identity.record` runs at the end of `upgrade`, after the migrations are committed. Its own
docstring says it never blocks on its own problems, but the address lookup was not guarded, so a
failed query there made `init_db` raise and the API refuse to start.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import psycopg

from api import db_identity


class _ConnectionDroppedMidway:
    """A connection the server drops at the address query; the system identifier still answers."""

    url = "postgresql://ctiparsor@db.local:5432/cti"

    def execute(self, sql: str, params: Any = None) -> Any:
        raise psycopg.OperationalError("server closed the connection unexpectedly")


def test_a_failed_address_lookup_is_logged_and_the_start_goes_on_issue_1565(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(db_identity, "_path", lambda: tmp_path / db_identity.FILE)
    monkeypatch.setattr(db_identity, "system_identifier", lambda conn: "7000000000000000001")
    db_identity.record(_ConnectionDroppedMidway(), 91)
    assert not (tmp_path / db_identity.FILE).exists()
