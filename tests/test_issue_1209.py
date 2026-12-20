"""Issue #1209: `DELETE /api/settings/corpora/{name}` must refuse private corpora, the way
the sync route already does (ADR-0006) — private corpora are CLI-managed end to end, and
the Settings page says they "cannot be added or removed from this panel". The overlay
entry must survive the refused call untouched."""
from __future__ import annotations

from pathlib import Path

import api.routes.settings as settings_mod

_PRIVATE_ENTRY = (
    "  - name: secret\n"
    "    adapter: sigma\n"
    "    git: git@github.com:org/secret.git\n"
    "    path: ./corpora/secret\n"
    "    license: proprietary\n"
    "    private: true\n"
    "    enabled: true\n"
)

_PUBLIC_ENTRY = (
    "  - name: extra\n"
    "    adapter: sigma\n"
    "    git: https://github.com/org/extra.git\n"
    "    path: ./corpora/extra\n"
    "    license: Apache-2.0\n"
    "    enabled: true\n"
)

_COMMITTED_DEMO = (
    "  - name: demo\n"
    "    adapter: sigma\n"
    "    path: ./corpora/demo\n"
    "    license: DRL-1.1\n"
)


def _registry(tmp_path: Path, monkeypatch, committed: str, overlay: str = "") -> Path:
    """A committed registry in tmp_path plus an optional local overlay; returns the overlay file."""
    cfg = tmp_path / "detection_corpora.yaml"
    cfg.write_text("corpora:\n" + committed, encoding="utf-8")
    overlay_file = tmp_path / "detection_corpora.local.yaml"
    if overlay:
        overlay_file.write_text("corpora:\n" + overlay, encoding="utf-8")
    monkeypatch.setattr(settings_mod, "_CONFIG", cfg)
    return overlay_file


def test_delete_refuses_a_private_overlay_corpus_and_leaves_the_overlay_untouched(
        temp_db, temp_db_client, tmp_path, monkeypatch):
    overlay_file = _registry(tmp_path, monkeypatch, committed=_COMMITTED_DEMO, overlay=_PRIVATE_ENTRY)
    before = overlay_file.read_text(encoding="utf-8")

    r = temp_db_client.delete("/api/settings/corpora/secret")

    assert r.status_code == 415, r.text
    assert "is private" in r.json()["detail"]
    assert "detection_corpora.local.yaml" in r.json()["detail"]      # points at the CLI-managed file
    # the overlay is byte-identical and the entry is still listed
    assert overlay_file.read_text(encoding="utf-8") == before
    names = [c["name"] for c in temp_db_client.get("/api/settings/corpora").json()["corpora"]]
    assert names == ["demo", "secret"]


def test_delete_refuses_a_private_committed_corpus_without_writing_a_disable_override(
        temp_db, temp_db_client, tmp_path, monkeypatch):
    _registry(tmp_path, monkeypatch, committed=_PRIVATE_ENTRY)

    r = temp_db_client.delete("/api/settings/corpora/secret")

    assert r.status_code == 415, r.text
    assert not (tmp_path / "detection_corpora.local.yaml").exists()


def test_delete_still_removes_a_public_overlay_corpus(
        temp_db, temp_db_client, tmp_path, monkeypatch):
    overlay_file = _registry(tmp_path, monkeypatch, committed=_COMMITTED_DEMO, overlay=_PUBLIC_ENTRY)

    r = temp_db_client.delete("/api/settings/corpora/extra")

    assert r.status_code == 200, r.text
    assert [c["name"] for c in r.json()["corpora"]] == ["demo"]
    assert "extra" not in overlay_file.read_text(encoding="utf-8")


def test_delete_of_an_unknown_corpus_is_still_a_404(temp_db, temp_db_client, tmp_path, monkeypatch):
    _registry(tmp_path, monkeypatch, committed=_COMMITTED_DEMO)
    assert temp_db_client.delete("/api/settings/corpora/nope").status_code == 404
