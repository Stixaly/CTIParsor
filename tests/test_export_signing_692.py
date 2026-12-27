"""An export signed by the application (#692): off without a key, checked by the provided script, no secret shown."""
from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import export_signing
from api.main import app

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_export_signature.py"
PASSPHRASE = "a passphrase that must not be shown"
SETTINGS = ("EXPORT_SIGNING_KEY_FILE", "EXPORT_SIGNING_PASSPHRASE_FILE", "EXPORT_SIGNING_KEY_ID",
            "EXPORT_SIGNING_TRUST_STORE")
BUNDLE = {"type": "bundle", "id": "bundle--6a1f4e0c-52a5-4f3a-9d55-0d2f0d7c1c11", "objects": [
    {"type": "report", "spec_version": "2.1", "id": "report--0c7b5b1a-3e61-4d5e-8d8f-3c1c1c0f7a10",
     "created": "2026-12-27T00:00:00Z", "modified": "2026-12-27T00:00:00Z", "name": "Opération Zéphyr",
     "published": "2026-12-27T00:00:00Z", "object_refs": []}]}


@pytest.fixture()
def client(temp_db, monkeypatch):
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)
    ts = temp_db.now_iso()
    with temp_db.get_conn() as conn:
        conn.execute(
            "INSERT INTO jobs (id, original_filename, status, report_text, bundle_json, bundle_validation, "
            "bundle_review_revision, created_at, updated_at) VALUES (?,?,?,?,?,?,0,?,?)",
            ("j692", "Opération.pdf", "completed", "text", json.dumps(BUNDLE), "validated", ts, ts))
        conn.commit()
    with TestClient(app) as opened:
        yield opened


def _script(*args, env=None):
    import os
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          env={**os.environ, **(env or {})}, timeout=120)


@pytest.fixture()
def key(tmp_path, monkeypatch):
    """A key made the documented way, and the four settings."""
    made = _script("keygen", "--key-id", "k1", "--consumer", "partner", "--private-out", tmp_path / "k1.pem",
                   "--trust-store", tmp_path / "trust.json", "--passphrase-env", "PASS_692",
                   env={"PASS_692": PASSPHRASE})
    assert made.returncode == 0, made.stderr
    (tmp_path / "pass").write_text(PASSPHRASE + "\n", encoding="utf-8")
    (tmp_path / "pass").chmod(0o600)
    for name, value in zip(SETTINGS, (tmp_path / "k1.pem", tmp_path / "pass", "k1", tmp_path / "trust.json"),
                           strict=True):
        monkeypatch.setenv(name, str(value))
    return tmp_path


def _signed(client):
    return client.get("/api/jobs/j692/bundle/signed")


def test_without_a_key_nothing_changes(client):
    assert _signed(client).status_code == 404
    assert "signed_export" not in client.get("/api/jobs/j692/bundle/meta").json()


def test_a_key_adds_one_field_and_changes_no_other_answer(client, monkeypatch, tmp_path):
    routes = [f"/api/jobs/j692{end}" for end in ("", "/bundle", "/bundle/meta", "/bundle/lint")]
    before = [client.get(route) for route in routes]
    monkeypatch.setenv("EXPORT_SIGNING_KEY_FILE", str(tmp_path / "k1.pem"))
    after = [client.get(route) for route in routes]
    assert [r.status_code for r in after] == [r.status_code for r in before]
    meta = after[2].json()
    assert meta.pop("signed_export") is True
    assert [after[0].json(), after[1].json(), meta, after[3].json()] == [r.json() for r in before]
    assert after[1].headers["etag"] == before[1].headers["etag"]


def test_the_signed_export_passes_the_provided_script(client, key):
    assert client.get("/api/jobs/j692/bundle/meta").json()["signed_export"] is True
    answer = _signed(client)
    assert answer.status_code == 200, answer.text
    assert answer.headers["cache-control"] == "no-store"
    with zipfile.ZipFile(io.BytesIO(answer.content)) as archive:
        names = archive.namelist()
        assert names == ["Operation_stix.json", "Operation_stix.sig.json"]
        archive.extractall(key / "out")
    bundle, signature = (key / "out" / name for name in names)
    assert json.loads(bundle.read_bytes()) == client.get("/api/jobs/j692/bundle").json()

    checked = _script("verify", "--payload", bundle, "--signature", signature, "--trust-store", key / "trust.json")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    bundle.write_bytes(bundle.read_bytes().replace("Zéphyr".encode(), "Zephyr".encode()))
    assert _script("verify", "--payload", bundle, "--signature", signature,
                   "--trust-store", key / "trust.json").returncode == 1


def test_a_bundle_older_than_the_review_is_not_signed(client, key, temp_db):
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET review_revision=5, bundle_review_revision=4 WHERE id='j692'")
        conn.commit()
    assert _signed(client).status_code == 409


def test_a_refused_bundle_is_not_signed(client, key, temp_db):
    with temp_db.get_conn() as conn:
        conn.execute("UPDATE jobs SET bundle_validation='invalid' WHERE id='j692'")
        conn.commit()
    assert _signed(client).status_code == 409


def test_a_revoked_key_signs_nothing(client, key):
    revoked = _script("revoke", "--key-id", "k1", "--reason", "test", "--trust-store", key / "trust.json")
    assert revoked.returncode == 0, revoked.stderr
    assert _signed(client).status_code == 503


@pytest.mark.parametrize("setting, value", [
    ("EXPORT_SIGNING_PASSPHRASE_FILE", "wrong"), ("EXPORT_SIGNING_KEY_FILE", "missing"),
    ("EXPORT_SIGNING_KEY_FILE", "open"), ("EXPORT_SIGNING_TRUST_STORE", "missing"),
    ("EXPORT_SIGNING_KEY_ID", None), ("EXPORT_SIGNING_KEY_FILE", "directory")])
def test_a_bad_setting_is_named_and_no_secret_is_shown(client, key, monkeypatch, caplog, setting, value):
    paths = {name: key / name for name in ("wrong", "missing", "open", "directory")}
    paths["wrong"].write_text("another passphrase", encoding="utf-8")
    paths["wrong"].chmod(0o600)
    paths["open"].write_bytes((key / "k1.pem").read_bytes())
    paths["open"].chmod(0o644)
    paths["directory"].mkdir()
    monkeypatch.setenv(setting, str(paths[value]) if value else "")
    with caplog.at_level(logging.DEBUG):
        answer = _signed(client)
    assert answer.status_code == 503
    assert setting in answer.json()["detail"]
    pem_body = (key / "k1.pem").read_text().splitlines()[1]
    for text in (answer.text, caplog.text):
        assert PASSPHRASE not in text and pem_body not in text and str(key) not in text


def test_a_signature_shows_no_secret(client, key, caplog):
    with caplog.at_level(logging.DEBUG):
        answer = _signed(client)
    assert answer.status_code == 200 and "signed with key k1" in caplog.text
    with zipfile.ZipFile(io.BytesIO(answer.content)) as archive:
        shown = caplog.text + "".join(archive.read(name).decode() for name in archive.namelist())
    assert PASSPHRASE not in shown and "PRIVATE KEY" not in shown and str(key) not in shown


def test_a_key_that_is_not_the_registered_one_signs_nothing(key, tmp_path, monkeypatch):
    other = _script("keygen", "--key-id", "k2", "--consumer", "partner", "--private-out", tmp_path / "k2.pem",
                    "--trust-store", tmp_path / "other.json")
    assert other.returncode == 0, other.stderr
    monkeypatch.setenv("EXPORT_SIGNING_KEY_FILE", str(tmp_path / "k2.pem"))
    monkeypatch.delenv("EXPORT_SIGNING_PASSPHRASE_FILE")
    with pytest.raises(export_signing.SigningError, match="does not match"):
        export_signing.sign(b"{}")
