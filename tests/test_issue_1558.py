"""The startup banner shows the job store without its password (#1558).

The banner used to print `DATABASE_URL.split('@')[-1]`, which hides the credentials only when the URL has a
literal `@`: `%40`, `?password=` and the key=value form of libpq all left the password in the line.
"""
from __future__ import annotations

import os
import subprocess
import traceback
from pathlib import Path

import psycopg
import pytest

import api.db
import run_api
from api.db_backend import PgConnection, backend_from_url

SECRET = "S3cret-PW"


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (f"postgresql://ctiparsor:{SECRET}@db.local:5432/cti", "db.local:5432/cti"),
        (f"postgresql://ctiparsor:{SECRET}%40x@db.local:5432/cti", "db.local:5432/cti"),
        (f"postgresql://ctiparsor@db.local:5432/cti?password={SECRET}", "db.local:5432/cti"),
        (f"postgresql://ctiparsor@db.local/cti?password={SECRET}&sslmode=require", "db.local/cti"),
    ],
)
def test_the_banner_shows_host_port_and_database_but_never_the_password(url, shown, monkeypatch):
    monkeypatch.setattr(api.db, "DATABASE_URL", url)
    banner = "\n".join(run_api.role_banner())
    assert SECRET not in banner
    assert "%40" not in banner
    assert f"job store=postgresql ({shown})" in banner


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (f"host=db.local port=5432 dbname=cti user=ctiparsor password={SECRET}", "db.local:5432/cti"),
        (f"postgresql://ctiparsor@db.local/cti?password={SECRET}", "db.local/cti"),
        (f"postgresql://ctiparsor:{SECRET}@db.local/cti?service=cti", "db.local/cti"),
    ],
)
def test_the_address_is_host_port_and_database_only(text, shown):
    assert run_api._store_address(text) == shown


@pytest.mark.parametrize("password", ["S3cret/PW", "123/S3cret", "S3@cret", "S3cret#x", "S3cret?x"])
def test_a_password_that_is_not_escaped_is_not_shown(password):
    assert "cret" not in run_api._store_address(f"postgresql://cti:{password}@db.local:5432/cti")


def test_a_url_that_does_not_parse_shows_nothing_of_it():
    # libpq refuses this key=value string: the address is empty, and so is the password in it.
    text = f"host=db.local password={SECRET} dbname"
    assert run_api._store_address(text) == ""


def test_a_refused_url_is_not_repeated_in_the_error():
    with pytest.raises(ValueError) as refused:
        backend_from_url(f"mysql://u:{SECRET}@h/db")
    assert SECRET not in str(refused.value)


def test_a_url_libpq_cannot_read_is_not_repeated_in_the_error():
    # libpq quotes what it cannot read: "unexpected spaces found in ..." and the password.
    with pytest.raises(psycopg.ProgrammingError, match="percent-encoded") as refused:
        PgConnection(f"postgresql://u:{SECRET} x@127.0.0.1:1/db").execute("SELECT 1")
    assert SECRET not in "".join(traceback.format_exception(refused.value))


def test_the_container_banner_does_not_print_the_url():
    script = (Path(__file__).resolve().parent.parent / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
    banner = script[script.index("banner() {"):]
    banner = banner[:banner.index("\n}") + 2]
    for url, shown in ((f"postgresql://u:{SECRET}@h/db", "db=set"), ("", "db=UNSET")):
        out = subprocess.run(["bash", "-c", f"set -eu\n{banner}\nSTATE_DIR=s CACHE_DIR=c\nbanner"],
                             env={"PATH": os.environ["PATH"], "DATABASE_URL": url},
                             capture_output=True, text=True, check=True).stdout
        assert shown in out
        assert SECRET not in out
