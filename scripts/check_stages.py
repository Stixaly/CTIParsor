#!/usr/bin/env python3
"""Report which pipeline stages and optional components are available.

Backs `make check` and the containers' `check` command. This lives in a file
rather than in a Makefile heredoc because GNU Make runs every recipe line in
its own shell, so the multi-line heredoc it used to be never executed at all —
`make check` failed with "missing separator" from the day it was written.

Since the two-image split (#1067, ADR-0133) the report is role-aware: it reads
CTIPARSOR_ROLE the way api.queue_loop.role() does.  The `api` target (the
`app` service) carries no ML stack, so role=api skips the sentence-transformers
/ transformers rows; the `worker` target carries no Playwright Chromium, so
role=worker skips the browser row.  role=all (empty or unknown, a host install)
runs every check.

Exit code 0 when every stage the active role runs is available, 1 when
something needs setup.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from api.db import DB_ERRORS, get_rule_conn  # noqa: E402

GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
NC = "\033[0m"

ROLES = ("all", "api", "worker")
# Which roles run a row.  The `api` image (Dockerfile target `api`, #1067) is
# the light venv of requirements-api.txt — no sentence-transformers, no
# transformers; the `worker` image (target `worker`) is the full venv but has no
# /ms-playwright Chromium.  `all` (a host install with the full venv) runs both.
_WORKER_ONLY = ("all", "worker")  # skipped when CTIPARSOR_ROLE=api
_API_ONLY = ("all", "api")         # skipped when CTIPARSOR_ROLE=worker


def current_role() -> str:
    """`all`, `api` or `worker` from CTIPARSOR_ROLE (ADR-0046), read on every call.

    Empty or unknown means `all` — the host-install default, where every check
    runs (the same rule as api.queue_loop.role()).  compose.yaml sets it for
    both containers (`app` -> api, `worker` -> worker), so `docker compose run
    --rm app check` and `... worker check` each validate their own image (#1260).
    """
    raw = os.getenv("CTIPARSOR_ROLE", "").strip().lower()
    return raw if raw in ROLES else "all"


def chk_import(name: str) -> bool:
    try:
        __import__(name)
        return True
    except ImportError:
        return False


def chk_file(path: str) -> bool:
    return (_ROOT / path).exists()


def chk_browser() -> bool:
    """
    Actually launch Chromium, rather than importing playwright and hoping.

    The import proves only that the Python package is installed.  The browser is
    a separate download that lands under the invoking account's HOME, so an API
    running as root cannot see a browser installed by a user — and the system
    libraries are a third, independent thing.  This check reported a green tick
    while /api/ingest/url was answering 500s, which is the whole reason it now
    starts a browser instead.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, chromium_sandbox=True)
            browser.close()
        return True
    except Exception:
        return False


def detection_store() -> tuple[int, int] | None:
    """(rule count, rules with no recorded body size), or None if not built.

    The detection store lives in PostgreSQL (ADR-0053), so "reachable and has
    rows" is what's checked, not "the file exists" — a store that was
    ingested but never backfilled renders every size as 0 B in the coverage
    UI without failing anywhere (ADR-0022).
    """
    try:
        conn = get_rule_conn()
        total = conn.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0]
        if not total:
            return None
        unmeasured = conn.execute(
            "SELECT COUNT(*) FROM detection_rules d WHERE NOT EXISTS "
            "(SELECT 1 FROM rule_bytes b WHERE b.rule_id = d.id)"
        ).fetchone()[0]
        return total, unmeasured
    except (*DB_ERRORS, RuntimeError, OSError, ValueError):
        return None


def main() -> int:
    role = current_role()
    rows: list[tuple[str, bool, str]] = []
    skipped: list[str] = []

    def add(label: str, check: Callable[[], bool], fix: str, *, roles: tuple[str, ...] = ROLES) -> None:
        """Queue one row — or mark it skipped when the active role does not run it.

        `check` is only called for rows the role runs: chk_browser() launches
        Chromium, which the worker image cannot do and does not need (#1260).
        """
        if role in roles:
            rows.append((label, bool(check()), fix))
        else:
            skipped.append(label)

    add("Stage 1  — Document ingestion",      lambda: chk_import("pdfplumber"),   "pip install pdfplumber")
    add("Stage 2  — Regex IoC extraction",    lambda: chk_import("iocextract"),   "pip install iocextract")
    add("Stage 2b — Gazetteer NER",
        lambda: chk_file("pipeline/data/gazetteer.json"), "make mitre")
    add("Stage 2c — Semantic TTP detection",
        lambda: chk_import("sentence_transformers"), "pip install sentence-transformers",
        roles=_WORKER_ONLY)
    add("Stage 2c — Embedding cache",
        lambda: chk_file("pipeline/data/mitre_embeddings.npy"), "make build-indexes")
    add("Stage 2d — CyNER NER",
        lambda: chk_import("transformers"), "pip install transformers",
        roles=_WORKER_ONLY)
    add("Stage 3  — LLM enrichment",
        lambda: chk_import("anthropic") or chk_import("openai"), "pip install anthropic")
    add("Stage 3c — MITRE TTP normalization",
        lambda: chk_file("pipeline/data/mitre_index.json"), "make mitre")
    add("Stage 4  — STIX bundle generation",  lambda: chk_import("stix2"),        "pip install stix2")
    add("Stage 5  — STIX validation",
        lambda: chk_import("stix2validator"), "pip install stix2-validator")
    add("Web API  — FastAPI backend",         lambda: chk_import("fastapi"),      "pip install fastapi")
    # ADR-0029.  The import succeeding only proves the Python package is there;
    # Chromium still needs its system libraries, and without them it dies at
    # launch with "error while loading shared libraries: libasound.so.2".
    # The `api` target installs the browser into /ms-playwright; the `worker`
    # target never captures URLs (the API captures before enqueueing).
    add("Ingest    — URL capture (Playwright)",
        chk_browser, "make install-capture",
        roles=_API_ONLY)

    _store = detection_store()
    rows.append((
        "Coverage  — detection-rule store" + (f" ({_store[0]:,} rules)" if _store else ""),
        _store is not None,
        "make corpora && make detection-index",
    ))
    if _store and _store[1]:
        rows.append((
            f"Coverage  — rule sizes ({_store[1]:,} rules unmeasured)",
            False,
            "make backfill-rules",
        ))

    all_ok = True
    print(f"  role {CYAN}{role}{NC} (CTIPARSOR_ROLE)")
    for label, ok, fix in rows:
        if ok:
            print(f"  {GREEN}✔{NC}  {label}")
        else:
            print(f"  {YELLOW}–{NC}  {label}   →  {fix}")
            all_ok = False
    for label in skipped:
        print(f"  {CYAN}⊘{NC}  {label}   (skipped: not in role '{role}')")

    print()
    if all_ok:
        print(f"  {GREEN}All pipeline stages available.{NC}")
    else:
        print(f"  {YELLOW}Some stages need additional setup (see above).{NC}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
