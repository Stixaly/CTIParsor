"""Issue #1202 — the documentation drift table: each corrected line pins its claim to its source.

Six desyncs between the docs (or comments) and the code on `main` were corrected:

- docs/docker.md: without `FORWARDED_ALLOW_IPS`, the upload limit counts PER
  SIGNED-IN USER since #697 (PR #1157, `api/rate_limit.py`), not per IP — only
  the address-keyed fallback (sign-in) collapses to the proxy's address.
- docs/operations.md: docker/patched/Dockerfile pins Prometheus v3.17.0 and Grafana 13.4.1
  since #1167/#1168; the #945 dashboard was exercised on v3.5.1 / 11.6.6 and
  says so.
- api/migrations/v0030 and v0023 docstrings (comments only): since #1085
  (PR #1101) `DB_MIGRATION_LOCK_TIMEOUT_S` bounds every migration statement,
  not just the wait for the advisory lock.
- .pre-commit-config.yaml / .github/dependabot.yml: `make update-deps` moves
  the lock only; the ruff/reuse revs are moved by hand to the lock's pin
  (choice (a) of the issue — `pre-commit autoupdate` would drift from the lock).
- docs/support-policy.md: campaigns are not "supported" (F1 0.000 on the 12
  in-house gold campaigns, #936/#1175).

Each test reads the doc AND its source of truth, so a future change on either
side fails the build.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ── docker.md: the upload limit is per signed-in user since #697 ─────────────

def test_docker_md_says_the_upload_limit_counts_per_signed_in_user():
    doc = _read("docs/docker.md")
    para = doc[doc.index("Also set `FORWARDED_ALLOW_IPS=*`"):]
    para = para[: para.index("## Security model")]
    # The stale claim (one shared per-IP quota for every analyst) is gone...
    assert "one shared 10/minute quota" not in para
    assert "per-IP upload rate" not in para
    # ...and replaced by the #697 behaviour: per user, address only for the fallback.
    assert "per signed-in user" in para
    assert "#697" in para and "#1157" in para
    assert "api/rate_limit.py" in para
    assert "get_remote_address" in para  # the sign-in routes stay per address


def test_rate_limit_key_is_the_user_when_one_is_resolved():
    src = _read("api/rate_limit.py")
    assert 'return f"user:{user.id}' in src   # then the test schema's suffix (#1182)
    assert "return get_remote_address(request)" in src
    # Sign-in keeps its own per-address key (#697: "sign-in stays per address").
    auth = _read("api/routes/auth.py")
    assert auth.count("key_func=get_remote_address") >= 1
    # The upload route uses the shared limiter (per-user key), not a per-IP one.
    upload = _read("api/routes/upload.py")
    assert '@limiter.limit("10/minute")' in upload
    assert "key_func" not in upload


# ── operations.md: pinned vs tested monitoring versions ───────────────────────

def test_operations_md_states_pinned_and_tested_monitoring_versions():
    compose = _read("compose.yaml")
    bases = _read("docker/patched/Dockerfile")
    prom = re.search(r"FROM prom/prometheus:(v[\d.]+)@sha256:", bases).group(1)
    graf = re.search(r"FROM grafana/grafana:([\d.]+)-distroless-slim@sha256:", bases).group(1)
    assert f"image: localhost/ctiparsor-prometheus:{prom[1:]}-r" in compose
    assert f"image: localhost/ctiparsor-grafana:{graf}-r" in compose
    doc = _read("docs/operations.md")
    section = doc[doc.index("### Grafana dashboard and monitoring profile"):]
    section = section[: section.index("## OpenCTI export")]
    # The real pinned versions are named, matching compose.yaml...
    assert f"Prometheus {prom}" in section
    assert f"Grafana {graf}" in section
    # ...and what was actually exercised during #945 is named too.
    assert "Grafana 11.6.6" in section
    assert "Prometheus v3.5.1" in section
    assert "not been re-run" in section


# ── migration docstrings: DB_MIGRATION_LOCK_TIMEOUT_S bounds every statement ──

def test_migration_docstrings_no_longer_say_lock_timeout_covers_only_the_advisory_lock():
    for rel in ("api/migrations/v0030_search_relationship_indexes.py",
                "api/migrations/v0023_search_indexes.py"):
        src = _read(rel)
        doc = src[: src.index('"""', 3) + 3]
        assert "bounds only the wait for the migration advisory lock" not in doc, rel
        assert "#1085" in doc and "#1101" in doc, rel
        assert "LockNotAvailable" in doc, rel
        # The code of an applied migration is untouched: the statements are still there.
        assert "CREATE INDEX" in src, rel


def test_migrate_keeps_lock_timeout_across_every_statement():
    src = _read("api/migrate.py")
    assert 'env_int("DB_MIGRATION_LOCK_TIMEOUT_S"' in src
    body = src[src.index("def upgrade"):]  # skip the module docstring
    # set before the advisory lock is taken, reset once at the end (#1085 / PR #1101)
    assert body.index('SET lock_timeout') < body.index('SELECT pg_advisory_lock')
    assert "RESET lock_timeout" in body


# ── pre-commit / dependabot vs `make update-deps` (choice (a) documented) ──

def test_precommit_comment_no_longer_claims_update_deps_moves_the_revs():
    precommit = _read(".pre-commit-config.yaml")
    assert "then these revs" not in precommit
    assert "BY HAND" in precommit  # the revs are moved by hand to the lock's pin
    assert "autoupdate" in precommit  # why not: it drifts from the lock (#1176)
    makefile = _read("Makefile")
    update_deps = re.search(r"^update-deps:\n((?:\t.*\n)+)", makefile, re.M).group(1)
    assert "pre-commit" not in update_deps  # it really only moves requirements/


def test_dependabot_comment_says_update_deps_does_not_touch_the_precommit_file():
    dep = _read(".github/dependabot.yml")
    # strip the comment markers, then flatten the wrapped lines
    flat = re.sub(r"\s+", " ", re.sub(r"(?m)^\s*#\s?", "", dep))
    assert "`make update-deps` does not touch that file" in flat
    assert "moved by hand afterwards" in flat
    # ruff and reuse are still ignored by Dependabot (they follow the CI lock).
    assert "astral-sh/ruff-pre-commit" in dep and "fsfe/reuse-tool" in dep
    # The lock-driven invariant is still pinned by the #941 test.
    assert (ROOT / "tests" / "test_community_files_issue_941.py").exists()


# ── support-policy.md: campaigns are not supported ──────────────────────────

def test_support_policy_marks_campaigns_not_supported_with_the_measured_f1():
    doc = _read("docs/support-policy.md")
    row = next(line for line in doc.splitlines() if line.startswith("| Named entities (malware"))
    cells = [c.strip() for c in row.strip("|").split("|")]
    assert "campaigns" in cells[0]
    assert "except campaigns" in cells[1] and "not supported" in cells[1]
    assert "eval/campaign-fp-936.md" in cells[2]
    assert "0.000" in cells[2]
    # The figure the row cites is the one the quality table publishes (12 gold cases).
    quality = next(line for line in doc.splitlines() if line.startswith("| Entities: campaigns"))
    assert "0.000 / 0.000 / 0.000" in quality and quality.rstrip().endswith("| 12 |")
    # And the eval page the row links exists and says the same (#936/#1175).
    ev = _read("docs/eval/campaign-fp-936.md")
    assert "F1 de 0,000" in ev and "12 campagnes" in ev
