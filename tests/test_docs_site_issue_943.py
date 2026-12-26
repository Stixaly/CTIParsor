"""Tests for the versioned MkDocs documentation site (#943, ADR-0141)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import check_doc_links  # noqa: E402
import check_requirement_floors  # noqa: E402
import mkdocs_hooks  # noqa: E402

MKDOCS_YML = REPO / "mkdocs.yml"
DOCS_WORKFLOW = REPO / ".github" / "workflows" / "docs.yml"
DOCS_REQ = REPO / "requirements" / "requirements-docs.txt"
DOCS_LOCK = REPO / "requirements" / "requirements-docs.lock.txt"
LOCK_SH = REPO / "scripts" / "lock.sh"


def _flatten_nav_targets(nav: object) -> set[str]:
    targets: set[str] = set()
    if isinstance(nav, list):
        for item in nav:
            targets |= _flatten_nav_targets(item)
    elif isinstance(nav, dict):
        for value in nav.values():
            targets |= _flatten_nav_targets(value)
    elif isinstance(nav, str):
        targets.add(nav)
    return targets


def _expected_docs_pages(docs_dir: Path, tracked_docs: set[str] | None) -> set[str]:
    if tracked_docs is not None:
        candidates = [u for u in tracked_docs if u.endswith(".md")]
    else:
        candidates = [p.relative_to(docs_dir).as_posix() for p in docs_dir.rglob("*.md")]
    return set(mkdocs_hooks.filter_tracked_uris(candidates, tracked_docs=None))


def _missing_from_nav(docs_dir: Path, nav_targets: set[str], tracked_docs: set[str] | None) -> set[str]:
    expected = _expected_docs_pages(docs_dir, tracked_docs)
    return expected - nav_targets


# ── 1. mkdocs.yml structure & policy ─────────────────────────────────────────


def test_mkdocs_yml_configuration_and_strict_hardening() -> None:
    config = yaml.safe_load(MKDOCS_YML.read_text(encoding="utf-8"))
    assert config["site_name"] == "CTIParsor"
    assert config["site_url"] == "https://stixaly.github.io/CTIParsor/"
    assert config["strict"] is True
    assert config["docs_dir"] == "docs"
    assert config["site_dir"] == "site"
    assert config["theme"]["name"] == "material"
    assert config["theme"]["font"] is False
    assert config["extra"]["version"]["provider"] == "mike"
    assert config["extra"]["version"]["default"] == "latest"
    assert "scripts/mkdocs_hooks.py" in config["hooks"]
    assert "search" in config["plugins"]

    exclude = config["exclude_docs"]
    for pattern in (
        "attack-flow-proposal.md",
        "audit-*.md",
        "plan-*.md",
        "reports/**",
        "design/**",
        "monitoring/**",
        "eval/*.json",
    ):
        assert pattern in exclude, f"missing exclude_docs pattern {pattern!r}"


# ── 2. Navigation completeness ───────────────────────────────────────────────


def test_every_tracked_doc_page_is_in_resolved_nav() -> None:
    raw_config = yaml.safe_load(MKDOCS_YML.read_text(encoding="utf-8"))
    docs_dir = REPO / "docs"
    cfg = {
        **raw_config,
        "config_file_path": str(MKDOCS_YML),
        "docs_dir": str(docs_dir),
    }
    resolved = mkdocs_hooks.on_config(cfg)
    nav_targets = _flatten_nav_targets(resolved["nav"])

    tracked = mkdocs_hooks.list_tracked_docs(REPO)
    missing = _missing_from_nav(docs_dir, nav_targets, tracked)
    assert not missing, f"Pages missing from resolved nav: {sorted(missing)}"

    # Dynamic sections populated with real entries
    assert "adr/0141-versioned-documentation-site.md" in nav_targets
    assert "api-openapi.md" in nav_targets
    for virtual_uri in mkdocs_hooks.ROOT_DOC_MOUNTS.values():
        assert virtual_uri in nav_targets


def test_orphan_doc_detection_reports_missing_page(tmp_path: Path) -> None:
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "index.md").write_text("# Home\n", encoding="utf-8")
    (docs_dir / "orphan.md").write_text("# Orphan\n", encoding="utf-8")

    missing = _missing_from_nav(docs_dir, {"index.md"}, {"index.md", "orphan.md"})
    assert missing == {"orphan.md"}


# ── 3. Hook unit tests ───────────────────────────────────────────────────────


def test_rewrite_links_to_code_and_directories_preserving_code_blocks_and_anchors() -> None:
    markdown = (
        "Read [lock script](../scripts/lock.sh#L10) and [contracts dir](../contract/) "
        "and [`scripts/lock.sh`](../scripts/lock.sh).\n"
        "Inline code: `[not a link](../scripts/lock.sh)` and ``[also code](../Makefile)``.\n"
        "```markdown\n"
        "[fenced link](../scripts/lock.sh)\n"
        "```\n"
        "~~~\n"
        "[tilde fenced](../Makefile)\n"
        "~~~\n"
    )
    rewritten = mkdocs_hooks.rewrite_page_markdown(
        markdown,
        src_uri="dependencies.md",
        repo_root=REPO,
        git_ref="v1.0.0",
    )
    assert "[lock script](https://github.com/Stixaly/CTIParsor/blob/v1.0.0/scripts/lock.sh#L10)" in rewritten
    assert "[contracts dir](https://github.com/Stixaly/CTIParsor/tree/v1.0.0/contract)" in rewritten
    assert "[`scripts/lock.sh`](https://github.com/Stixaly/CTIParsor/blob/v1.0.0/scripts/lock.sh)" in rewritten
    assert "`[not a link](../scripts/lock.sh)`" in rewritten
    assert "``[also code](../Makefile)``" in rewritten
    assert "[fenced link](../scripts/lock.sh)" in rewritten
    assert "[tilde fenced](../Makefile)" in rewritten


def test_broken_internal_docs_link_is_preserved_for_strict_build() -> None:
    markdown = (
        "Broken [missing page](does-not-exist.md#section), "
        "[missing sub](adr/9999-missing.md), and [missing roundtrip](../../docs/missing.md).\n"
    )
    rewritten = mkdocs_hooks.rewrite_page_markdown(
        markdown,
        src_uri="pipeline.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert rewritten == markdown


def test_roundtrip_docs_link_from_adr_to_existing_eval_doc_is_normalized() -> None:
    markdown = "See [calibration](../../docs/eval/confidence-calibration-2026-12-17.md).\n"
    rewritten = mkdocs_hooks.rewrite_page_markdown(
        markdown,
        src_uri="adr/0134-confidence-score-policy.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert rewritten == "See [calibration](../eval/confidence-calibration-2026-12-17.md).\n"


def test_gazetteer_data_links_rewritten_in_memory_without_modifying_disk() -> None:
    gazetteer_doc = REPO / "docs" / "gazetteer-ordinary-words.md"
    raw = gazetteer_doc.read_text(encoding="utf-8")
    before_sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    rewritten = mkdocs_hooks.rewrite_page_markdown(
        raw,
        src_uri="gazetteer-ordinary-words.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert "../data/annoctr-repo/" in raw
    assert "](../data/" not in rewritten
    assert "(`../data/" in rewritten

    after_sha = hashlib.sha256(gazetteer_doc.read_bytes()).hexdigest()
    assert after_sha == before_sha


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "../main",
        "main;id",
        "a//b",
        "/main",
        "main$(whoami)",
        "main`id`",
        ".",
        "./main",
        "main/.",
        "foo/.git",
        "-main",
    ],
)
def test_invalid_docs_git_ref_is_rejected(bad_ref: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCS_GIT_REF", bad_ref)
    with pytest.raises(ValueError, match="Invalid DOCS_GIT_REF"):
        mkdocs_hooks.validate_git_ref()


def test_virtual_root_doc_bidirectional_link_rewriting() -> None:
    # From docs/ page -> root doc mounted at project/
    from_doc = mkdocs_hooks.rewrite_page_markdown(
        "See [CONTRIBUTING](../CONTRIBUTING.md#pull-requests) and "
        "[SECURITY](../SECURITY.md#reporting-a-vulnerability).",
        src_uri="development.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert "[CONTRIBUTING](project/contributing.md#pull-requests)" in from_doc
    assert "[SECURITY](project/security.md#reporting-a-vulnerability)" in from_doc

    # From nested docs/adr/ page -> root doc mounted at project/
    from_adr = mkdocs_hooks.rewrite_page_markdown(
        "See [TESTING](../../TESTING.md#fast-tests).",
        src_uri="adr/0141-versioned-documentation-site.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert "[TESTING](../project/testing.md#fast-tests)" in from_adr

    # From mounted project/contributing.md -> docs/, docs/adr/, other root docs, and code files
    from_contributing = mkdocs_hooks.rewrite_page_markdown(
        "Read [docs](docs/), [ADRs](docs/adr/), [dev](docs/development.md#local), "
        "[Testing](TESTING.md#ci), and [License](LICENSE).",
        src_uri="project/contributing.md",
        repo_root=REPO,
        git_ref="main",
    )
    assert "[docs](../index.md)" in from_contributing
    assert "[ADRs](../adr/README.md)" in from_contributing
    assert "[dev](../development.md#local)" in from_contributing
    assert "[Testing](testing.md#ci)" in from_contributing
    assert "[License](https://github.com/Stixaly/CTIParsor/blob/main/LICENSE)" in from_contributing


def test_openapi_renderer_covers_contract_snapshot_and_escapes_xss() -> None:
    contract = json.loads((REPO / "contract" / "openapi.json").read_text(encoding="utf-8"))
    rendered = mkdocs_hooks.render_openapi_markdown(contract)
    assert "# OpenAPI Contract Reference" in rendered
    assert "[openapi.json](openapi.json)" in rendered
    expected_entries = len(contract["entries"])
    expected_ops = sum(1 for key in contract["entries"] if len(key.split(" ", 2)) == 2)
    assert expected_ops >= 99
    assert f"Operations recorded:** {expected_ops} ({expected_entries} contract entries)" in rendered
    assert "/api/jobs" in rendered
    assert "POST <code>/api/upload</code>" in rendered

    malicious = {
        "surface": "openapi<script>alert(1)</script>",
        "generator": "scripts/contract.py|evil",
        "entries": {
            "GET /api/<img/onerror=alert(1)>": {"deprecated": True},
            "GET /api/<img/onerror=alert(1)> param:query:q|<script>": {
                "required": True,
                "types": ["string<svg/onload=alert(1)>"],
                "pattern": "^[a-z]+|[0-9]+$",
                "enum": [
                    "[click](javascript:alert(1))",
                    r"\[bypass\](javascript:alert(2))",
                    r"a\|b",
                    "ok`backtick`",
                    r"\`code_bypass\`",
                    "line\u2028break\u2029sep\x0bctrl",
                ],
            },
            "POST /api/evil body": {
                "required": True,
                "media": ["application/json<script>"],
                "types": ["object"],
            },
            "POST /api/evil body.<script>x</script>": {
                "required": False,
                "types": ["string"],
            },
            "GET /api/<img/onerror=alert(1)> response:200": {
                "media": ["application/json"],
                "types": ["object"],
            },
            "GET /api/<img/onerror=alert(1)> response:200.<script>": {
                "required": True,
                "types": ["string"],
            },
            "GET /api/<img/onerror=alert(1)> response:200 header:X-Evil|<script>": {
                "required": False,
                "types": "string",
            },
        },
    }
    safe = mkdocs_hooks.render_openapi_markdown(malicious)
    assert "<script>" not in safe
    assert "<img" not in safe
    assert "<svg" not in safe
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in safe
    assert "&#91;click&#93;(javascript:alert(1))" in safe
    assert "&#92;&#91;bypass&#92;&#93;(javascript:alert(2))" in safe
    assert "[bypass]" not in safe
    assert "[click]" not in safe
    assert "&#124;" in safe
    assert "&#96;" in safe
    assert "&#92;" in safe
    assert "\u2028" not in safe
    assert "\u2029" not in safe
    assert "\x0b" not in safe
    # Ensure no raw unescaped `[...](javascript:` can survive anywhere
    assert not re.search(r"\[[^\]]*\]\(javascript:", safe)
    # Ensure no raw table-breaking pipe exists inside rendered code cells
    assert not re.search(r"<code>[^<]*\|[^<]*</code>", safe)


def test_security_traversal_symlink_escape_sensitive_files_and_redos(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "secret.md"
    secret_file.write_text("# Top Secret Outside\n", encoding="utf-8")

    repo = tmp_path / "repo"
    docs = repo / "docs"
    adr = docs / "adr"
    adr.mkdir(parents=True)
    (docs / "index.md").write_text("# Index\n", encoding="utf-8")
    (repo / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (repo / ".secrets").mkdir()
    (repo / ".secrets" / "db_password").write_text("hunter2\n", encoding="utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")

    symlink_doc = adr / "0999-escape.md"
    try:
        os.symlink(secret_file, symlink_doc)
    except OSError:
        pytest.skip("symlinks not supported in this environment")

    # Outside git (tracked_docs=None), symlink escaping docs_dir must be excluded from nav & files.
    assert mkdocs_hooks.build_adr_nav(docs, tracked_docs=None) == [{"Index": "adr/README.md"}]

    file_objs = [
        SimpleNamespace(src_uri="index.md", src_dir=str(docs), generated_by=None),
        SimpleNamespace(src_uri="adr/0999-escape.md", src_dir=str(docs), generated_by=None),
    ]
    mkdocs_hooks.filter_docs_files(file_objs, docs_dir=docs.resolve(), tracked_docs=None)
    assert [f.src_uri for f in file_objs] == ["index.md"]

    # Links to symlinks escaping repo_root, null-byte paths, protocol-relative URLs,
    # and sensitive local files must never be rewritten to GitHub URLs.
    adversarial_md = (
        "[escape](adr/0999-escape.md) "
        "[null](foo%00bar.md) "
        "[proto](//evil.example/payload) "
        "[env](../.env) "
        "[secret](../.secrets/db_password) "
        "[gitcfg](../.git/config)\n"
    )
    rewritten = mkdocs_hooks.rewrite_page_markdown(
        adversarial_md,
        src_uri="index.md",
        repo_root=repo,
        git_ref="main",
        tracked_docs=None,
    )
    assert rewritten == adversarial_md

    # ReDoS resistance: adversarial repeated brackets and spaces must finish in linear time.
    redos_line_1 = "[" * 5000 + "](" + " " * 5000 + "x"
    redos_line_2 = "[ " * 3000 + "](" + "x" * 3000 + " " * 3000 + "!" + "[ok](index.md)"
    start = time.monotonic()
    out1 = mkdocs_hooks.rewrite_page_markdown(redos_line_1, src_uri="index.md", repo_root=repo, git_ref="main")
    out2 = mkdocs_hooks.rewrite_page_markdown(redos_line_2, src_uri="index.md", repo_root=repo, git_ref="main")
    elapsed = time.monotonic() - start
    assert elapsed < 0.5, f"Regex backtracking took too long: {elapsed:.3f}s"
    assert out1 == redos_line_1
    assert "[ok](index.md)" in out2


def test_untracked_docs_are_filtered_out_in_git_repo(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "index.md").write_text("# Tracked\n", encoding="utf-8")
    (docs / "tmp-untracked-draft.md").write_text("# Secret Draft\n", encoding="utf-8")
    theme_dir = tmp_path / "theme"
    theme_dir.mkdir()

    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "docs/index.md"], check=True)

    tracked = mkdocs_hooks.list_tracked_docs(tmp_path)
    assert tracked == {"index.md"}
    kept = mkdocs_hooks.filter_tracked_uris(["index.md", "tmp-untracked-draft.md"], tracked)
    assert kept == ["index.md"]

    # filter_docs_files must drop untracked docs_dir files while keeping theme and generated assets.
    file_objs = [
        SimpleNamespace(src_uri="index.md", src_dir=str(docs), generated_by=None),
        SimpleNamespace(src_uri="tmp-untracked-draft.md", src_dir=str(docs), generated_by=None),
        SimpleNamespace(src_uri="assets/stylesheets/main.css", src_dir=str(theme_dir), generated_by=None),
        SimpleNamespace(src_uri="assets/javascripts/bundle.js", src_dir=str(theme_dir), generated_by=None),
        SimpleNamespace(src_uri="api-openapi.md", src_dir=None, generated_by="hooks"),
    ]
    mkdocs_hooks.filter_docs_files(file_objs, docs_dir=docs.resolve(), tracked_docs=tracked)
    assert [f.src_uri for f in file_objs] == [
        "index.md",
        "assets/stylesheets/main.css",
        "assets/javascripts/bundle.js",
        "api-openapi.md",
    ]


def test_excluded_tracked_docs_rewrite_to_github_while_untracked_excluded_do_not(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    (docs / "monitoring").mkdir(parents=True)
    (docs / "eval").mkdir(parents=True)
    (docs / "operations.md").write_text("# Operations\n", encoding="utf-8")
    (docs / "monitoring" / "ctiparsor.dashboard.json").write_text("{}\n", encoding="utf-8")
    (docs / "eval" / "perf-baseline.json").write_text("{}\n", encoding="utf-8")
    (docs / "audit-untracked.md").write_text("# Untracked\n", encoding="utf-8")
    (docs / "tmp-untracked.md").write_text("# Untracked\n", encoding="utf-8")

    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "add",
            "docs/operations.md",
            "docs/monitoring/ctiparsor.dashboard.json",
            "docs/eval/perf-baseline.json",
        ],
        check=True,
    )

    markdown = (
        "Dashboard: [dashboard](monitoring/ctiparsor.dashboard.json), "
        "dir: [mon dir](monitoring/), "
        "baseline: [perf](eval/perf-baseline.json), "
        "untracked excluded: [audit](audit-untracked.md), "
        "untracked included: [draft](tmp-untracked.md), "
        "missing: [missing](monitoring/does-not-exist.json).\n"
    )
    rewritten = mkdocs_hooks.rewrite_page_markdown(
        markdown,
        src_uri="operations.md",
        repo_root=tmp_path,
        git_ref="v1.0.0",
    )
    expected_dash = "[dashboard](https://github.com/Stixaly/CTIParsor/blob/v1.0.0/docs/monitoring/ctiparsor.dashboard.json)"
    assert expected_dash in rewritten
    assert "[mon dir](https://github.com/Stixaly/CTIParsor/tree/v1.0.0/docs/monitoring)" in rewritten
    assert "[perf](https://github.com/Stixaly/CTIParsor/blob/v1.0.0/docs/eval/perf-baseline.json)" in rewritten
    # Untracked or missing files must stay untouched so strict build catches them.
    assert "[audit](audit-untracked.md)" in rewritten
    assert "[draft](tmp-untracked.md)" in rewritten
    assert "[missing](monitoring/does-not-exist.json)" in rewritten


def test_github_slugify_matches_check_doc_links_and_wires_on_config() -> None:
    headings = [
        ("Database — PostgreSQL, required", "database--postgresql-required"),
        ("Vision (Stage 1f — figures)", "vision-stage-1f--figures"),
        ("Option C — TLS + password proxy in front", "option-c--tls--password-proxy-in-front"),
        (
            "Amendment 2026-11-01 — publish-image pushes the build-container image tested",
            "amendment-2026-11-01--publish-image-pushes-the-build-container-image-tested",
        ),
        ("2. Local web API (CORS + auth)", "2-local-web-api-cors--auth"),
        ("Évaluation & métriques", "évaluation--métriques"),
    ]
    for heading, expected in headings:
        assert mkdocs_hooks.github_slugify(heading, "-") == expected
        assert check_doc_links.slugify(heading) == expected

    raw_config = yaml.safe_load(MKDOCS_YML.read_text(encoding="utf-8"))
    cfg = {
        **raw_config,
        "config_file_path": str(MKDOCS_YML),
        "docs_dir": str(REPO / "docs"),
        "mdx_configs": {"toc": {"permalink": True}},
    }
    resolved = mkdocs_hooks.on_config(cfg)
    assert resolved["mdx_configs"]["toc"]["slugify"] is mkdocs_hooks.github_slugify


# ── 4. GitHub Actions workflow hardening (ADR-0078) ──────────────────────────


def test_docs_workflow_hardening_and_publishing_rules() -> None:
    raw = DOCS_WORKFLOW.read_text(encoding="utf-8")
    wf = yaml.safe_load(raw)

    assert wf["permissions"] == {"contents": "read"}
    triggers = wf[True] if True in wf else wf["on"]
    assert "pull_request" in triggers
    assert triggers["pull_request"] is None  # no restrictive paths: filter
    assert "main" in triggers["push"]["branches"]
    assert "v*" in triggers["push"]["tags"]
    assert "pull_request_target" not in triggers

    # Every uses: pinned to 40-hex SHA + version comment
    uses_lines = re.findall(r"^\s*-?\s*uses:\s*(.+)$", raw, re.MULTILINE)
    assert uses_lines
    for line in uses_lines:
        assert re.fullmatch(r"[^@\s]+@[0-9a-f]{40}\s+#\s*v\S+", line.strip()), f"unpinned action: {line}"

    # No custom secrets.* and no ${{ ... }} directly in run:
    assert "secrets." not in raw
    for job in wf["jobs"].values():
        for step in job.get("steps", []):
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
            if "run" in step:
                assert "${{" not in step["run"], f"expression directly in run: {step['run']}"

    build = wf["jobs"]["build"]
    assert build["permissions"] == {"contents": "read"}
    build_runs = "\n".join(s["run"] for s in build["steps"] if "run" in s)
    assert "pip install --require-hashes --no-deps -r requirements/requirements-docs.lock.txt" in build_runs
    assert "python scripts/check_doc_links.py" in build_runs
    assert "mkdocs build --strict" in build_runs

    publish = wf["jobs"]["publish"]
    assert publish["needs"] == "build" or "build" in publish["needs"]
    assert publish["permissions"] == {"contents": "write"}
    assert publish["concurrency"]["group"] == "pages-docs"
    assert publish["concurrency"]["cancel-in-progress"] is False
    assert "pull_request" not in publish["if"]
    assert "github.event_name == 'push'" in publish["if"]

    # Token must never be base64-encoded onto git CLI extraheader; gh-pages fetch must not swallow network errors.
    assert "extraheader" not in raw
    assert "base64" not in raw
    assert "|| true" not in raw
    publish_runs = "\n".join(s["run"] for s in publish["steps"] if "run" in s)
    assert "git ls-remote --exit-code --heads origin gh-pages" in publish_runs
    assert "credential.helper=" in publish_runs


# ── 5. Hashed lock consistency (ADR-0080) ────────────────────────────────────


def test_docs_lock_is_hashed_and_wired_into_lock_and_floor_scripts() -> None:
    assert DOCS_REQ.is_file()
    assert DOCS_LOCK.is_file()
    lock_text = DOCS_LOCK.read_text(encoding="utf-8")

    pins = re.findall(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)", lock_text, re.MULTILINE)
    assert pins, "requirements-docs.lock.txt pins nothing"
    pin_blocks = [
        b for b in re.split(r"\n(?=[A-Za-z0-9._-]+==)", lock_text) if re.match(r"^[A-Za-z0-9._-]+==", b)
    ]
    assert len(pin_blocks) == len(pins)
    for block in pin_blocks:
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block), f"missing sha256 in {block.splitlines()[0]}"

    pkg_names = {name.lower().replace("_", "-") for name, _ in pins}
    assert {"mkdocs", "mkdocs-material", "mike"}.issubset(pkg_names)

    lock_sh = LOCK_SH.read_text(encoding="utf-8")
    assert "common requirements-docs.txt -o requirements-docs.lock.txt" in lock_sh
    assert re.search(r"^\$HASHES .*requirements-docs\.lock\.txt$", lock_sh, re.MULTILINE)
    assert re.search(r"^for f in .*requirements-docs\.lock\.txt;", lock_sh, re.MULTILINE)

    assert "requirements-docs.txt" in {
        name for _, name in check_requirement_floors.floors(LOCK_SH.parents[1] / "requirements").values()}
