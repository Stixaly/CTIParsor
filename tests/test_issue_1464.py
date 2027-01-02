"""Exercise the manifest policy check against the Git index and synthetic inventories (#1464)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from scripts import check_manifest_coverage as checker
from scripts.check_manifest_coverage import DEFAULT_EXCEPTIONS, check_coverage, check_repository

REPO_ROOT = Path(__file__).resolve().parents[1]


def _entry(ecosystem: str, directory: str | None = None, directories: list[str] | None = None) -> dict:
    entry: dict = {"package-ecosystem": ecosystem}
    if directory is not None:
        entry["directory"] = directory
    if directories is not None:
        entry["directories"] = directories
    return entry


def test_check_repository_on_real_repo_root():
    problems = check_repository(REPO_ROOT)
    assert problems == [], "manifest coverage problems in this repository:\n" + "\n".join(problems)


def test_good_directories_for_each_ecosystem():
    paths = [
        ".github/workflows/ci.yml",
        ".pre-commit-config.yaml",
        "frontend/package.json",
        "Dockerfile",
        "compose.yaml",
        "env/requirements.txt",
        "pyproject.toml",
    ]
    updates = [
        _entry("github-actions", "/"),
        _entry("pre-commit", "/"),
        _entry("npm", "/frontend"),
        _entry("docker", "/"),
        _entry("docker-compose", "/"),
        _entry("pip", "/env"),
        _entry("pip", "/"),
    ]
    assert check_coverage(paths, updates, {}) == []


def test_missing_subdirectory_is_reported():
    paths = ["frontend/package.json", "frontend/sub/package.json"]
    updates = [_entry("npm", "/frontend")]
    problems = check_coverage(paths, updates, {})
    assert len(problems) == 1
    assert "frontend/sub/package.json" in problems[0]
    assert "npm" in problems[0]


def test_same_directory_wrong_ecosystem_is_reported():
    paths = ["frontend/package.json"]
    updates = [_entry("pip", "/frontend")]
    problems = check_coverage(paths, updates, {})
    assert len(problems) == 1
    assert "frontend/package.json" in problems[0]
    assert "npm" in problems[0]


def test_removed_npm_entry_is_reported_with_fix():
    paths = ["frontend/package.json"]
    problems = check_coverage(paths, [], {})
    assert len(problems) == 1
    assert "frontend/package.json" in problems[0]
    assert "npm" in problems[0]
    assert "/frontend" in problems[0]


def test_glob_does_not_cover_deeper_subdirectory():
    # Contract: /apps/* covers direct children only, never apps/a/b.
    paths = ["apps/a/b/package.json"]
    updates = [_entry("npm", directories=["/apps/*"])]
    problems = check_coverage(paths, updates, {})
    assert problems != [], "/apps/* must not silently cover apps/a/b/package.json"
    assert any("apps/a/b/package.json" in problem for problem in problems)


def test_glob_covers_direct_child():
    paths = ["apps/web/package.json"]
    updates = [_entry("npm", directories=["/apps/*"])]
    assert check_coverage(paths, updates, {}) == []


def test_exception_for_fixture_file_is_accepted():
    paths = ["tests/fixtures/sample/package.json"]
    problems = check_coverage(
        paths,
        [],
        {"tests/fixtures/sample/package.json": "Test fixture, not a real dependency manifest."},
    )
    assert problems == []


def test_exception_for_generated_file_is_accepted():
    paths = ["build/generated/package.json"]
    problems = check_coverage(
        paths,
        [],
        {"build/generated/package.json": "Generated at build time, never edited by hand."},
    )
    assert problems == []


def test_exception_requires_non_empty_justification():
    paths = ["tests/fixtures/sample/package.json"]
    problems = check_coverage(paths, [], {"tests/fixtures/sample/package.json": "   "})
    assert len(problems) == 1
    assert "tests/fixtures/sample/package.json" in problems[0]


def test_exception_on_covered_manifest_is_stale():
    paths = ["frontend/package.json"]
    updates = [_entry("npm", "/frontend")]
    problems = check_coverage(
        paths,
        updates,
        {"frontend/package.json": "Used to be uncovered."},
    )
    assert len(problems) == 1
    assert "frontend/package.json" in problems[0]
    assert "stale" in problems[0].lower()


def test_exception_on_untracked_file_is_stale():
    problems = check_coverage([], [], {"gone/package.json": "Was here once."})
    assert len(problems) == 1
    assert "gone/package.json" in problems[0]
    assert "stale" in problems[0].lower()


def test_exception_on_non_manifest_file_is_stale():
    # Contract: an exception on an ordinary (non-manifest) tracked file is stale.
    paths = ["docs/README.md"]
    problems = check_coverage(paths, [], {"docs/README.md": "Prose only."})
    assert problems != [], "an exception on a non-manifest file must be rejected as stale"
    assert any("docs/README.md" in problem for problem in problems)


def test_requirements_file_is_pip_not_python():
    # Contract: Dependabot's ecosystem for requirements.txt is "pip"; "python" is invalid.
    paths = ["env/requirements.txt"]
    covered_by_pip = check_coverage(paths, [_entry("pip", "/env")], {})
    assert covered_by_pip == [], "a pip entry at /env must cover env/requirements.txt"
    covered_by_python = check_coverage(paths, [_entry("python", "/env")], {})
    assert covered_by_python != [], "a 'python' entry must not be accepted for requirements.txt"


def test_new_python_lock_outside_managed_list_is_reported():
    paths = ["requirements/requirements-new.lock.txt", *DEFAULT_EXCEPTIONS]
    problems = check_coverage(paths, [], DEFAULT_EXCEPTIONS)
    assert len(problems) == 1
    assert "requirements/requirements-new.lock.txt" in problems[0]
    assert "pip" in problems[0]


def test_uncovered_requirements_file_is_sent_to_make_update_deps():
    # Contract: Python locks are wired into make update-deps, never added to Dependabot (ADR-0075).
    problems = check_coverage(["requirements/requirements-new.txt"], [], {})
    assert len(problems) == 1
    message = problems[0]
    assert "make update-deps" in message and "scripts/lock.sh" in message
    assert "MANAGED_BY_MAKE_UPDATE_DEPS" in message
    assert "package-ecosystem" not in message


def test_managed_lock_is_covered_by_default_exception():
    paths = list(DEFAULT_EXCEPTIONS)
    assert "requirements/requirements-api.lock.txt" in paths
    assert check_coverage(paths, [], DEFAULT_EXCEPTIONS) == []


def test_managed_list_matches_the_files_make_lock_reads_and_writes():
    # Both ways: every lock scripts/lock.sh writes and every requirements input it reads is managed,
    # and no managed path is missing from the script.
    text = (REPO_ROOT / "scripts/lock.sh").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    locks = set(re.findall(r"-o\s+(requirements[\w.-]*\.lock\.txt)\b", code))
    inputs = set(re.findall(r"\b(requirements[\w.-]*\.txt)\b", code))
    assert locks and inputs, "the parser found no lock or input in scripts/lock.sh"
    read = {f"requirements/{name}" for name in locks | inputs}
    managed = set(checker.MANAGED_BY_MAKE_UPDATE_DEPS)
    assert read - managed == set(), "read or written by make lock but not managed"
    assert managed - read == set(), "managed but not read or written by make lock"


def test_paths_with_spaces_are_handled():
    paths = ["my apps/web app/package.json"]
    problems = check_coverage(paths, [], {})
    assert len(problems) == 1
    assert "my apps/web app/package.json" in problems[0]
    covered = check_coverage(paths, [_entry("npm", "/my apps/web app")], {})
    assert covered == []


def test_diagnostic_contains_path_and_correction():
    paths = ["frontend/package.json"]
    problems = check_coverage(paths, [], {})
    assert len(problems) == 1
    message = problems[0]
    assert "frontend/package.json" in message
    assert "npm" in message
    assert "/frontend" in message
    assert "exception" in message.lower()


def test_check_repository_reports_missing_dependabot_file(tmp_path: Path):
    problems = check_repository(tmp_path)
    assert len(problems) == 1
    assert ".github/dependabot.yml" in problems[0]


def test_git_listing_failure_names_the_folder_and_git_error(tmp_path: Path, monkeypatch):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/dependabot.yml").write_text("updates: []", encoding="utf-8")

    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(128, args[0], stderr=b"fatal: not a git repository")

    monkeypatch.setattr(checker.subprocess, "run", fail)
    problems = check_repository(tmp_path)
    assert len(problems) == 1
    assert str(tmp_path) in problems[0]
    assert "fatal: not a git repository" in problems[0]


@pytest.mark.parametrize(
    ("manifest", "ecosystem"),
    [
        ("docker-compose.prod.yml", "docker-compose"),
        ("compose.yaml", "docker-compose"),
        ("Dockerfile.dev", "docker"),
        ("package-lock.json", "npm"),
        ("Pipfile.lock", "pip"),
        ("poetry.lock", "pip"),
        ("uv.lock", "uv"),
    ],
)
def test_new_environment_needs_a_matching_directory(manifest, ecosystem):
    path = f"tools/new/{manifest}"
    problems = check_coverage([path], [_entry(ecosystem, "/tools")], {})
    assert len(problems) == 1 and path in problems[0] and "/tools/new" in problems[0]
    assert check_coverage([path], [_entry(ecosystem, directories=["/other", "/tools/new"])], {}) == []


def test_directory_is_literal_and_recursive_glob_requires_directories():
    paths = ["apps/a/b/package.json"]
    assert check_coverage(paths, [_entry("npm", "/apps/**")], {})
    assert not check_coverage(paths, [_entry("npm", directories=["/apps/**"])], {})
    assert check_coverage(paths, [{"package-ecosystem": "npm", "directories": "/apps/**"}], {})


def test_uv_project_and_lock_share_the_same_policy():
    paths = ["env/uv.lock", "env/pyproject.toml"]
    assert check_coverage(paths, [_entry("uv", "/env")], {}) == []


@pytest.mark.parametrize(
    "content",
    [
        '[project]\ndependencies = ["example"]',
        '[project]\nname = "ctiparsor"',
        "[tool.hatch.build]\nexclude = []",
        "[tool.pdm]\ndistribution = false",
        '[tool.pixi.project]\nname = "ctiparsor"',
        '[tool.setuptools.dynamic]\nversion = {attr = "ctiparsor.__version__"}',
        "[tool.ruff]\n\n[tool.black]\nline-length = 100",
        "[dependency-groups]\ndev = []",
    ],
)
def test_root_pyproject_exemption_holds_only_for_the_listed_tools(tmp_path, monkeypatch, content):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/dependabot.yml").write_text("updates: []", encoding="utf-8")
    monkeypatch.setattr(checker, "_tracked_paths", lambda root: list(DEFAULT_EXCEPTIONS))
    (tmp_path / "pyproject.toml").write_text(content, encoding="utf-8")
    problems = check_repository(tmp_path)
    assert len(problems) == 1 and "pyproject.toml" in problems[0]


def test_root_pyproject_with_only_listed_tools_is_exempt(tmp_path, monkeypatch):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/dependabot.yml").write_text("updates: []", encoding="utf-8")
    monkeypatch.setattr(checker, "_tracked_paths", lambda root: list(DEFAULT_EXCEPTIONS))
    (tmp_path / "pyproject.toml").write_text(
        "[tool.ruff]\n[tool.ruff.lint]\n[tool.mypy]\n[[tool.mypy.overrides]]\n[tool.coverage.run]\n",
        encoding="utf-8",
    )
    assert not check_repository(tmp_path)


def test_root_pyproject_exception_cannot_hide_a_new_dependency(tmp_path, monkeypatch):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/dependabot.yml").write_text("updates: []", encoding="utf-8")
    monkeypatch.setattr(checker, "_tracked_paths", lambda root: list(DEFAULT_EXCEPTIONS))
    project = tmp_path / "pyproject.toml"
    project.write_text("[tool.ruff]", encoding="utf-8")
    assert not check_repository(tmp_path)
    project.write_text('[project]\ndependencies = ["example"]', encoding="utf-8")
    problems = check_repository(tmp_path)
    assert len(problems) == 1 and "pyproject.toml" in problems[0]


@pytest.mark.parametrize("pattern", ["package.json", "*.json", "**/package.json"])
def test_exclusions_are_relative_to_the_matched_directory(pattern):
    entry = _entry("npm", directories=["/apps/*"])
    entry["exclude-paths"] = [pattern]
    path = "apps/demo/package.json"
    problems = check_coverage([path], [entry], {})
    assert len(problems) == 1 and path in problems[0] and "exclude-paths" in problems[0]
    assert check_coverage([path], [entry], {path: "Generated fixture."}) == []


@pytest.mark.parametrize("pattern", ["tests/fixtures/**", "tests/fixtures"])
def test_exclusion_of_a_root_glob_is_read_from_the_repository_root(pattern):
    # Contract: /** starts at the root, so an exclusion names the path from there.
    entry = _entry("npm", directories=["/**"])
    entry["exclude-paths"] = [pattern]
    path = "tests/fixtures/sample/package.json"
    problems = check_coverage([path], [entry], {})
    assert len(problems) == 1 and path in problems[0] and "exclude-paths" in problems[0]
    assert check_coverage([path], [entry], {path: "Test fixture."}) == []


def test_exclusion_of_a_single_segment_glob_is_read_from_its_literal_part():
    # Contract: /apps/* matches apps/demo, so demo/package.json is relative to apps.
    entry = _entry("npm", directories=["/apps/*"])
    entry["exclude-paths"] = ["demo/package.json"]
    path = "apps/demo/package.json"
    problems = check_coverage([path], [entry], {})
    assert len(problems) == 1 and path in problems[0] and "exclude-paths" in problems[0]


def test_exclusion_does_not_hide_unrelated_workflows():
    entry = _entry("github-actions", "/")
    entry["exclude-paths"] = [".github/workflows/legacy*.yml"]
    paths = [".github/workflows/ci.yml", ".github/workflows/legacy.yml"]
    problems = check_coverage(paths, [entry], {})
    assert len(problems) == 1 and paths[1] in problems[0]


@pytest.mark.parametrize(
    "entry",
    [
        {"open-pull-requests-limit": 0},
        {"ignore": [{"dependency-name": "*"}]},
    ],
)
def test_entry_that_opens_no_pull_request_does_not_cover(entry):
    problems = check_coverage(["frontend/package.json"], [{**_entry("npm", "/frontend"), **entry}], {})
    assert any("frontend/package.json" in problem for problem in problems)
    assert any("updates[0]" in problem for problem in problems)


def test_ignore_of_every_dependency_with_a_version_filter_still_covers():
    entry = _entry("npm", "/frontend")
    entry["ignore"] = [{"dependency-name": "*", "update-types": ["version-update:semver-major"]}]
    assert check_coverage(["frontend/package.json"], [entry], {}) == []


def test_overlapping_entries_for_one_ecosystem_and_branch_are_reported():
    updates = [_entry("npm", "/frontend"), _entry("npm", directories=["/**"])]
    problems = check_coverage(["frontend/package.json"], updates, {})
    assert len(problems) == 1
    assert "updates[0]" in problems[0] and "updates[1]" in problems[0] and "/frontend" in problems[0]


def test_same_directory_on_another_target_branch_is_not_an_overlap():
    updates = [_entry("npm", "/frontend"), {**_entry("npm", "/frontend"), "target-branch": "release"}]
    assert check_coverage(["frontend/package.json"], updates, {}) == []


@pytest.mark.parametrize(
    ("path", "ecosystem"),
    [
        ("Containerfile", "docker"),
        ("app/bun.lockb", "bun"),
        (".devcontainer/devcontainer.json", "devcontainers"),
        (".devcontainer.json", "devcontainers"),
        ("Cargo.lock", "cargo"),
        ("go.sum", "gomod"),
        ("Gemfile.lock", "bundler"),
        ("composer.json", "composer"),
        ("pom.xml", "maven"),
        ("build.gradle.kts", "gradle"),
        ("action.yml", "github-actions"),
        ("tools/x/action.yaml", "github-actions"),
        ("env/constraints-dev.txt", "pip"),
        ("env/Requirements-Dev.txt", "pip"),
    ],
)
def test_detected_ecosystem_names(path, ecosystem):
    assert checker._manifest_ecosystem(path, {path}) == ecosystem


def test_package_json_beside_a_bun_lock_is_bun_not_npm():
    assert checker._manifest_ecosystem("app/package.json", {"app/package.json", "app/bun.lock"}) == "bun"
    assert checker._manifest_ecosystem("app/package.json", {"app/package.json"}) == "npm"


@pytest.mark.parametrize(
    "path",
    ["docs/requirements.md", "tests/test_requirements_parser.py", "requirements/README.md", "docs/constraints.rst"],
)
def test_names_that_are_not_manifests_are_not_detected(path):
    assert checker._manifest_ecosystem(path, {path}) is None


def test_devcontainer_and_composite_action_are_read_from_their_own_folders():
    assert check_coverage([".devcontainer/devcontainer.json"], [_entry("devcontainers", "/")], {}) == []
    problems = check_coverage([".github/actions/x/action.yml"], [_entry("github-actions", "/")], {})
    assert len(problems) == 1 and "/.github/actions/x" in problems[0]
