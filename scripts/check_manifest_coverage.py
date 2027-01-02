#!/usr/bin/env python3
"""Check that every dependency manifest tracked by Git has an update policy.

Ticket CTIParsor #1464 (milestone 1.3).  For each tracked manifest file, the
script compares its ecosystem and its folder against the entries of
``.github/dependabot.yml`` (``directory`` or ``directories``; Dependabot never
recurses into subdirectories implicitly).  Uncovered manifests are reported
with the precise Dependabot entry to add, unless they are listed in the
explicit per-path exception table with a non-empty justification.  Stale
exceptions (path no longer uncovered, or no longer tracked) are rejected.

The ``check_coverage`` function is pure: posix relative paths, ``updates`` as
loaded by ``yaml.safe_load``, ``exceptions`` as path -> justification.
"""
from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Iterable
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath, PureWindowsPath

import tomllib
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEPENDABOT_FILE = ".github/dependabot.yml"

# Exact requirements/ paths managed by `make update-deps` (the only ones).
MANAGED_BY_MAKE_UPDATE_DEPS: tuple[str, ...] = (
    "requirements/requirements-api.lock.txt",
    "requirements/requirements-api.txt",
    "requirements/requirements-audit.lock.txt",
    "requirements/requirements-audit.txt",
    "requirements/requirements-ci.lock.txt",
    "requirements/requirements-dev.txt",
    "requirements/requirements-docs.lock.txt",
    "requirements/requirements-docs.txt",
    "requirements/requirements-full.txt",
    "requirements/requirements-opencti-overrides.txt",
    "requirements/requirements-opencti.lock.txt",
    "requirements/requirements-opencti.txt",
    "requirements/requirements-torch.lock.txt",
    "requirements/requirements-uv.lock.txt",
    "requirements/requirements.lock.txt",
    "requirements/requirements.txt",
)

# Explicit exceptions: exact manifest path -> non-empty justification.
# No directory may ever be ignored as a block; keys must be exact file paths.
DEFAULT_EXCEPTIONS: dict[str, str] = {
    "pyproject.toml": "Root pyproject.toml holds Ruff, mypy and coverage configuration only, no dependencies.",
    **{path: "Managed by `make update-deps`, not by Dependabot." for path in MANAGED_BY_MAKE_UPDATE_DEPS},
}

# The only tables the root pyproject.toml may hold today (its exemption depends on it).
ROOT_PYPROJECT_TOOLS = frozenset({"coverage", "mypy", "ruff"})

# Exact file names of the other ecosystems.  package.json is npm, or bun beside a bun lock.
_ECOSYSTEM_BY_NAME = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "bun.lock": "bun",
    "bun.lockb": "bun",
    "devcontainer.json": "devcontainers",
    ".devcontainer.json": "devcontainers",
    "Cargo.toml": "cargo",
    "Cargo.lock": "cargo",
    "go.mod": "gomod",
    "go.sum": "gomod",
    "Gemfile": "bundler",
    "Gemfile.lock": "bundler",
    "composer.json": "composer",
    "composer.lock": "composer",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "settings.gradle": "gradle",
    "settings.gradle.kts": "gradle",
    "action.yml": "github-actions",
    "action.yaml": "github-actions",
    "Containerfile": "docker",
}
_PYTHON_EXACT = {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock", "poetry.lock"}
_PIP_NAME = re.compile(r"(?i)constraints.*\.txt|.*requirements.*\.(?:txt|in)")
_WILDCARD = re.compile(r"[*?\[]")


def _dir_of(path: str) -> str:
    """Directory of a posix path, Dependabot style ("/" for the repository root)."""
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    return "/" + parent if parent else "/"


def _policy_dir(path: str) -> str:
    """Folder of the update entry that reads a manifest: GitHub reads workflows and .devcontainer from above."""
    if path.startswith(".github/workflows/"):
        return "/"
    directory = _dir_of(path)
    if directory.endswith("/.devcontainer"):
        return directory.removesuffix("/.devcontainer") or "/"
    return directory


def _manifest_ecosystem(path: str, tracked: set[str]) -> str | None:
    """Ecosystem of a tracked path, or None when the path is not a manifest."""
    name = path.rsplit("/", 1)[-1]
    if path.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
        return "github-actions"
    if name in {".pre-commit-config.yaml", ".pre-commit-config.yml"}:
        return "pre-commit"
    if name == "package.json" and any(
        str(PurePosixPath(path).with_name(lock)) in tracked for lock in ("bun.lock", "bun.lockb")
    ):
        return "bun"
    if name in _ECOSYSTEM_BY_NAME:
        return _ECOSYSTEM_BY_NAME[name]
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile"):
        return "docker"
    if re.fullmatch(r"(?:docker-)?compose(?:[.-].+)?\.ya?ml", name):
        return "docker-compose"
    if name == "uv.lock" or (name == "pyproject.toml" and str(PurePosixPath(path).with_name("uv.lock")) in tracked):
        return "uv"
    if name in _PYTHON_EXACT or _PIP_NAME.fullmatch(name):
        return "pip"
    return None


def _matches(directory: str, pattern: str) -> bool:
    """Only a whole ** segment can match more than one directory level."""
    parts = PurePosixPath(directory).parts[1:]
    positions = {0}
    for segment in PurePosixPath(pattern).parts[1:]:
        if not positions:
            return False
        if segment == "**":
            positions = set(range(min(positions), len(parts) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(parts) and fnmatchcase(parts[i], segment)}
    return len(parts) in positions


def _literal_prefix(pattern: str) -> str:
    """Folders of a glob before its first wildcard segment: "/apps/*" gives "/apps"."""
    literal = []
    for segment in PurePosixPath(pattern).parts[1:]:
        if _WILDCARD.search(segment):
            break
        literal.append(segment)
    return "/" + "/".join(literal)


def _excluded(path: str, directory: str, literal: str, patterns: list[str]) -> bool:
    """Exclusion globs are relative to the matched folder and to the literal part of the glob.

    A pattern without "/" matches the file name because the manifest's own folder is
    one of these bases; a pattern naming a folder excludes what it holds.
    """
    for base in {directory, literal}:
        relative = PurePosixPath("/" + path).relative_to(base)
        if any(
            _matches("/" + str(part), "/" + pattern.strip("/"))
            for part in (relative, *relative.parents)
            if part.parts
            for pattern in patterns
        ):
            return True
    return False


def _entry_dirs(entry: dict) -> list[str]:
    """Accept exactly one of directory (literal) and directories (list of patterns)."""
    if ("directory" in entry) == ("directories" in entry):
        return []
    dirs = [entry["directory"]] if "directory" in entry else entry["directories"]
    if not isinstance(dirs, list) or not all(isinstance(d, str) and d.strip() for d in dirs):
        return []
    return ["/" + d.strip("/") for d in dirs]


def _muted(entry: dict) -> bool:
    """An entry that opens no update PR: a zero limit, or an ignore of every dependency."""
    ignored = entry.get("ignore", [])
    return entry.get("open-pull-requests-limit") == 0 or (
        isinstance(ignored, list)
        and any(
            isinstance(item, dict)
            and item.get("dependency-name") == "*"
            and not {"versions", "update-types"} & item.keys()
            for item in ignored
        )
    )


def _shared_literal(dirs_a: list[str], dirs_b: list[str]) -> str | None:
    """A literal folder of one entry that a folder of the other entry also matches."""
    for literal, others in ((dirs_a, dirs_b), (dirs_b, dirs_a)):
        for directory in literal:
            if not _WILDCARD.search(directory) and any(_matches(directory, other) for other in others):
                return directory
    return None


def _tooling_only(config: dict) -> bool:
    """True when the file holds nothing but [tool.X] tables for X in ROOT_PYPROJECT_TOOLS."""
    tools = config.get("tool", {})
    return (
        set(config) <= {"tool"}
        and isinstance(tools, dict)
        and all(isinstance(table, dict) and name in ROOT_PYPROJECT_TOOLS for name, table in tools.items())
    )


def check_coverage(
    paths: Iterable[str],
    updates: list[dict],
    exceptions: dict[str, str],
) -> list[str]:
    """Return human-readable problems for uncovered or mis-declared manifests.

    ``paths``: tracked files (posix, relative).  ``updates``: the ``updates``
    list of the Dependabot YAML.  ``exceptions``: exact manifest path ->
    non-empty justification.  Pure function; no filesystem or git access.
    """
    problems: list[str] = []
    tracked = set(paths)
    entries: dict[str, list[tuple[str, bool, str, list[str]]]] = {}
    groups: dict[tuple[str, str], list[tuple[int, list[str]]]] = {}
    for i, entry in enumerate(updates):
        eco = entry.get("package-ecosystem") if isinstance(entry, dict) else None
        dirs = _entry_dirs(entry) if isinstance(entry, dict) else []
        if not isinstance(eco, str) or not eco.strip() or not dirs:
            problems.append(f"{DEPENDABOT_FILE}: updates[{i}] needs package-ecosystem and directory or directories.")
            continue
        exclusions = entry.get("exclude-paths", [])
        if not isinstance(exclusions, list) or not all(isinstance(p, str) and p.strip() for p in exclusions):
            problems.append(f"{DEPENDABOT_FILE}: updates[{i}].exclude-paths must be a list of patterns.")
            continue
        if _muted(entry):
            problems.append(
                f"{DEPENDABOT_FILE}: updates[{i}] opens no update PR (open-pull-requests-limit 0, or every "
                "dependency ignored), so it covers nothing."
            )
            continue
        glob = "directories" in entry
        entries.setdefault(eco, []).extend((d, glob, _literal_prefix(d) if glob else d, exclusions) for d in dirs)
        groups.setdefault((eco, str(entry.get("target-branch"))), []).append((i, dirs))

    for (eco, _branch), group in groups.items():
        for n, (i, dirs) in enumerate(group):
            for j, other in group[n + 1 :]:
                shared = _shared_literal(dirs, other)
                if shared:
                    problems.append(
                        f"{DEPENDABOT_FILE}: updates[{i}] and updates[{j}] both cover {shared} for {eco} on the "
                        "same target-branch; GitHub needs unique, non-overlapping directories."
                    )

    for path in sorted(tracked | exceptions.keys()):
        ecosystem = _manifest_ecosystem(path, tracked)
        if path not in tracked or ecosystem is None:
            if path in exceptions:
                problems.append(f"stale exception {path}: not a tracked manifest; remove the exception.")
            continue
        directory = _policy_dir(path)
        covered = any(
            (_matches(directory, d) if glob else directory == d) and not _excluded(path, directory, literal, exclusions)
            for d, glob, literal, exclusions in entries.get(ecosystem, [])
        )
        if path in exceptions:
            if covered:
                problems.append(f"stale exception {path}: now covered by Dependabot; remove the exception.")
            elif not isinstance(exceptions[path], str) or not exceptions[path].strip():
                problems.append(f"{path}: exception has an empty justification; give a real reason.")
        elif not covered and path.startswith("requirements/"):
            problems.append(
                f"{path}: no update policy for {ecosystem}; wire it into scripts/lock.sh (`make update-deps`), "
                "then add it to MANAGED_BY_MAKE_UPDATE_DEPS."
            )
        elif not covered:
            problems.append(
                f"{path}: no Dependabot update policy; add package-ecosystem: {ecosystem}, "
                f"directory: {directory} in {DEPENDABOT_FILE}, check exclude-paths, or add an exception."
            )
    return problems


def _git_binary(root: Path) -> str:
    """Git executable: system git on Linux CI, git.exe when running under WSL."""
    if sys.platform == "win32":
        return "git.exe"
    gitdir = root / ".git"
    if gitdir.is_file():
        text = gitdir.read_text(encoding="utf-8", errors="replace")
        if text.startswith("gitdir:") and PureWindowsPath(text.removeprefix("gitdir:").strip()).is_absolute():
            return "git.exe"
    return "git"


class GitListError(RuntimeError):
    """Git could not list the tracked files of a folder."""


def _tracked_paths(root: Path) -> list[str]:
    """All tracked files via ``git ls-files -z``; never skip, never fall back silently."""
    try:
        result = subprocess.run(
            [_git_binary(root), "ls-files", "-z"],
            cwd=root,
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or b"").decode("utf-8", "replace").strip()
        raise GitListError(f"git ls-files failed in {root}: {detail}") from None
    except OSError as error:
        raise GitListError(f"git ls-files could not start in {root}: {error}") from None
    return [p for p in result.stdout.decode("utf-8").split("\0") if p]


def check_repository(root: Path) -> list[str]:
    """Load ``.github/dependabot.yml`` and the Git index of ``root``, then check coverage."""
    dependabot = root / DEPENDABOT_FILE
    if not dependabot.is_file():
        return [f"{DEPENDABOT_FILE}: missing; cannot verify update policies."]
    data = yaml.safe_load(dependabot.read_text(encoding="utf-8")) or {}
    updates = data.get("updates") if isinstance(data, dict) else None
    if not isinstance(updates, list):
        return [f"{DEPENDABOT_FILE}: top-level 'updates' list is missing or malformed."]
    try:
        paths = _tracked_paths(root)
    except GitListError as error:
        return [str(error)]
    problems = check_coverage(paths, updates, DEFAULT_EXCEPTIONS)
    if "pyproject.toml" in DEFAULT_EXCEPTIONS and "pyproject.toml" in paths:
        config = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        if not _tooling_only(config):
            problems.append("pyproject.toml: replace the tooling-only exception with a dependency update policy.")
    return problems


def main() -> int:
    problems = check_repository(REPO_ROOT)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} manifest coverage problem(s) found.")
        return 1
    print("All tracked dependency manifests have an update policy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
