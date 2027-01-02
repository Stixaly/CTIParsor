# Manifest coverage

Every tracked dependency manifest needs a Dependabot entry or a documented
alternative. `tests/test_issue_1464.py` runs this check on every PR.

## How it works

The check inventories the Git index (`git ls-files`) and detects each manifest
by its file name. It then verifies that a Dependabot entry has the same
ecosystem and a matching folder. If `git ls-files` fails, the check reports the
folder and git's error instead of a traceback.

### Detected manifests

| Ecosystem | Names |
|---|---|
| `github-actions` | `.github/workflows/*.yml` and `*.yaml`; `action.yml` and `action.yaml` in any folder |
| `pre-commit` | `.pre-commit-config.yaml` and `.pre-commit-config.yml` |
| `npm` | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` |
| `bun` | `bun.lock` and `bun.lockb`; a `package.json` beside one of them |
| `docker` | `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `Containerfile` |
| `docker-compose` | `compose*.yml` or `.yaml`, `docker-compose*.yml` or `.yaml` |
| `devcontainers` | `devcontainer.json` and `.devcontainer.json` |
| `cargo` | `Cargo.toml`, `Cargo.lock` |
| `gomod` | `go.mod`, `go.sum` |
| `bundler` | `Gemfile`, `Gemfile.lock` |
| `composer` | `composer.json`, `composer.lock` |
| `maven` | `pom.xml` |
| `gradle` | `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts` |
| `uv` | `uv.lock`, and the `pyproject.toml` beside one |
| `pip` | `constraints*.txt`; any name containing `requirements` ending in `.txt` or `.in`; `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, `Pipfile.lock`, `poetry.lock` |

Any other file name is not detected, so it is not checked. A name that is not
in this table, such as `gradle/libs.versions.toml`, needs its own entry in
`_ECOSYSTEM_BY_NAME` and a test before the check sees it.

### Folders

`directory` matches one exact folder. `directories` entries are glob patterns
matched per segment: `*` is one segment and `**` several levels. `/apps/*`
covers `apps/web` but not `apps/a/b`.

GitHub reads `.github/workflows` and a root `action.yml` from `directory: /`,
and `.devcontainer` from the folder above it. Any other composite action or
devcontainer needs an entry for its own folder.

### Exclusions

`exclude-paths` patterns are read relative to the folder the entry matched, and
also relative to the literal part of a glob (the folders before its first
wildcard). For `/**`, `tests/fixtures/**` excludes `tests/fixtures/sample/`
from the repository root. A pattern naming a folder excludes everything in it.

### Entries that do not cover

An entry does not cover when it opens no update PR: `open-pull-requests-limit: 0`,
or an `ignore` item with `dependency-name: "*"` and neither `versions` nor
`update-types`. The check reports such an entry, and the manifests it was meant
to cover stay uncovered.

Two entries for the same ecosystem and `target-branch` must not overlap: if a
literal folder of one is matched by a folder of the other, the check reports it.

## Local command

    python scripts/check_manifest_coverage.py

Exit 0 means every tracked manifest has a policy.

## Adding a nested npm or Compose manifest

Add an update entry in `.github/dependabot.yml` with the right ecosystem and
its directory. For `frontend/demo/package.json` use `npm` with
`directory: /frontend/demo`. For `docker/demo/compose.yaml` use
`docker-compose` with `directory: /docker/demo`. Stage the new file by
name before running the check. Commit the manifest and its policy together.

For Compose, keep an explicit `directory` entry for each stack outside
`tests/`. The separate check in `tests/test_issue_1461.py` requires these
entries even when this checker would accept a glob or an exception.

## Python alternative

A Python manifest under `requirements/` is not Dependabot's. Wire its input and
its lock into `scripts/lock.sh` (`make update-deps`), then add the exact paths
to `MANAGED_BY_MAKE_UPDATE_DEPS` in the checker. The test
`test_managed_list_matches_the_files_make_lock_reads_and_writes` fails until the
two agree in both directions (ADR-0075).

The root `pyproject.toml` exemption applies only while the file holds nothing
but `[tool.X]` tables for `X` in `ROOT_PYPROJECT_TOOLS` (`coverage`, `mypy`,
`ruff` today). Any other table, including `[project]`, `[tool.hatch]`,
`[tool.pdm]`, `[tool.pixi]` or `[tool.setuptools]`, makes it a manifest that
needs a policy.

## Exceptions

For generated files and fixtures, add an entry to `DEFAULT_EXCEPTIONS` keyed by the exact manifest path with a
non-empty justification. Directories are never accepted, and stale exceptions
(untracked or now covered) are rejected.

## Limits

Detection relies on filenames. Extend the detector and tests for new naming
conventions. This check compares paths and ecosystems. It cannot certify that
a dependency bot will successfully update a file. The GitHub rules used here
(exclusion bases, the root and `.devcontainer` folders for `directory: /`, the
`bun` and `devcontainers` ecosystem names) come from GitHub's documentation as
read for this change; they were not checked against a live Dependabot run.
