# Validating a change

This is the canonical procedure for validating a change in CTIParsor. It applies to every contributor and every AI assistant, whatever tool wrote the change. The [testing guide](../TESTING.md) and [contributing guide](../CONTRIBUTING.md) describe the surrounding workflow.

## Two levels

GitHub CI, defined in [ci.yml](../.github/workflows/ci.yml), is the guarantee every change goes through. The local GATE runs, on one machine, the CI checks that can run there, on the exact commit, before a pull request. Neither level replaces the other.

## The pytest shards in CI (#1821)

### Plan

The `pytest-plan` job uses only the Python standard library. It needs no setup or installed dependencies:

```bash
python3 scripts/ci/shard_plan.py plan --shards 6 \
  --timings scripts/ci/test-timings.tsv --out pytest-plan.json
```

The job uploads the resulting plan. The plan contains the test files that `pytest` would collect, according to `pytest.ini` (`testpaths`, `python_files` and `norecursedirs`). Each file belongs wholly to one shard. Files are assigned longest first to the least loaded shard.

A file's cost is its time in the timings file. A file without a time costs its size multiplied by the seconds per byte of the timed files. With no usable timings at all, its cost is its size. The same commit and the same timings file produce the same plan; the plan's sha256 names it.

The implementation is in [shard_plan.py](../scripts/ci/shard_plan.py).

### Shard matrix

`pytest` is a matrix of six shards with `fail-fast: false`. Each shard runs on its own runner with its own PostgreSQL 18 service. Each shard checks that the plan's shard count equals the matrix size, then runs its files:

```bash
pytest -v -rs -p pytest_shard_report -p no:cacheprovider \
  --cov --cov-report= --cov-fail-under=0 \
  --junitxml="shard-out/junit-$CTIPARSOR_SHARD_INDEX.xml" \
  "${files[@]}"
```

Each shard uploads its report, JUnit XML and raw coverage. The upload includes hidden files and also happens when tests failed, but not when the job was cancelled. The report plugin is [pytest_shard_report.py](../scripts/ci/pytest_shard_report.py).

`lint-and-types` runs ruff, `reuse lint`, the doc-link check, mypy, and `pytest --collect-only` of the whole suite with the shards' environment. This collection is the inventory; it needs no database.

`migrations` runs `scripts/check_migration_from.py` with the last release tag and, on a pull request, the base commit. It also runs `scripts/check_backup_restore.py`. Both run on their own runner and database.

### Required check

`fast-tests`, named `Fast tests (lint + type check + unit tests)`, is the required check. It needs `lint-and-types`, `pytest-plan`, `pytest` and `migrations`, and always runs, even in a cancelled run: a skipped required check would count as passed.

It runs `shard_plan.py verify` against the plan, shard reports and inventory:

```bash
python scripts/ci/shard_plan.py verify \
  --plan artifacts/pytest-plan/pytest-plan.json \
  --reports shard-out \
  --inventory artifacts/pytest-inventory/inventory.json
```

Verification exits:

| Exit | Meaning |
| --- | --- |
| 0 | Every collected test ran and no test failed or errored. |
| 1 | A test failed or errored. |
| 2 | The run is incomplete or inconsistent. |

Exit 2 covers a missing shard, a shard reported twice, a shard that ran another plan, a shard that stopped early, a test collected outside its shard's files, a test collected by another shard, a collected test that did not run, or shards that together did not collect exactly the inventory. Exit 2 is never a pass.

The check prints one pytest summary line for the whole run:

```text
==== N passed, ... in Xs (6 shards) ====
```

[check_release_dossier.py](../scripts/check_release_dossier.py) looks for this line.

The check merges the shards' raw coverage with `coverage combine` before applying the total floor (`fail_under` in `pyproject.toml`) and the per-area floors in [check_coverage.py](../scripts/check_coverage.py). It uploads the merged report and keeps the run's per-file timings as the `timings` artifact.

Last, and always, the check fails unless every job it needs succeeded. `publish-image` still needs `fast-tests`, so an image whose tests did not all pass is never published.

### Timings and shard count

To refresh the timings, download the `timings` artifact of a recent run on `main` and fold it into the history:

```bash
python3 scripts/ci/shard_plan.py merge-timings \
  --history scripts/ci/test-timings.tsv --new pytest-timings.tsv
```

Do this in a pull request of its own. Stale timings only unbalance the shards; they never lose a test.

To change the number of shards, change both the `--shards` value of `pytest-plan` and the matrix list. A mismatch fails every shard.

## The local GATE

The machine's launcher runs `_coord/gate.sh <name> <full sha> quick|full`. The launcher is not in the repository. It chooses version 1, the shell script, or version 2, [local_gate.py](../scripts/gate/local_gate.py).

The launcher runs version 2 from an installed copy of `scripts/gate/` and `scripts/ci/`, never from the commit under test: the reference and the branch are checked by the same code, and the tool hash in each result's key says which.

Version 2 provides these commands:

```bash
python3 scripts/gate/local_gate.py run <name> <full sha> quick|full [--lineage L] [--force]
python3 scripts/gate/local_gate.py status [--json]
python3 scripts/gate/local_gate.py wait <name> [--timeout SECONDS]
python3 scripts/gate/local_gate.py result <name> [--json]
python3 scripts/gate/local_gate.py check-pr --base <name> --branch <name> --sha <sha> --base-sha <sha>
python3 scripts/gate/local_gate.py cleanup
```

`run` submits a request and drives it in the same process through the queue, resource admission, clone, steps and results.

Its exit codes are:

| Code | Meaning |
| --- | --- |
| 0 | Every step passed. |
| 1 | A step failed. |
| 2 | The request was refused. |
| 3 | A newer commit of the same lineage superseded it. |
| 4 | It expired in the queue. |
| 5 | It was interrupted or broken. |

A result directory contains `summary.tsv`, `nonpass.txt`, `sha.txt`, one log per step, `pytest.log`, `pytest-w<i>.log`, `inventory.log`, `timings.tsv` and `state.json`. `state.json` records the resources, plan and origin of the result.

### Settings

The local launcher sets the required settings. Version 2 reads these environment variables:

| Variable | Default |
| --- | --- |
| `GATE2_REPO` | Required |
| `GATE2_OUT` | Required |
| `GATE2_STATE` | Required |
| `GATE2_HISTORY` | Required |
| `GATE2_LEGACY_LOCK` | Required |
| `GATE2_PG_CONTAINER` | Required |
| `GATE2_PG_URL` | Required |
| `GATE2_PYTHON` | Required |
| `GATE2_PYTEST_BUDGET` | `8` |
| `GATE2_PYTEST_MIN` | `3` |
| `GATE2_LIGHT_SLOTS` | `2` |
| `GATE2_MAX_GATES` | `3` |
| `GATE2_MEM_PER_WORKER_MB` | `700` |
| `GATE2_MEM_RESERVE_MB` | `2500` |
| `GATE2_TTL_HOURS` | `24.0` |
| `GATE2_MAX_WAIT` | `14400` |
| `GATE2_POLL` | `2.0` |
| `GATE2_GITHUB_URL` | Empty |

### Steps and parallelism

Quick mode runs `deps`, `ruff`, `reuse`, `doclinks`, `mypy`, `pytest`, `coverage`, `npmci`, `eslint`, `tsc` and `vitest`. Full mode adds `migration`, `backup`, `npmaudit`, `e2e` and `e2eauth`.

The light lane runs the inventory, lint, licence, doc-link and type checks, followed by the frontend install, lint and type check (and `npmaudit` in full mode), then the frontend tests (`vitest`).

The pytest lane builds the plan, runs the shards with their own databases, verifies the run, combines coverage and runs the coverage check. It runs in a second clone of the commit, where the UI is never built: the browser checks build `frontend/dist` in the first clone, and a test that serves the UI when it is built would otherwise see a half-built one.

Full mode also runs a heavy lane for migration, backup/restore and the two browser checks. The light, pytest and heavy lanes run in parallel, subject to the resource rules below. The steps with time budgets and timeouts (`vitest`, `e2e`, `e2eauth`) never run beside pytest: measured on a 12-CPU machine, they fail there although they pass alone.

### Resources

All resource controls are advisory file locks, so a process that dies releases what it held.

| Resource | Rule |
| --- | --- |
| Legacy lock | Held shared from admission to the end. A version 2 GATE and a version 1 GATE, Playwright run, model test or image build under that lock never overlap. A waiting exclusive holder is not starved. |
| Pytest slots | `GATE2_PYTEST_BUDGET` slots are shared by every version 2 GATE on the machine. One GATE of the machine runs pytest at a time, in admission order, with all of them, but never with more workers than the available memory beyond `GATE2_MEM_RESERVE_MB` holds at `GATE2_MEM_PER_WORKER_MB` each (at least `GATE2_PYTEST_MIN`). Measured: two GATEs running pytest at once took as long as one after the other, and failed the tests that use the machine's shared OpenCTI and medallion services. The other lanes of every GATE still run beside it. |
| Light slots | `GATE2_LIGHT_SLOTS` slots, default two, for lint, types and frontend work. |
| Heavy lock | One lock for Playwright. |
| Quiet CPU | `vitest`, `e2e` and `e2eauth` take a lock that every running pytest holds shared: they wait until no GATE of the machine runs pytest, one at a time, and no GATE starts pytest while one of them waits. |
| Memory guard | No second GATE starts while available memory is below its threshold, and pytest asks for no more workers than the memory holds. |
| Concurrent GATEs | At most `GATE2_MAX_GATES`, default three. |

### Queue

Requests are served in submission order. `status` shows the queue position and the reason for waiting. A request waits at most `GATE2_MAX_WAIT` seconds.

A newer commit of the same lineage supersedes a queued request. Reference lineages `main`, `ref` and `base` are never superseded, and a running request is never superseded.

### Deduplication and reuse

The environment key includes the commit, mode, tool hash, Python, Node, npm, PostgreSQL image and lock files. In full mode it also includes the last release tag and the merge base.

An identical running request is attached to and reuses the running result. A finished result is reused for `GATE2_TTL_HOURS` unless `--force` is given.

### Isolation

Each run uses its own two clones on the local disk, cloned from a mirror. It has its own databases and its own `TMPDIR`. The virtual environment for the commit's CI lock is built once per lock and interpreter, then only read.

### Crash handling

A liveness lock shows whether the process owning a request is alive. Every step is started through `setpriv --pdeathsig TERM`, so it is stopped when its GATE dies, even by `SIGKILL`; `SIGHUP` and `SIGINT` stop a GATE as `SIGTERM` does. `cleanup` handles only runs whose process is gone and whose own end did not remove everything (a crash, or PostgreSQL refusing to drop a database): it stops the processes whose working directory is in such a run's own directory, then removes its clones and databases, and marks the run cleaned only when all of it went, so a later `cleanup` tries again. It never kills another task's process: a process that only names the directory in its command line is left alone. A run whose worker database cannot be recreated starts no shard and its `pytest` step is KO.

### Timings history

`GATE2_HISTORY` is the timings history. After each run whose verification is not code 2, version 2 merges the new timings into it. The merge takes an exclusive lock and writes the history atomically.

A quick GATE never authorises a pull request.

## Before a pull request

The rule in force is a full GATE on the reference (`origin/main`) and a full GATE on the exact commit to push. Then run:

```bash
python3 scripts/gate/local_gate.py check-pr \
  --base <ref name> --branch <branch name> --sha <HEAD> \
  --base-sha <origin/main sha>
```

The command must print:

```text
check-pr: OK
```

It also reads version 1 results.

It refuses the check when:

- either result is incomplete: `summary.tsv`, `sha.txt` and `nonpass.txt` are required;
- a step has no result;
- version 2 state is not `done`, or its commit differs from `sha.txt`;
- the branch result ran a different commit from `--sha`;
- the branch result is not a full GATE;
- the reference result is not a full GATE;
- the reference result ran another commit than `--base-sha` (required);
- a step is not `OK` on the branch while it is `OK` on the reference;
- `nonpass.txt` on the branch contains a line absent from the reference.

If HEAD changes, run the branch's GATE again.

The local GATE cannot run the model tests, the image, CodeQL or dependency review. Write these checks as not verified in the pull request.

## Option, not active: draft pull request first

This is a proposal and needs the maintainer's explicit decision. It would use quick local checks, push a draft pull request, let CI's full run validate it, and mark it ready for review only when every required check passed.

Main's protection and required checks would stay as they are. Until the maintainer decides, the rule in [Before a pull request](#before-a-pull-request) applies.

## Assistants

Every assistant's local instructions carry one identical block that points to this document. The targets include `.claude/CLAUDE.md` and `AGENTS.md`, which Codex, OpenCode, Mistral Vibe and Google Antigravity read.

[agent_rules.py](../scripts/gate/agent_rules.py) installs the block:

```bash
python3 scripts/gate/agent_rules.py install \
  --template <local template> --root <checkout> \
  [--from <main checkout>] [--dry-run]
```

It can detect drift:

```bash
python3 scripts/gate/agent_rules.py check \
  --template <local template> --root <checkout>
```

`check` exits 1 when a target lacks the block or holds another version of it.

These instruction files are local and are never committed. CI remains the common guarantee even when an assistant ignores its instructions.

## Rolling back

For CI, revert the pull request of #1821. The single job comes back.

For the local GATE, use the launcher's choice of version. Version 1 stays intact beside version 2.