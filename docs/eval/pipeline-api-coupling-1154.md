# Pipeline-to-API coupling audit (#1154)

Read-only AST measurement of imports crossing between `pipeline/` and `api/` on
base commit `a4603728c610d30d3b17fb9e813b186907440abf`. No application module is
imported or executed during the scan; `pipeline/detection/opencti_snort/` is
excluded because it is vendored code.

```bash
python scripts/audit_pipeline_api_coupling.py \
    --json-out /tmp/eval_1154.json \
    --markdown-out /tmp/eval_1154.md
```

## Overview

Issue #1154 originally cited 48 `pipeline/` files importing `api/`. On the
measured checkout, **52** `pipeline/` files import from `api/` (72 raw
symbol-level edges, 71 unique canonical `(source, target, symbol, scope)`
edges). The difference comes from `pipeline/overrides.py` importing `api.db`
twice inside separate functions (`lines 101` and `129`), and from modules added
since the issue was filed.

| Metric | Value |
|---|--:|
| `pipeline/` modules scanned | 123 |
| `api/` modules scanned | 139 |
| `pipeline/` -> `api/` import edges | 72 |
| Unique canonical `pipeline/` -> `api/` edges | 71 |
| `pipeline/` files importing `api/` | 52 |
| `api/` -> `pipeline/` import edges | 350 |
| `api/` files importing `pipeline/` | 45 |
| Dynamic imports (`import_module` / `__import__`) | 0 |
| Direct 2-node cycles (`pipeline` <-> `api`) | 2 |
| Cross-boundary SCCs (size >= 2) | 2 |
| Reverse edges from `api.logging_config` | 2 |
| Parse errors | 0 |

## Refactoring lots (`pipeline/` -> `api/`)

Each `pipeline/` -> `api/` edge is assigned to one of the three refactoring
lots described in issue #1154. Because some files import symbols from multiple
lots, per-lot file counts sum to more than 52.

| Lot | Scope rule | Edges | Files |
|---|---|--:|--:|
| Lot 1 (low-risk logging) | `api.logging_config` (`get_logger`) | 42 | 42 |
| Lot 2 (neutral types/helpers) | `api.db_backend.DBConnection`, `api.db.now_iso` | 12 | 12 |
| Lot 3 (DB access / runtime coupling) | `api.db.transaction`, `api.db.get_conn`, `api.db.DB_ERRORS`, bare `api.db`, `api.llm_choice.*`, `api.worker.JobCancelled` | 18 | 11 |

`api.db.DB_ERRORS` is classified under Lot 3 because it exposes database driver
exception types rather than a pure utility or structural type protocol.

## Import scope breakdown

| Scope | `pipeline/` -> `api/` | `api/` -> `pipeline/` |
|---|--:|--:|
| `module` | 57 | 231 |
| `function` | 9 | 119 |
| `type_checking` | 6 | 0 |

All six `type_checking` edges in `pipeline/` -> `api/` are
`api.db_backend:DBConnection` annotations:

- `pipeline/bundle_revisions.py:19`
- `pipeline/detection/artifacts.py:40`
- `pipeline/detection/builder.py:20`
- `pipeline/detection/coverage.py:21`
- `pipeline/detection/phases.py:31`
- `pipeline/detection/relevance.py:36`

## Top hubs

### `api/` targets imported by `pipeline/`

| Module | Edges |
|---|--:|
| `api.logging_config` | 42 |
| `api.db` | 16 |
| `api.db_backend` | 9 |
| `api.llm_choice` | 4 |
| `api.worker` | 1 |

### `pipeline/` sources importing `api/`

| Module | Edges |
|---|--:|
| `pipeline.detection.store` | 4 |
| `pipeline.figure_store` | 4 |
| `pipeline.llm_diagnostic` | 4 |
| `pipeline.detection.builder` | 3 |
| `pipeline.orchestrator` | 3 |
| `pipeline.overrides` | 3 |
| `pipeline.calibration` | 2 |
| `pipeline.detection.brands` | 2 |
| `pipeline.promotion` | 2 |
| `pipeline.stage2f_cve_enrichment` | 2 |

### `api/` -> `pipeline/` hubs (context)

The heaviest `api/` sources importing `pipeline/` are `api.worker` (69 edges),
`api.run_config` (28), and `api.routes.jobs` (19). The most-imported
`pipeline/` targets are `pipeline.baseline_stix` (29), `pipeline.env_flags`
(24), and `pipeline.stage3_llm` (17).

## Cycles and reverse logging edges

On the cross-boundary bipartite graph (`pipeline.* <-> api.*`), Tarjan's
algorithm identifies two nontrivial strongly connected components, matching the
two direct 2-cycles:

- `pipeline.llm_diagnostic` <-> `api.llm_choice`
- `pipeline.orchestrator` <-> `api.worker`

In addition, `api/logging_config.py` imports back into `pipeline/`:

- `api/logging_config.py:28` -> `pipeline.env_flags:env_int` (`module`)
- `api/logging_config.py:29` -> `pipeline.regex_safety:compile_pattern` (`module`)

Moving `get_logger` into a neutral module without breaking these two imports
would leave an indirect dependency back to `pipeline/` during logging setup.

## Non-Lot-1 edges snapshot

| Lot | Scope | Location | Target |
|---|---|---|---|
| `lot2_neutral_helpers` | `type_checking` | `pipeline/bundle_revisions.py:19` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `type_checking` | `pipeline/detection/artifacts.py:40` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `module` | `pipeline/detection/brands.py:17` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `type_checking` | `pipeline/detection/builder.py:20` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `type_checking` | `pipeline/detection/coverage.py:21` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `module` | `pipeline/detection/dedup.py:31` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `type_checking` | `pipeline/detection/phases.py:31` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `type_checking` | `pipeline/detection/relevance.py:36` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `module` | `pipeline/detection/store.py:13` | `api.db_backend:DBConnection` |
| `lot2_neutral_helpers` | `module` | `pipeline/figure_store.py:18` | `api.db:now_iso` |
| `lot2_neutral_helpers` | `function` | `pipeline/orchestrator.py:415` | `api.db:now_iso` |
| `lot2_neutral_helpers` | `module` | `pipeline/stage2f_cve_enrichment.py:21` | `api.db:now_iso` |
| `lot3_db_and_runtime` | `module` | `pipeline/calibration.py:48` | `api.db:transaction` |
| `lot3_db_and_runtime` | `module` | `pipeline/detection/brands.py:16` | `api.db:DB_ERRORS` |
| `lot3_db_and_runtime` | `module` | `pipeline/detection/builder.py:12` | `api.db:transaction` |
| `lot3_db_and_runtime` | `module` | `pipeline/detection/store.py:12` | `api.db:DB_ERRORS` |
| `lot3_db_and_runtime` | `module` | `pipeline/detection/store.py:12` | `api.db:transaction` |
| `lot3_db_and_runtime` | `module` | `pipeline/figure_store.py:18` | `api.db:DB_ERRORS` |
| `lot3_db_and_runtime` | `module` | `pipeline/figure_store.py:18` | `api.db:get_conn` |
| `lot3_db_and_runtime` | `module` | `pipeline/figure_store.py:18` | `api.db:transaction` |
| `lot3_db_and_runtime` | `function` | `pipeline/llm_diagnostic.py:388` | `api.llm_choice:vision_withdrawn` |
| `lot3_db_and_runtime` | `function` | `pipeline/llm_diagnostic.py:467` | `api.llm_choice:allowed_providers` |
| `lot3_db_and_runtime` | `function` | `pipeline/llm_diagnostic.py:505` | `api.llm_choice:ALLOWED_ENV` |
| `lot3_db_and_runtime` | `function` | `pipeline/llm_diagnostic.py:505` | `api.llm_choice:withdrawn` |
| `lot3_db_and_runtime` | `function` | `pipeline/orchestrator.py:729` | `api.worker:JobCancelled` |
| `lot3_db_and_runtime` | `function` | `pipeline/overrides.py:101` | `api.db:*` |
| `lot3_db_and_runtime` | `function` | `pipeline/overrides.py:129` | `api.db:*` |
| `lot3_db_and_runtime` | `module` | `pipeline/promotion.py:36` | `api.db:transaction` |
| `lot3_db_and_runtime` | `module` | `pipeline/stage2f_cve_enrichment.py:21` | `api.db:get_conn` |
| `lot3_db_and_runtime` | `function` | `pipeline/thresholds.py:42` | `api.db:*` |

## Baseline ratchet workflow

Capture the current allowlist once and enforce it monotonically as lots land:

```bash
python scripts/audit_pipeline_api_coupling.py --json-out /tmp/coupling-baseline.json
python scripts/audit_pipeline_api_coupling.py --check-baseline --baseline-in /tmp/coupling-baseline.json
```

Exit codes are `0` (no new `pipeline/` -> `api/` edges; removals allowed),
`1` (at least one new edge or scope promotion detected), and `2` (invalid input
or syntax error). Edge IDs exclude line numbers so unrelated edits do not break
the ratchet, while encoding scope (`module`, `function`, `type_checking`) so
promoting a `TYPE_CHECKING` import to runtime scope is flagged.

## Known limits

- Cycles are computed on the cross-boundary bipartite graph (`pipeline.* <-> api.*`);
  indirect cycles passing through intra-`api` or intra-`pipeline` edges are not
  expanded here.
- Dynamic imports are detected only when the first argument to
  `import_module()` or `__import__()` is a string literal.
- `tests/test_issue_1154.py` asserts deterministic behavior on synthetic trees
  and structural invariants on the live checkout so future PRs that remove
  `pipeline/` -> `api/` imports continue to pass without updating brittle
  counts.
