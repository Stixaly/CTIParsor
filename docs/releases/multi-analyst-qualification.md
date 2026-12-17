# Multi-analyst qualification (#1040)

[ADR-0097](../adr/0097-1-0-is-a-shared-service-for-one-team.md) describes a shared
service for one team. All signed-in users can read the team's reports, regardless
of who imported them. This recipe checks shared review and the limits on
user-specific actions on one installation with local accounts.

| Account | Role | What it does |
|---|---|---|
| `e2e-analyst` (A) | Analyst | Imports the sample, accepts a row, completes the review. |
| `e2e-analyst-b` (B) | Analyst | Opens the same report and rejects a different row. |
| `e2e-reader` | Reader | Reads both decisions and the final bundle. |
| `e2e-admin` | Admin | Used by the companion role journey. API coverage also checks that an admin can delete another user's report. |

## Run and repeat

Use a disposable PostgreSQL server and set `CTIPARSOR_TEST_DATABASE_URL` to
its test database. Give that server a password of its own: the URL stays in the
shell history and is visible in the process list while the harness runs. Set
`PYTHON` to the project's virtual environment Python.
Run from the root of the checkout, with test dependencies and Chromium installed
(see [TESTING.md](../../TESTING.md#browser-journey-adr-0094-item-4)).
Use the shared test lock for your machine in place of the path shown below.

```sh
export PYTHON=/path/to/venv/bin/python
export CTIPARSOR_TEST_DATABASE_URL=postgresql://USER:PASSWORD@127.0.0.1:5433/TEST_DB
SKIP_HEAVY_MODELS=1 PYTHON_DOTENV_DISABLED=1 "$PYTHON" -m pytest -q \
    tests/test_multi_analyst_issue_1040.py tests/test_auth_permissions.py
"$PYTHON" -m ruff check tests/test_multi_analyst_issue_1040.py
(cd frontend && npm ci && npm run lint && npm run typecheck)
E2E_PORT=8010 flock /home/user/.cache/ctiparsor/gate.lock \
    bash scripts/check_browser_e2e.sh --auth local
```

The browser harness runs the built frontend, real API and real worker, with
throwaway state and a fresh PostgreSQL database on the test server. It generates
passwords for the local accounts. It uses the offline pipeline profile and
removes the database and credentials at the end. Use `-- e2e/auth-multi-analyst.spec.ts`
after `--auth local` to select this journey alone.

To repeat the browser steps on a disposable instance:

1. Sign in as A, B and the reader in three separate browser profiles. As A,
   import `tests/fixtures/sample_report.txt` with TLP:CLEAR and PAP:WHITE. When
   the worker finishes, open the same report's review page in all three profiles.
2. As A, accept the pending threat actor `APT29`. As B, reject the initially
   accepted domain `update-service.net`. Reload in all three profiles and check
   that both decisions are shown.
3. As A, click **Complete Review**. The report should complete. Retrieve its
   bundle as the reader and check `X-Bundle-Validation: validated`, the presence
   of the accepted threat actor and the absence of the rejected domain both as
   a domain object and as a quoted value in indicator patterns.

The API tests use real PostgreSQL and four separate sessions. A barrier inside
the PATCH handlers, after their first reads, checks that the requests overlap
on two distinct PostgreSQL connections. On different rows, both decisions
persist. On the same row, the test expects two successful PATCH responses and
the last journaled decision to be the one stored; it does not prescribe which
analyst wins. For the finalize race, the first build waits after reading its
snapshot; B's decision makes the previous bundle stale. The completed build
must carry B's decision before the API reports it current again. This test uses
the synchronous path (`finalize?sync=true`), not the queued worker path.

The API tests also check private token listing and revocation, unaffected
sessions and tokens of the other analyst, the report delete rule, per-request
audit attribution, and the minimum-role gates. For route gates, validation and
missing-object answers are acceptable after admission. The OIDC routes are
probed only up to the local-mode guard; their successful flow requires an
identity provider. The URL ingest, corpus sync and OpenCTI checks stop before
external effects. The corpus rebuild reads an empty registry, and the LLM
diagnostic is set to a hosted provider, which it never probes.

Within one API process the writes of two requests are serialized by a lock. The
test shows that two overlapping requests lose no decision; it does not exercise
two API processes.

## What this covers

This is a one-team, one-installation qualification with a synthetic report.
It does not cover OIDC sign-in, MFA, separation between teams, load, several
API processes, or the production providers disabled by the offline profile.

**Deleting a report under review.** The qualification found that when the report
is deleted between the existence check and the write of another request, *accept
pending* and the two bulk routes answered 200 with a count of 0, and creating a
relationship answered 500. They now answer 404, as for an unknown report. When the
deletion is still in progress in another process, PostgreSQL can cancel the
creation of a relationship or the bulk decision on relationships to end a
deadlock: the request then runs again, three attempts in all, and answers 503 if
the last one is cancelled too (`tests/test_delete_race_issue_1040.py`). The answer
of the deletion route when PostgreSQL cancels the deletion instead was not tested.

## Local record, 2026-12-17

Product commit `7de4ef2f6554ce27738bd2bf23b234710ecdc87c`, with the uncommitted
#1040 tests and browser harness in the feature worktree. The API run against
PostgreSQL reported `18 passed, 3 warnings in 121.96s (0:02:01)` for the two
test files above. Both the same-row and different-row races passed. In the same-row case,
both PATCHes answered 200 and the final row matched the last journal entry.
The finalize race reported the old bundle stale after B's edit, then returned
a current bundle containing the new decision.

Playwright against the running API and worker, with `--auth local` under
`gate.lock`: `4 passed (1.2m)`, `Playwright exited 0`, `browser journey passed`.
The worker's stage report
showed the shared report `completed`, with Stage 5 run; the reader's bundle
response was validated and reflected both decisions.
