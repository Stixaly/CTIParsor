# ADR-0122: The `monitoring` Compose profile is experimental; the dashboard, rules and consistency test are supported

**Status:** Accepted (2026-12-14)
**Date:** 2026-12-14
**Deciders:** maintainer
**Relates to:** ADR-0097 item 18 (Prometheus metrics at `GET /metrics` and the alert
rules), issue #945.

## Context

Issue #945 asks for a versioned Grafana dashboard and a runbook per alert, plus an
optional Compose profile that runs Prometheus and Grafana preconfigured. The repo
already had the metrics endpoint, the alert rules
(`docs/monitoring/ctiparsor.rules.yml`) and runbook sections in
[docs/operations.md](../operations.md#monitoring-and-alerts). What was missing: a
dashboard, a test that keeps dashboard/rules/metrics consistent, and the optional
stack. A Compose profile adds exposed services (Grafana's port, Prometheus), images
to pin and maintain, and a support promise — the issue leaves the perimeter decision
to the PR.

## Decision

1. **Supported (versioned, tested, in the perimeter):** the dashboard
   `docs/monitoring/ctiparsor.dashboard.json`, the alert rules
   `docs/monitoring/ctiparsor.rules.yml` with their `runbook` annotations, the
   runbook sections of `docs/operations.md`, and the consistency test
   `tests/test_monitoring_consistency.py`, which fails when a cited metric is
   absent from the real `/metrics` or a runbook section does not exist. These are
   static repository data plus a test: no runtime surface, no new dependency.
2. **Experimental (out of the supported perimeter):** the `monitoring` Compose
   profile in compose.yaml (services `prometheus` and `grafana`, opt-in, off by
   default). It is documented in docs/operations.md with its limits: loopback-only
   port for Grafana, admin password read from a secret file (never a value in the
   file), Prometheus scraping on loopback through the app's network namespace (no
   `METRICS_TOKEN`), images pinned by digest. It may change — ports, provisioning,
   digests, even removal — without a migration note; operators relying on it pin
   the compose file themselves.
3. **No new metrics in this PR.** The dashboard is built only on what `/metrics`
   exports today; the gaps found while building it (LLM call count/duration/errors/
   truncated answers, per-stage duration and failure rate, queue-wait histogram)
   are listed in docs/operations.md for a later PR.

## Options rejected

- **Supported profile.** Prometheus + Grafana as first-class services would put two
  more images under the project's upgrade, digest-pinning and smoke-test duties
  (scripts/docker_smoke.sh, air-gap image list) for a need one operator in the
  issue asked for. The supported artifacts (dashboard, rules, runbooks, test) give
  the same observability against any Prometheus the operator already runs.
- **No profile at all.** The issue asks for a ready-made stack; experimental keeps
  it available without the support promise.
- **Adding the missing metrics now.** It would change the API's `/metrics` surface in
  the same PR as the dashboard that consumes it, mixing a code change with a
  documentation/asset change and making the consistency test's baseline move under
  it.

## Consequences

- CI runs the consistency test with the rest of fast-tests; a metric rename in
  `api/routes/metrics.py` without updating the dashboard or rules fails the build.
- Operators who want the stack run `docker compose --profile monitoring up -d` and
  get Prometheus scraping loopback plus Grafana on `127.0.0.1:3000`; the admin
  password lives in `./.secrets/grafana_admin_password` (mode 600), never in the
  compose file or git.
- The profile's services are absent from the default `up`, from the smoke test and
  from the air-gap image list; documenting that absence here is the whole of its
  support contract. If usage shows it is wanted, a later ADR can promote it.
