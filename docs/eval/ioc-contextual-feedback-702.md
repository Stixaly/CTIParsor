# Contextualized IoC Feedback Offline Evaluation Harness (#702)

`evaluation/ioc_contextual_feedback_eval.py` and
`scripts/eval_ioc_contextual_feedback.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness studying contextualized field feedback
before any global IoC reputation action. Related context:
[ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md),
[ADR-0116](../adr/0116-an-observables-role-in-its-citing-sentence-decides-its-indicator.md),
[ADR-0144](../adr/0144-exported-object-confidence.md), and
[README.md](README.md).

> **Offline study only:** Default runs evaluate bundled synthetic scenarios
> using RFC 5737/2606 identifiers (`source="synthetic_offline_fixture"`,
> `auto_pipeline_feedback_enabled=False`, `live_env_executed=False`,
> `real_llm_executed=False`). No pipeline stage, API endpoint, database schema,
> ADR, or baseline export behavior is changed.

## Scope and relationship to nearby issues

Issue #702 is a P3 domain study that precedes any implementation or ADR for
global IoC reputation:

- **Distinct from #674** (reviewed observable-role suggestions in citing
  sentences).
- **Distinct from #698** (STIX 2.1 Indicator `valid_until` validity and
  expiration). Contextual judgment expiration governs only whether an analyst
  verdict stays active in the feedback view; it never alters or expires an
  Indicator's `valid_until`.
- **Consultable history only:** `auto_pipeline_feedback_enabled=False` is
  enforced so historical judgments never silently feed back into extraction,
  scoring, or exported bundles.

## Three-layer data model

The harness enforces strict separation across three record layers:

1. **`Sighting` (Layer 1 — telemetry observation):** records an observation in
   a specific `context_id`, `source`, and `event_id`. Repeated events collapse
   deterministically by `(normalized_ioc_key, context_id, source, event_id)`.
   Sightings never auto-prove maliciousness, benignity, or revocation.
2. **`AnalystJudgment` (Layer 2 — contextualized verdict):** binds a verdict
   (`benign_in_context`, `malicious_in_context`, `suspicious_in_context`,
   `false_positive_in_context`, or `inconclusive`) to an explicit `scope`,
   `date`, `source`, `author`, `author_role`, `expiration`, `rationale`, and
   `reversible` flag, with an optional read-only `indicator_valid_until_ref`
   pointing to #698 validity metadata.
3. **`GlobalDecisionRequest` (Layer 3 — authorized global action):** requests
   `global_benign`, `global_malicious`, `global_revoke`, or `keep_contextual`.
   Promotion is denied unless every gate passes:
   - `authority_role` in `{"reputation_approver", "admin"}`;
   - `explicit_authorization=True`;
   - at least `2` active supporting judgments matching the requested polarity;
   - at least `2` distinct supporting context scopes;
   - zero unresolved active opposing verdicts when `forbid_active_contradiction=True`;
   - a single contextual rejection never forces `global_benign`, `global_revoke`,
     or `confidence=0` across other reports.

Reversals (`ReversalEvent`) are non-destructive audit records: reversing a
judgment or global decision removes it from the active projection while keeping
the original entry and reversal audit trail intact. For reversed or expired
global decisions, authorization is audited against the judgments that were
active at the decision's issuance timestamp (`req.date`), while unreversed
active decisions must still be backed by currently active judgments at `as_of`.

## Bundled synthetic scenarios

The default suite contains `8` deterministic scenarios (`as_of=2026-12-30T00:00:00Z`,
`seed=702`, `9` IoCs evaluated, `2` ADR-0090 baseline objects):

1. `sc-01-sighting-only-never-proves-malicious` — Single telemetry sighting
   for `203.0.113.10` with zero judgments stays `contextual_only`.
2. `sc-02-opposing-contexts-preserved` — `cdn-edge.example` carries concurrent
   active `benign_in_context` (`corp-internal-cdn`) and `malicious_in_context`
   (`external-c2-case-b`) verdicts; both stay active (`contradicted_contextual`).
3. `sc-03-repeated-observations-deduplication` — `198.51.100.44` receives the
   same event four times plus one distinct event (`2` deduplicated / `5` raw,
   `3` collapsed).
4. `sc-04-unauthorized-global-promotion-denied` — Analyst and viewer requests
   to promote one lab false positive (`192.0.2.77`) into `global_benign` or
   `global_revoke` are both denied.
5. `sc-05-authorized-multi-context-global-decision` — Two non-contradicted
   benign contexts (`soc-tenant-alpha`, `soc-tenant-beta`) explicitly approved
   by `reputation_approver` allow `global_benign` on `static-assets.example`.
6. `sc-06-expiration-distinct-from-indicator-validity` — Expired
   `false_positive_in_context` (`2026-12-01T00:00:00Z`) on `relay.example`
   drops out of the active view, remains in history, and does not alter the
   read-only #698 `indicator_valid_until_ref` (`2027-06-01T00:00:00Z`).
7. `sc-07-reversible-judgment-and-decision` — Authorized `global_benign` on
   `portal.example` and one contextual judgment are reversed non-destructively
   (`authorized=True`, `reversed=True`, `effective_action="reversed"`),
   restoring `contextual_only`; an unauthorized viewer reversal is denied.
8. `sc-08-adr0090-baseline-preservation` — Non-baseline rejections on
   `203.0.113.55` and `beacon.example` leave both ADR-0090 baseline objects
   byte-identical (`baseline_mutated=False`).

## Measured offline results

Run via:

```bash
python scripts/eval_ioc_contextual_feedback.py --json-out /tmp/eval_702.json --markdown-out /tmp/eval_702.md
```

| Metric | `contextual_three_layer` | `naive_global_collapse` |
|---|---:|---:|
| IoCs evaluated | 9 | 9 |
| Raw sightings | 15 | 15 |
| Deduplicated sightings | 12 | 15 |
| Duplicate sightings collapsed | 3 | 0 |
| Single-sighting malicious promotions | 0 | 2 |
| False global benign promotions | 0 | 6 |
| False global revocations | 0 | 6 |
| Cross-report confidence zeroings | 0 | 9 |
| Unauthorized global promotions | 0 | 3 |
| Expired judgments still active | 0 | 1 |
| Contradictions preserved | 1 | 0 |
| Contradictions collapsed | 0 | 2 |
| Authorized global decisions applied | 1 | 0 |
| Denied global decisions | 3 | 0 |
| Reversals applied | 2 | 2 |
| Reversals denied | 1 | 0 |
| Destructive reversals | 0 | 2 |
| Indicator validity conflations | 0 | 1 |
| Baseline mutations | 0 | 2 |

Under `naive_global_collapse`, `contradictions_collapsed=2` counts both
`sc-02`'s active opposing contexts and `sc-06`'s expired false-positive
rejection colliding with an active malicious judgment because the naive model
ignores expiration.

All `10` domain invariants (`INV-1` through `INV-10`) report `PASS`, with
`baseline_mutated=False` and `order_invariant=True` (verified by shuffling
every input collection with `random.Random(seed)`).

## Future-feedback readiness (not measured)

Automatic feedback remains disabled until live opt-in experiments are
approved by an ADR. The following metrics are explicitly emitted as
`not_measured`:

- `before_after_false_negative_count`: `not_measured`
- `before_after_false_positive_count`: `not_measured`
- `historical_report_impact_count`: `not_measured`
- `cross_tenant_drift_rate`: `not_measured`

## CLI usage

```bash
# Markdown summary to stdout
python scripts/eval_ioc_contextual_feedback.py

# JSON output with deterministic seed and custom evaluation timestamp
python scripts/eval_ioc_contextual_feedback.py --json --seed 702 --as-of 2026-12-30T00:00:00Z

# Custom scenarios JSON (exit 0 on valid input, exit 2 on invalid input)
python scripts/eval_ioc_contextual_feedback.py --input path/to/scenarios.json
```
