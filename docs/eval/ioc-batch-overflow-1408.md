# IoC Cap-30 Overflow Batching Evaluation Harness (#1408)

`evaluation/ioc_batch_overflow_eval.py` and `scripts/eval_ioc_batch_overflow.py`
provide a standalone, pure-stdlib evaluation harness for measuring IoC cap-30
overflow batching, explicit-evidence gating, budget enforcement, and
permutation invariance under [ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0110](../adr/0110-partial-reads-are-said-in-the-stage-report.md), and
[ADR-0151](../adr/0151-ioc-associations-need-evidence.md). See also
[ioc-layout-1144.md](ioc-layout-1144.md),
[stage3-truncation-1148.md](stage3-truncation-1148.md),
[llm-usage-3doc-1410.md](llm-usage-3doc-1410.md), and the evaluation overview
in [README.md](README.md).

> **Important:** No real LLM calls were executed for #1408
> (`real_llm_executed=False`), and **no live changes** were made to
> `pipeline/*`, `api/*`, or production defaults. All numbers below come from
> the bundled deterministic offline synthetic fixture
> (`source="synthetic_offline_fixture"`).

## Evaluation arms

All three arms run on the exact same reports and configuration constants:

1. `baseline_cap_30` — simulates the legacy 30-observable input cap. Values
   past index 30 are recorded under `omitted_iocs` with reason
   `input_cap_30_omitted`.
2. `layout_evidence_1144` — applies deterministic `#1144` table-row and
   section-header isolation across all observables before invoking any LLM
   batches (0 LLM calls, 0 tokens).
3. `bounded_overflow_batches` — retains all `#1144` layout-isolated relations
   and runs canonically ordered, budget-bounded complementary batches strictly
   for remaining unresolved observables, retaining per-batch provenance and
   explicit evidence.

## Hard invariants

- **No batch-co-occurrence-only links:** An observable merely sharing a batch
  with a threat never emits an `indicates` relation without explicit `row`,
  `header`, or `quote` evidence. Rejected links carry
  `reason="batch_cooccurrence_only"`.
- **Observable role guard:** Observables with role `benign`, `victim`, or
  `neutralized` are excluded from malicious `indicates` links
  (`reason="role_excluded"`).
- **Deduplication:** Emitted relations are deduplicated by canonical key
  `(value, ioc_type, threat)` with dropped duplicates counted in
  `deduplicated_drop_count`.
- **Per-report budgets and unanswered batches:** Each report enforces
  `max_calls`, `max_tokens`, and `timeout_budget_s` before launching a batch.
  Refused batches are recorded in `budget_refused_batches` with `status="skipped"`
  and explicit reason (`budget_max_calls`, `budget_max_tokens`, or
  `budget_timeout`). Unanswered batches are recorded in `unanswered_batches`
  with `status="failed"` and `reason="batch_unanswered"`; affected observables
  are listed in `omitted_iocs`.
- **Strict separation from `#1148` output truncation:** Input cap-30 omissions
  are counted under `input_cap_30_omitted_count`. Stage-3 output cut-offs
  (`response_too_long`, `looping_response`) are carried separately under
  `output_cutoff_1148_count` and `output_cutoff_1148_witnesses` and are never
  double-counted as input cap-30 omissions.
- **Permutation invariance (`#1393`):** Each `(report, arm)` pair is evaluated
  under four orderings (`original`, `reversed`, `shuffled_1`, and `shuffled_2`
  seeded with `1408`). Sorting unresolved observables canonically by
  `(ioc_type, value, role)` keeps `layout_evidence_1144` and
  `bounded_overflow_batches` invariant even when batches hit budgets or fail to
  answer.
- **`#1410` isolated counter export:** `OverflowEvalResult.to_usage_counters_1410()`
  emits bounded call records tagged `usage="batch_overflow_1408"` and
  `scope="isolated"` with no raw CTI text or secrets.

## Bundled synthetic fixtures

`build_synthetic_overflow_fixtures()` builds five deterministic multi-type
(`ipv4`, `domain`, `url`, `sha256`) offline reports using RFC documentation IPs,
`.example` domains/URLs, and synthetic SHA-256 digests:

- `synth_29`: 29 observables (below the cap-30 boundary)
- `synth_30`: 30 observables (exact cap-30 boundary)
- `synth_31`: 31 observables (first overflow past cap-30) plus a separate
  `#1148` `response_too_long` witness
- `synth_90`: 90 observables with ambiguous overflow rows, post-cap
  batch-co-occurrence traps, an unanswered tail batch, and a separate `#1148`
  `looping_response` witness
- `synth_90_tight_budget`: 90 observables under `max_calls=1` to demonstrate
  explicit budget refusal

## Synthetic baseline summary

Output from `python scripts/eval_ioc_batch_overflow.py` (`real_llm_executed=False`,
`input_cap=30`, `permutation_seed=1408`):

| Arm | IoCs | Gold | TP | FP | FN | Precision | Recall | F1 | Cap-30 omitted | #1148 cut-offs | Unanswered | Budget refused | Calls | Tokens | Invariant reports |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `baseline_cap_30` | 270 | 238 | 129 | 0 | 109 | 1.0000 | 0.5420 | 0.7030 | 121 | 2 | 0 | 0 | 5 | 25585 | 2/5 |
| `layout_evidence_1144` | 270 | 238 | 209 | 0 | 29 | 1.0000 | 0.8782 | 0.9352 | 0 | 2 | 0 | 0 | 0 | 0 | 5/5 |
| `bounded_overflow_batches` | 270 | 238 | 227 | 0 | 11 | 1.0000 | 0.9538 | 0.9764 | 0 | 2 | 1 | 2 | 7 | 6830 | 5/5 |

Key observations from the synthetic fixture:

- On `synth_31` and both `synth_90` reports, `baseline_cap_30` loses
  permutation invariance (symmetric differences of 3 and 69 relations) because
  input order determines which 30 observables survive the cap.
- Both `layout_evidence_1144` and `bounded_overflow_batches` remain 5/5
  permutation-invariant across all four orderings.
- `bounded_overflow_batches` leaves 11 gold relations unemitted strictly for
  explicitly recorded reasons: 3 observables in the unanswered tail batch on
  `synth_90` and 8 observables in the 2 budget-refused batches on
  `synth_90_tight_budget`.
- Both `#1148` witnesses (`synth_31:chunk_02` and `synth_90:doc_pass`) stay in
  `output_cutoff_1148_count=2` across every arm and are never added to
  `input_cap_30_omitted`.

## CLI usage

```bash
python scripts/eval_ioc_batch_overflow.py
python scripts/eval_ioc_batch_overflow.py --json
python scripts/eval_ioc_batch_overflow.py --input path/to/replay.json --out-json /tmp/overflow.json --out-md /tmp/overflow.md
```

Flags:

- `--input <path>`: optional JSON replay payload (defaults to synthetic
  offline fixtures).
- `--json`: write JSON instead of Markdown to stdout.
- `--out-json <path>`: write JSON report to disk.
- `--out-md <path>`: write Markdown report to disk.

## Limitations

- Synthetic offline fixtures only (`real_llm_executed=False`); no live LLM was
  called.
- Token counts and latencies are deterministic budget estimates, not provider
  telemetry.
- Live pipeline batching logic in `pipeline/*` is unchanged by this issue.
- Replay on AnnoCTR dev and archived multi-threat internal reports remains
  pending.
