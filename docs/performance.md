# Performance regression measurements

## Synthetic microbench

`make perf` runs the microbench in the existing `ctiparsor:dev` image, with
networking disabled and without bringing up the Compose stack. It writes
`perf.json` in the checkout. In a Linux development environment with the
project dependencies installed, the equivalent commands are:

```sh
python scripts/perf_bench.py run --out before.json
python scripts/perf_bench.py run --case complete_graph --repeat 5 --out graph.json
python scripts/perf_bench.py compare before.json after.json
```

The script generates both sizes for each case: HTML-to-text, chunking, regex
entity extraction (host artifacts off), gazetteer regex fallback (analyst
overrides off), STIX mapping (graph completion off), graph completion, STIX
validation, and bundle lint. Each timed call must pass a result check. Setup,
input construction and result checks are outside the timer. STIX schemas
are installed from the vendored copy if needed, before timing validation.
Graph completion receives a new list on every call.
The gazetteer uses its public entry point, so each call includes the cache
invalidation done at the start of a report.

The first call for each case and size runs in a fresh process. The JSON
keeps that observation separate from the warm raw samples and their median,
median absolute deviation (MAD), minimum and maximum. The cold value covers
the first call after imports and setup; it does not include interpreter
startup or imply a cold operating-system cache. Both wall and process CPU
times are in seconds. The artifact records the Git revision and dirty flag
alongside the runtime and hardware profile. The `run` artifact carries a
machine key derived from the Linux installation ID without exporting the
ID itself. The versioned calibration has no machine key. The key is stable for
one installation, so the artifacts you publish can be linked to each other:
remove `metadata.machine` before sharing one; `compare` then refuses it.

`compare` expects both artifacts to be from the same machine and to use the
same measurement schema, cases and sizes. It compares the warm medians per
size, for wall and CPU time independently. An increase must exceed the
measured noise floor (a fraction of the before median), and the before and
after median ± MAD bands must no longer overlap. The exit codes are `0` for
no measurable slowdown, `1` if any measurement is slower, and `2` for
non-comparable or unreadable input. This microbench cannot measure
production latency, throughput, queueing, or model performance.

## Growth limits in CI

The CI test uses the median of paired `CPU(4N) / CPU(N)` ratios, alternating
the order of the sizes between pairs. If a case exceeds its limit, it
measures that case again before failing and reports both ratios. It does
not compare elapsed seconds with the checked-in reference. Case timings
exclude imports. Pytest's `--durations=0` shows the full test durations,
including imports; the 60 s local budget applies to the measurements.

To renew the reference, use a quiet Linux host with the project's
dependencies and rerun the calibration on the revision to be measured:

```sh
python scripts/perf_bench.py calibrate --rounds 5 --out docs/eval/perf-baseline.json
```

The calibration repeats the warm measurements in fresh processes, first on
an otherwise quiet host, then with one CPU-bound process competing on the
same logical CPU. Each comparison floor is the largest relative change
between medians within either load condition at that case, size and clock.

The growth limit is `sqrt(max(observed_peak, 4) × 16)`, the geometric
midpoint between the expected ratio (at least linear) and quadratic growth
when the input quadruples. The linear floor allows a sublinear case to
approach 4× if a fixed cost is removed. Calibration refuses a limit if the
observed peak plus three times the observed range (peak minus minimum)
reaches it. This check is a guard against noisy calibration, not a
statistical confidence interval.

Growth between linear and quadratic that stays below the limit can pass.
A constant slowdown can also pass because both sizes take proportionally
longer; use same-machine `compare` artifacts to detect that change.

The checked-in calibration was recorded on 2026-12-17 (UTC) from a modified
worktree at `36be4b311156c8b9117994bed9ea239d71e203ba`. It used Python 3.14.4 on
WSL2 x86-64 (Linux 6.18.33.2), an Intel Core Ultra 9 185H, 12 logical CPUs and
16,376,460 KiB RAM. The ranges below are the observed per-round median CPU
ratios; values are rounded for display. The limits were recalculated from
those original observations without rerunning the calibration.

| Case | N / 4N | Quiet | Under CPU load | Limit |
|---|---:|---:|---:|---:|
| `html_to_text` | 256 / 1024 | 3.817–4.025 | 3.727–3.975 | 8.025 |
| `chunk_text` | 2048 / 8192 | 3.807–4.068 | 3.917–4.180 | 8.178 |
| `extract_entities` | 32 / 128 | 3.757–4.009 | 3.516–4.401 | 8.391 |
| `match_gazetteer` | 32 / 128 | 2.312–2.455 | 2.313–2.492 | 8.000 |
| `build_stix_bundle` | 24 / 96 | 3.233–3.807 | 3.356–3.851 | 8.000 |
| `complete_graph` | 16 / 64 | 3.469–4.272 | 3.302–4.107 | 8.267 |
| `validate_bundle` | 12 / 48 | 3.269–3.637 | 2.922–3.603 | 8.000 |
| `lint_bundle` | 512 / 2048 | 3.600–3.999 | 3.635–4.417 | 8.407 |

These are workload-specific measurements. The graph case uses independent
transitive chains; it does not establish a bound for denser graphs. Short
calls under CPU contention showed much wider wall-time variation than CPU
time, making the comparison less sensitive on that clock.

On the reference host, the isolated test file passed all 24 tests in each
of three runs with branch coverage. The normal ratios stayed below half
their limits. The injected quadratic HTML case measured 12.414×–13.773×
over the initial measurements and retries, against an 8.025× limit.
Total pytest time was 172.10 s and 173.17 s without injected load and
156.95 s with a competing process on the measurement CPU. The timed
growth repetitions, including warm-up and the injected case, took 45.35 s,
48.36 s and 42.81 s respectively, excluding imports. The isolated file
does not meet the project's full-suite coverage floor.

Keep the calibration command, host profile, revision, observations and
regression-test results with the reference update. The maintainer reviewing
the change should verify that the workload still exercises the same path,
that the new limits cover both load conditions, and that the injected
regressions are still caught. If a limit moves up, explain whether the
workload, code or measuring environment changed.

## Offline pipeline recipe

```sh
python scripts/perf_bench.py pipeline --report report.txt --repeat 2 --out pipeline.json
```

This runs the repository CLI on a local report with available local models,
no database or network lookups, and text and vision LLMs disabled. It does
not read `.env`. The first run is cold and subsequent runs benefit from
prior file and model-cache access. Each run starts a new CLI process: model
instances in memory are not reused. The result records wall time, configured
LLM provider (`none`), and the reason for each skipped, failed or degraded
stage. Such a run is marked `incomplete`. A CLI error is reported as an error
instead of a measurement.

Peak RSS is reported in KiB using `getrusage(RUSAGE_CHILDREN)` from a fresh
supervisor for each CLI run. It is the largest completed child, not the
sum of the process tree or its aggregate memory at any instant. Compare
this recipe with the same report, cached models, host and stage outcomes.

## Text reader in the review page (#1412)

Measured on 2026-12-22 in headless Chromium 160 on WSL2, with production
builds of the reader before (`120d438e`) and after the entity index. The
synthetic text holds each entity once, with served mention spans. Each
figure is the median of 12 samples (three pages per version, interleaved,
four mounts each) and covers the synchronous React update and the layout
that follows. No local GATE ran at the same time.

| Update | 500 entities, before / after | 5,000 entities, before / after |
|---|---:|---:|
| First render | 8.2 / 7.7 ms | 94.5 / 72.3 ms |
| Hover | 1.9 / 1.4 ms | 37.2 / 16.8 ms |
| Selection change | 2.9 / 1.9 ms | 30.1 / 10.5 ms |
| One decision | 1.9 / 1.6 ms | 32.7 / 12.7 ms |

At 500 entities the ranges of the samples overlap: no gain is claimed there.
Computing the highlight ranges took 0.9 ms at 5,000 entities. Building the
paragraphs was not timed on its own. The updates that follow the first render
stay near or under one 60 Hz frame (16.7 ms), so paragraphs were neither
isolated nor virtualized.

The harness mounts the reader alone, not the whole review page, and is not
in the repository. Entities without served spans, which the reader searches
for in the text, were not measured.

## Opening the graph without the source file (#1405)

Measured on 2026-12-24 on WSL2, before (`4007aa80`) and after the change, with
production builds, the same PostgreSQL database and headless Chromium. Two
synthetic reports hold the same 301 entities and 300 relationships; their
source files are 60 KiB and 12 MiB, and the bundle holds each file twice in
base64. No local GATE ran at the same time.

Bytes PostgreSQL returned to the API for one request, and the median time of
five requests in process, for the 12 MiB report:

| Request | SQL bytes, before / after | Time, before / after |
|---|---:|---:|
| `/api/jobs/{id}` | 33,711,396 / 34,092 | 121 / 14 ms |
| `/bundle/meta` | 33,677,257 / 30 | 117 / 12 ms |
| `/bundle/ledger` | 33,677,295 / 68 | 118 / 10 ms |
| `/bundle` as the graph asks for it | 33,677,313 / 33,677,313 | 262 / 190 ms |

First opening of the graph page in a new browser context (median of five,
versions interleaved). "Shown" is the time until the object count is on screen:

| Report, view | API bytes received, before / after | JavaScript heap, before / after | Shown, before / after |
|---|---:|---:|---:|
| 60 KiB, review rows | 0.53 / 0.26 MiB | 13 / 13 MiB | 300 / 291 ms |
| 60 KiB, bundle | 0.53 / 0.37 MiB | 28 / 12 MiB | 405 / 463 ms |
| 12 MiB, review rows | 32.37 / 0.26 MiB | 87 / 12 MiB | 308 / 282 ms |
| 12 MiB, bundle | 32.37 / 0.37 MiB | 62 / 11 MiB | 970 / 529 ms |

Going back to the page a moment later took 86 to 215 ms in every case and
received nothing: the page still held its data. With five samples, a gap of a
few tens of milliseconds is not a result: for the 60 KiB report no time gain is
claimed. The API and the browser were on one machine, so the time a network
takes to carry 32 MiB is not in these figures.

The API still reads the whole bundle from PostgreSQL to serve the bundle view,
and to compute its ETag. The harness is not in the repository.

## Locating the names an LLM adds (#1411)

Stages 3doc and 4 look for each name of the LLM in the report. Each search built
its own index of the text; one index now serves all the names of a pass, and is
dropped after it. The opt-in two-pass mode of Stage 3 (`TWO_PASS_RELATIONS`) does
the same with one index per chunk; it is not in this table.

`scripts/bench_mentions.py` measures it on synthetic reports of 50 names (WSL2,
Python 3.12, 2026-12-24). Median CPU of 5 rounds, `075c8549` and the new code in
turn (AB, BA, ...):

| Report | 50 names located, before / after | Whole pipeline, before / after | Indexes built, before / after | Peak Python memory, before / after |
|---|---:|---:|---:|---:|
| 10,076 characters | 48 / 1.7 ms | 0.68 / 0.59 s | 101 / 3 | 3.1 / 3.1 MiB |
| 21,052 characters | 104 / 4.0 ms | 1.10 / 0.91 s | 101 / 3 | 4.4 / 4.3 MiB |
| 105,077 characters | 547 / 34 ms | 5.38 / 4.33 s | 101 / 3 | 14.5 / 14.1 MiB |

At each size, the slowest round of the new code is faster than the fastest of the
old one. The whole pipeline runs with a fixed answer in place of the LLM: with a
real one, its calls take minutes and this gain is not visible. The mentions are
the same: `tests/test_issue_1411.py` compares them.

## Before/after evidence for #1062–#1066

Capture a before and an after artifact with the same workload, hardware and
settings. For #1066, the `complete_graph` case can isolate CPU growth; use
the pipeline recipe or a measured rebuild for actual document costs. For
#1062 (claim latency), #1063 (perceived finalize latency), and #1064 (bundle
size and ETag), use the relevant service timings or payload measurements
with the same reports and queue profile. The queue load driver
(`scripts/measure_queue_load.py`) can replay the arrival pattern; the
microbench does not exercise job claim, finalize or bundle delivery.
For #1065, capture database plans and timings (`EXPLAIN ANALYZE`) for the
same search and review-count queries against identical seeded data.
