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
Computing the highlight ranges took 0.9 ms at 5,000 entities. The updates that follow the first render
stay near or under one 60 Hz frame (16.7 ms), so paragraphs were neither
isolated nor virtualized.

The harness mounts the reader alone, not the whole review page, and is not
in the repository.

### Where the time goes, and entities without served spans

Measured on 2027-01-02 at `f0924e53`, with the same recipe and another
harness, in headless Chromium 161 on WSL2 (Core Ultra 9 185H, load under 1).
Each figure is the median of 12 samples. The figures of the two sessions are
not comparable. At 5,000 entities with served spans, in milliseconds:

| Update | Total | Highlight ranges | Segments | Paragraphs | React and layout |
|---|---:|---:|---:|---:|---:|
| First render | 66.8 | 1.0 | 2.0 | 0.6 | 63.2 |
| Hover | 10.7 | 0.0 | 3.2 | 0.6 | 7.0 |
| Selection change | 11.4 | 0.0 | 3.6 | 0.6 | 7.4 |
| One decision | 13.0 | 1.8 | 2.1 | 0.6 | 8.1 |

An entity has no served span when the report was stored before the spans
existed (#966), or when its value could not be placed. The reader then
searches for it in the text:

| Update | 500 entities, with / without spans | 5,000 entities, with / without spans |
|---|---:|---:|
| First render | 7.4 / 9.1 ms | 74.3 / 157.1 ms |
| Hover | 2.0 / 1.8 ms | 9.7 / 10.4 ms |
| Selection change | 2.3 / 1.9 ms | 12.5 / 11.0 ms |
| One decision | 3.1 / 3.7 ms | 13.5 / 95.7 ms |

**Decision: the reader is not changed.** Building the paragraphs is about
5 % of an update, so isolating them has nothing to win there. With served
spans every update after the first render fits in one 60 Hz frame at 5,000
entities, so the list is not virtualized: that would break the browser's
text search and a selection across paragraphs. Without spans, a decision at
5,000 entities searches the whole text again for every entity (83 ms of the
96). That is the one slow case. It needs a report of that size that was
stored before #966; processing it again gives it spans.

The synthetic text holds each entity once, ten to a paragraph, with no
passage mark, evidence or relationship arrow. Hover is a state change, not a
real pointer event. Painting is not counted.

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

## Service bench (#686)

`scripts/service_bench.py` times the service itself: taking a job from the
queue (claim), finalize, bundle delivery and bundle rebuild. It runs on a
synthetic dataset in a scratch PostgreSQL schema. It calls no LLM and no
network, and it starts no queue loop and no worker.

```sh
export CTIPARSOR_BENCH_DATABASE_URL=postgresql://USER:PASSWORD@HOST:PORT/DATABASE
python scripts/service_bench.py run --out service-before.json
python scripts/service_bench.py run --entities 2000 --reports 100 --text-mb 8 --job-entities 200 --out small.json
python scripts/service_bench.py compare service-before.json service-after.json
```

`run` never reads `DATABASE_URL`. Without `CTIPARSOR_BENCH_DATABASE_URL` it
refuses with exit code 2, and it refuses any URL that is not `postgresql://`.
The URL and its password never appear in the output or in the error messages.
The run creates a schema named `bench_<12 hex>`, applies the migrations,
loads the dataset, times the steps and drops the schema. It drops the schema
even when a step fails. Use a disposable server: the run writes only to its
own schema, but the load is heavy.

What each line measures. Each line has one cold call and then `--repeat`
warm calls (default 5). Each call is timed alone. Setup, such as inserting
rows, runs before the timer starts:

- `claim`: `api.queue_loop.claim_next_queued`, on a queued job that has its
  upload file.
- `finalize`: `api.worker.re_run_final_stages(job, quick=False)` on the
  measured report.
- `bundle_get`: `GET /api/jobs/<id>/bundle` for the measured report, through
  FastAPI's test client. Its body size is written as `bundle_bytes`.
- `bundle_304`: the same request with `If-None-Match` set to the tag of the
  first read. It must answer 304 with no body.
- `rebuild`: `api.queue_loop.claim_next_rebuild`, then `run_rebuild` with
  `quick=True`. This is the queue path of an automatic rebuild.

The dataset. A fixed seed (686) makes it the same on every run. The default
sizes are `--entities 10000`, spread over `--reports 500` reports, which hold
`--text-mb 40` MiB of report text in total. The measured report gets
`--job-entities 500` entities of its own. Identifiers are uuid5 values. IPv4
addresses are in the documentation ranges of RFC 5737 (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), and domain names end in `.example`. The
SHA-256 of the rows is written as `dataset.sha256`. `compare` refuses two
results whose datasets differ.

The JSON has `kind` (`service_bench`), `schema` (1), `metadata` (commit,
dirty flag, Python, platform, CPU, and a machine key as in `perf_bench.py`),
`postgresql` (the server version), `dataset`, `repeat`, `bundle_bytes` and
`measures`. Each measure has `cold`, `samples`, `median`, `mad`, `min` and
`max`, in seconds.

`compare` judges each measure on its median. A measure is slower when its
median rises by more than the two MADs added together, and by more than
`--tolerance` times the before median (default 0.10, that is 10 %). Exit code
0 means no measure is slower, 1 means at least one is, and 2 means the two
results cannot be compared: different machine, dataset, PostgreSQL version,
schema or kind, or a missing measure.

Not measured: LLM calls (the timed steps never run extraction, so no LLM is
called), network calls, extraction stages 1 to 3 (text reading and entity
recognition), the browser, the rate limiter (switched off during a run), and
several workers or concurrent load: one process claims one job at a time.
The test client skips the socket, so the bundle timings exclude network
latency. A cold call is the first call in the process after setup. It is not
a cold operating-system cache or a cold PostgreSQL buffer cache.

This page gives no reference figures. Results depend on the machine and on
the PostgreSQL server. To produce one, run on an idle machine: close other
programs and keep it from sleeping. Repeat each run before you read a
difference, and compare only two results taken on the same machine against
the same PostgreSQL server.

## Before/after evidence for #1062–#1066

Capture a before and an after artifact with the same workload, hardware and
settings. For #1066, the `complete_graph` case can isolate CPU growth; use
the pipeline recipe or a measured rebuild for actual document costs. For
#1062 (claim latency), #1063 (perceived finalize latency), and #1064 (bundle
size and ETag), use the service bench (`scripts/service_bench.py`, section
above) with the same dataset sizes, or the relevant payload measurements.
The queue load driver (`scripts/measure_queue_load.py`) can replay the
arrival pattern. The microbench does not exercise job claim, finalize or
bundle delivery: the service bench measures those.
For #1065, capture database plans and timings (`EXPLAIN ANALYZE`) for the
same search and review-count queries against identical seeded data.
