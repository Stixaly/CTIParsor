# URL and Domain Scan Growth Benchmark (#1413)

This document describes the pure-Python `N` vs `4N` growth benchmark and functional parity harness introduced for issue `#1413` to characterize the domain-with-path scanning loop in Stage 2 without modifying production extraction code.

## Scope

- Benchmark module: [evaluation/url_domain_perf_bench.py](../../evaluation/url_domain_perf_bench.py)
- CLI entry point: [scripts/bench_url_domain_scan.py](../../scripts/bench_url_domain_scan.py)
- Unit tests: [tests/test_issue_1413.py](../../tests/test_issue_1413.py)
- Production code modified: **none** (`pipeline_modified=False`; [pipeline/stage2_extraction.py](../../pipeline/stage2_extraction.py) is read-only)
- LLM calls executed: **none** (`real_llm_executed=False`)
- CI regression threshold added: **none** (diagnostic measurement harness only)

## Stage 2 Scan Hotspot (Read-Only Analysis)

In the schemeless domain-with-path pass of [pipeline/stage2_extraction.py](../../pipeline/stage2_extraction.py), three operations inside the `_DOMAIN_PATTERN.finditer(text)` loop govern asymptotic growth on large single passages containing many domains or URLs:

1. **Linear URL-span membership test:** `any(s <= start < e for s, e in url_spans)` scans all URL spans for every domain match instead of bisecting sorted disjoint intervals with `bisect_right` (which the same module already uses in `_in_spans()` for `email_spans`).
2. **Unconditional full-suffix slicing:** `tail = text[end:]` copies the entire remaining document suffix for every candidate domain before checking whether the next character is `:` (optional port) or `/` (path).
3. **Repeated citation scanning from offset 0:** `_citation(text, start, pend)` rescans `_QUOTE_BREAK` from the beginning of the text for every emitted schemeless path URL.

## Synthetic Corpus Composition

`generate_url_domain_corpus(size, *, proportions=..., order=..., seed=13)` emits deterministic synthetic reports with default category weights summing to `size`:

| Category | Default weight | Representative issue coverage |
| --- | ---: | --- |
| `full_urls` | 0.25 | Mixed path casing pairs (`/Path/Alpha` and `/path/alpha`, `#1390`) |
| `plain_domains` | 0.30 | Plain domain entries triggering suffix handling without a path |
| `schemeless_paths` | 0.20 | Host+path indicators, including optional `:8080` ports |
| `same_host_emails` | 0.10 | Same-host email beside a schemeless path (`#1391`) |
| `defanged_domains` | 0.10 | Defanged indicators using `[.]` and `(.)` |
| `tech_names` | 0.05 | Prose technology names (`ASP.NET`, `Node.js`) vs defanged forms (`asp[.]net`, `node[.]js`, `#1392`) |

Entries cycle through presentation prefixes (plain lines, `- ` bullets, `  * ` bullets, indentation, and blank-line spacing) to exercise `#1393` formatting variants. Every run evaluates both:

- `direct`: a single unchunked passage (`corpus.text`);
- `chunked`: overlapping 3,000-character / 400-character chunks via `chunk_text_for_bench()` (delegating to `pipeline.stage1_ingestion.chunk_text`).

## Candidate Strategies

All three strategies run in pure Python on identical pre-refanged passages and emit `BenchEntity(kind, value, start, end, quote, rejected_reason)` records verified for exact tuple-level equality (`parity_ok`):

1. `baseline_linear_scan`: linear URL-interval scan (`any(s <= start < e ...)`), unconditional `tail = text[end:]`, and per-match quote rescanning from offset `0`.
2. `interval_bisect_search`: replaces only the URL-interval check with `bisect_right` over sorted disjoint spans, isolating the effect of interval lookup from suffix slicing and quote rescanning.
3. `next_char_guard_before_copy`: uses `bisect_right` for span checks, checks `text[end:end + 1] in (":", "/")` before slicing a whitespace-bounded suffix, and bisects precomputed sentence-break offsets for citation quotes.

## Measured `N` vs `4N` Results

Captured with Python 3.12 (`interleaved`, seed `13`, `pipeline_modified=False`, `real_llm_executed=False`). Note that CPU timings are hardware-dependent and should be compared by relative growth ratio rather than as fixed CI budgets.

### Default run (`--sizes 50,200 --repeats 3`)

| Strategy | Mode | Size | Median (ms) | IQR (ms) | Peak (KB) | Kept | Rejected | Parity |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `baseline_linear_scan` | `direct` | 50 | 0.520 | 0.048 | 11.1 | 70 | 2 | ok |
| `interval_bisect_search` | `direct` | 50 | 0.474 | 0.015 | 11.1 | 70 | 2 | ok |
| `next_char_guard_before_copy` | `direct` | 50 | 0.162 | 0.004 | 10.6 | 70 | 2 | ok |
| `baseline_linear_scan` | `chunked` | 50 | 0.529 | 0.026 | 11.1 | 70 | 2 | ok |
| `interval_bisect_search` | `chunked` | 50 | 0.466 | 0.022 | 11.1 | 70 | 2 | ok |
| `next_char_guard_before_copy` | `chunked` | 50 | 0.160 | 0.001 | 10.6 | 70 | 2 | ok |
| `baseline_linear_scan` | `direct` | 200 | 6.147 | 0.974 | 43.7 | 272 | 10 | ok |
| `interval_bisect_search` | `direct` | 200 | 6.315 | 0.236 | 43.7 | 272 | 10 | ok |
| `next_char_guard_before_copy` | `direct` | 200 | 0.671 | 0.009 | 38.3 | 272 | 10 | ok |
| `baseline_linear_scan` | `chunked` | 200 | 2.662 | 0.767 | 34.6 | 303 | 10 | ok |
| `interval_bisect_search` | `chunked` | 200 | 2.665 | 0.088 | 33.8 | 303 | 10 | ok |
| `next_char_guard_before_copy` | `chunked` | 200 | 0.747 | 0.042 | 28.9 | 303 | 10 | ok |

### Scaled run (`--sizes 200,800 --repeats 5`)

| Strategy | Mode | Size | Median (ms) | IQR (ms) | Peak (KB) | Kept | Rejected | Parity |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `baseline_linear_scan` | `direct` | 200 | 6.564 | 0.368 | 43.7 | 272 | 10 | ok |
| `interval_bisect_search` | `direct` | 200 | 5.914 | 0.272 | 43.7 | 272 | 10 | ok |
| `next_char_guard_before_copy` | `direct` | 200 | 0.566 | 0.004 | 38.3 | 272 | 10 | ok |
| `baseline_linear_scan` | `chunked` | 200 | 2.341 | 0.344 | 34.3 | 303 | 10 | ok |
| `interval_bisect_search` | `chunked` | 200 | 2.391 | 0.028 | 33.5 | 303 | 10 | ok |
| `next_char_guard_before_copy` | `chunked` | 200 | 0.722 | 0.045 | 28.9 | 303 | 10 | ok |
| `baseline_linear_scan` | `direct` | 800 | 93.219 | 6.202 | 175.4 | 1082 | 40 | ok |
| `interval_bisect_search` | `direct` | 800 | 94.429 | 6.301 | 175.4 | 1082 | 40 | ok |
| `next_char_guard_before_copy` | `direct` | 800 | 2.746 | 0.115 | 149.1 | 1082 | 40 | ok |
| `baseline_linear_scan` | `chunked` | 800 | 11.702 | 0.911 | 116.6 | 1234 | 40 | ok |
| `interval_bisect_search` | `chunked` | 800 | 10.287 | 0.130 | 114.6 | 1234 | 40 | ok |
| `next_char_guard_before_copy` | `chunked` | 800 | 2.999 | 0.131 | 101.4 | 1234 | 40 | ok |

### Growth Ratios (`T(4N) / T(N)`)

| Strategy | Mode | 50 → 200 Time | 50 → 200 Mem | 200 → 800 Time | 200 → 800 Mem |
| --- | --- | ---: | ---: | ---: | ---: |
| `baseline_linear_scan` | `direct` | 11.81x | 3.93x | 14.20x | 4.01x |
| `interval_bisect_search` | `direct` | 13.34x | 3.93x | 15.97x | 4.01x |
| `next_char_guard_before_copy` | `direct` | 4.15x | 3.60x | 4.86x | 3.89x |
| `baseline_linear_scan` | `chunked` | 5.03x | 3.13x | 5.00x | 3.40x |
| `interval_bisect_search` | `chunked` | 5.72x | 3.06x | 4.30x | 3.43x |
| `next_char_guard_before_copy` | `chunked` | 4.66x | 2.71x | 4.15x | 3.51x |

### Read-Only Live Stage 2 Parity Check

`run_live_stage2_parity_check()` passed all four representative live checks against `pipeline.stage2_extraction.extract_entities(..., host_artifacts=False)`:

| Case | Issue | Result |
| --- | --- | --- |
| `url_path_case_1390` | `#1390` | pass (`https://demo.example.com/Alpha` and `/alpha` both retained) |
| `same_host_email_1391` | `#1391` | pass (`info@demo.example.com` and `demo.example.com/login` both retained) |
| `defanged_tech_1392` | `#1392` | pass (`asp[.]net` yields `asp.net`; prose `ASP.NET` yields none) |
| `presentation_variants_1393` | `#1393` | pass (plain and bulleted/spaced layouts match identically) |

### Key Observation

On unchunked `direct` passages, replacing only the linear URL-interval scan with `bisect_right` leaves growth near-quadratic (`14.20x` → `15.97x` for `4N`) because unconditional suffix copying and offset-0 quote scanning dominate runtime. Guarding on the next delimiter character before slicing a bounded suffix and reusing precomputed sentence breaks brings `direct` growth down to `4.86x` (about `34x` faster at `N=800`) while keeping exact tuple parity. In `chunked` mode, Stage 1's 3,000-character chunk size already limits quadratic blow-up (`5.00x` / `4.30x`), yet `next_char_guard_before_copy` remains roughly `3.4x`–`3.9x` faster at `N=800`.

## Decision: production code is not changed (2027-01-02)

The pipeline calls `extract_entities` on chunks of at most 3,000 characters, never on a whole report ([pipeline/orchestrator.py](../../pipeline/orchestrator.py)). The three fixes were ported into a working copy of Stage 2 (interval bisection, next character read before any copy, sentence breaks computed once per passage) and the whole of `extract_entities(text, host_artifacts=False)` was timed, the old and the new module run alternately, 5 times each after a warm-up. Times are medians in seconds, with the minimum and maximum in brackets.

| Input | Characters | Old | New | Change |
| --- | ---: | ---: | ---: | ---: |
| 63 chunks of 3,000 characters (3,200 entries) | 197,487 | 1.003 (0.973-1.984) | 1.004 (0.911-1.873) | none measurable |
| one passage, 200 entries | 10,693 | 0.057 (0.055-0.065) | 0.059 (0.047-0.066) | none measurable |
| one passage, 800 entries | 43,226 | 1.061 (0.999-1.169) | 0.948 (0.928-1.027) | -11 % |
| one passage, 3,200 entries | 175,229 | 5.340 (4.920-6.089) | 4.109 (3.839-4.772) | -23 % |

Entities, citations, offsets and refusal counts were identical on these texts and on 1,500 random passages. The gain exists only on passages the pipeline never sends: on chunks, the rest of `extract_entities` hides the pass, and the faster mirror above does not carry over. `#1413` keeps a change only when its gain exceeds the measurement noise, so the port is not merged. Measure again if the chunk size grows well above 10,000 characters, or if a caller sends whole reports.

One machine, one session, shared with other heavy jobs (WSL2, 12 CPUs, Python 3.12.14, google-re2, `SKIP_HEAVY_MODELS=1`): compare the ratios, not the seconds. The port and its timing script are not in the repository.

## CLI Usage

```bash
# Default Markdown report (sizes 50,200, repeats 3, direct + chunked, live parity check)
python scripts/bench_url_domain_scan.py

# Scaled run with JSON stdout and saved artifacts
python scripts/bench_url_domain_scan.py --sizes 200,800 --repeats 5 --json \
    --out-json /tmp/url_domain_bench.json --out-md /tmp/url_domain_bench.md

# Help text
python scripts/bench_url_domain_scan.py --help
```

## Limitations

- The candidate strategies benchmark a pure-Python mirror of Stage 2's domain-with-path hotspot with pre-extracted anchor spans; they do not time RE2/`re` regex compilation, hash extraction, spaCy NER, or database persistence.
- `tracemalloc` peak bytes are measured on a separate pass so allocator instrumentation does not skew CPU timings.
- Live Stage 2 parity checks are compact smoke tests covering `#1390`–`#1393` with `host_artifacts=False`; they do not replace the full pipeline test suite.
- This change does not modify [pipeline/stage2_extraction.py](../../pipeline/stage2_extraction.py) and does not introduce a CI timing gate.
