# GHSA Advisory Offline Evaluation Harness (#1401)

`evaluation/ghsa_advisory_eval.py` and `scripts/eval_ghsa_advisories.py`
provide a standalone, pure-stdlib offline evaluation harness for recognizing
GitHub Security Advisory (`GHSA-...`) identifiers cited without a CVE and
preserving their source references. See also [README.md](README.md) and
[ADR-0060](../adr/0060-evaluation-protocol.md).

> **Important:** This harness runs strictly **offline** on synthetic fixtures
> (`source="synthetic_offline_fixture"`, `network_calls_made=0`,
> `real_llm_executed=False`). It does not modify `pipeline/*`, `api/*`,
> `frontend/`, or live defaults.

## Current repository gap

- `pipeline/stage2_extraction.py` extracts CVE identifiers (`_extract_cves`)
  using `_CVE_PATTERN` and `pipeline.cve_ids.possible_year`, leaving GHSA-only
  advisories unrecognized.
- `pipeline/stage2f_cve_enrichment.py` enriches CVE identifiers via CIRCL
  after `is_valid_cve()` checks; GHSA-only advisories must stay outside this
  boundary (`#1143`).
- `pipeline/stage4_stix_mapping.py` emits STIX 2.1 `vulnerability` SDOs with
  `source_name="cve"` and `https://nvd.nist.gov/vuln/detail/<CVE>` URLs only.

## Evaluation invariants

1. **Strict GHSA syntax and provenance.** Matches only canonical 3-group
   base-20 identifiers
   (`GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}`,
   case-insensitive), normalizes to uppercase, and retains the exact written
   form, `[start, end)` span, and bounded quote. Truncated, invalid-alphabet,
   overlong, and word-glued tokens are rejected.
2. **Exact advisory hostname validation.** Parses candidate URLs (including
   defanged `hxxp`/`hxxps` and `[.]`/`(.)` forms) via
   `urllib.parse.urlsplit` and accepts only exact hostnames `github.com` and
   `api.github.com` with valid advisory path shapes. Lookalike or path-spoofed
   hosts are rejected and never attached as references.
3. **Zero fabrication and zero network calls.** Never invents a CVE identifier,
   an NVD URL, or an advisory URL that did not appear in the report text.
4. **Enrichment boundary (`#1143`).** Every GHSA-only advisory receives
   `send_to_cve_enrichment=False`; only valid CVEs pass the enrichment gate.
5. **Bibliography vs. report vulnerability.** Advisories cited solely under a
   reference/bibliography heading (EN/FR) or numbered footnote lines are kept
   as citations with `section_role="bibliography"` and
   `emitted_as_report_vulnerability=False`.
6. **Conservative explicit GHSA/CVE linking.** Links a GHSA and a CVE only when
   explicitly bound in the same clause with no negation or conflict. Adjacent
   distinct advisories remain separate, and contradictory mappings are flagged
   with `needs_review=True` instead of being merged.
7. **Deterministic STIX 2.1 IDs.** Computes OpenCTI-compatible UUIDv5
   `vulnerability--...` identifiers matching `pipeline/stix_ids.py` and checks
   exact equality across a second export pass and shuffled scenario ordering.

## Synthetic scenario suite (13 scenarios)

| Scenario ID | Coverage |
| --- | --- |
| `ghsa_only_prose_en` | Mixed-case GHSA alone in English prose |
| `ghsa_only_prose_fr` | GHSA alone in French prose |
| `ghsa_standard_urls` | Standard repo, global, and API GitHub advisory URLs |
| `ghsa_defanged_url` | Defanged `hxxps://github[.]com/...` URL preservation |
| `ghsa_lookalike_urls_rejected` | Lookalike and path-spoofed hostname rejection |
| `ghsa_truncated_and_invalid_ids` | Truncated, invalid-alphabet, overlong, and glued tokens |
| `ghsa_duplicate_repeated` | Repeated mentions deduplicated into one candidate |
| `ghsa_cve_explicit_pair` | Explicit EN/FR GHSA and CVE pairs |
| `adjacent_distinct_advisories` | Adjacent distinct advisories without cross-linking |
| `contradictory_mapping` | Conflicting 1-to-2 GHSA-to-CVE mapping flagged for review |
| `bibliography_only_citation` | Bibliography-only GHSA vs. body CVE |
| `cve_only_baseline` | CVE baseline with Unicode dash, zero-width char, placeholders |
| `stix_second_export_stability` | Mixed report verified across two export passes |

## Running the CLI

```bash
python scripts/eval_ghsa_advisories.py
python scripts/eval_ghsa_advisories.py --json
python scripts/eval_ghsa_advisories.py --json-out /tmp/eval_1401.json --markdown-out /tmp/eval_1401.md
python scripts/eval_ghsa_advisories.py --input path/to/replay.json --seed 1401
```

Exit code is `0` on success and `2` on invalid input files.
