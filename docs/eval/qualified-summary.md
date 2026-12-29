# Qualified Evaluation Summary Policy and Artifact (#700)

This page defines the public, versioned qualified evaluation summary format
(`qualified-eval-summary/1`), its ADR-0060 enforcement rules, and the current
summary generated from checked-in reports under `docs/eval/`.

See also the [evaluation protocol](README.md) and the
[support policy](../support-policy.md).

## Why mocked LLM scores do not represent real quality

Unit tests and smoke checks frequently replace the language model with a mock,
stub, fake, or simulated response to exercise control flow, error handling, and
serialization deterministically. Those runs verify **code wiring**, never
**extraction quality** (precision, recall, quote faithfulness, or relationship
accuracy).

Under `qualified-eval-summary/1`:

- Every `dev` and `final_test` entry MUST come from a real LLM run (or be
  explicitly marked `executed=False` with a non-empty `non_executed_reason`).
- Any `dev` or `final_test` entry with `is_mock_llm=True` or a model name
  containing `mock`, `fake`, `stub`, or `simulated` (case-insensitive whole
  word) is rejected with error code `mock_llm_not_qualified`.

## Why nightly `final_test` reruns violate ADR-0060

The [evaluation protocol](README.md) (ADR-0060) separates tuning from
measurement:

- **`dev` (`on_change`):** used to compare configurations, prompts, and stages
  on the AnnoCTR dev split.
- **`final_test` (`on_release`):** frozen configurations evaluated **once per
  decision or release candidate**. Repeating `final_test` nightly wastes
  compute (~1–2+ hours per full local run) and invites implicit overfitting to
  the held-out split.
- **`deterministic_checks` (`ci`):** offline checks without an LLM, such as
  [presentation-stability.md](presentation-stability.md).

Accordingly, `policy.final_test_nightly_forbidden` must remain `true`, and any
`final_test` entry whose `cadence` is `nightly` (case-insensitive) fails
validation.

## Schema (`qualified-eval-summary/1`)

Implemented with the Python standard library only in
`evaluation/qualified_summary.py`:

- **`QualifiedEvaluationSummary`:** `schema_version`, `generated_at`
  (`YYYY-MM-DD`), `policy`, `entries`, and computed `badge`.
- **`SummaryPolicy`:** `final_test_nightly_forbidden`, `default_max_age_days`
  (default `90`), `recommended_cadence`, and `budget_notes`.
- **`EvaluationEntry`:**
  - `entry_id` (unique non-empty string)
  - `tier` (`dev`, `final_test`, or `deterministic_checks`)
  - `title`
  - `commit` (7–40 lowercase hexadecimal characters)
  - `date` (valid ISO `YYYY-MM-DD`)
  - `corpus` and `corpus_split`
  - `model`
  - `config` (non-empty object or string)
  - `metrics` (object of `int`, `float`, or `str`; non-empty when `executed=True`)
  - `report_path` (repository-relative POSIX path under `docs/eval/`)
  - `limits` (non-empty list of non-empty strings)
  - `executed` (`bool`)
  - `non_executed_reason` (required non-empty string when `executed=False`)
  - `is_mock_llm` (`bool`, default `false`)
  - `cadence` (`on_release`, `on_change`, `ci`, `manual`, etc.; never `nightly`
    for `final_test`)
  - `max_age_days` (optional positive integer overriding the summary default)

## Badge states

`evaluate_badge()` assigns one status with strict precedence
`invalid > missing > stale > fresh`:

| Status | Label | Meaning |
|---|---|---|
| `invalid` | Invalid | Schema, policy, mock-LLM, leak-scanner, report-link, or ATT&CK-script check failed (or `reference_date` is invalid). |
| `missing` | Missing | Zero executed entries, or at least one required tier (`dev`, `final_test`, `deterministic_checks`) has no executed entry. |
| `stale` | Stale | All required tiers have executed entries, but at least one executed entry is older than its `max_age_days` limit relative to `reference_date`. |
| `fresh` | Fresh | Valid summary where every required tier has executed entries within the freshness window. |

## Safety and isolation guards

1. **Secret and private-data leak scanner (`scan_for_leaks`):** recursively
   inspects every key and string value in the summary payload for API/auth
   tokens, private key headers, secret environment variable names, dotenv
   filenames, local machine filesystem paths, git-ignored evaluation or in-house
   data directories, RFC 1918 and loopback IPv4 addresses, and restricted TLP
   markings. Findings report only the field path and matched category — never
   the raw matched value.
2. **Report-link validation (`validate_report_links`):** every `report_path`
   must be a non-empty relative POSIX path starting with `docs/eval/`, must not
   use backslashes or `..` traversal, must resolve inside `docs/eval/`, and must
   exist as a regular file on disk.
3. **ATT&CK script isolation (`verify_attack_script_no_annoctr`):** confirms
   that `scripts/download_attack.py` contains no AnnoCTR download logic or
   upstream AnnoCTR repository markers.

## Current qualified summary (generated 2026-12-30)

The tables below are rendered directly by `scripts/publish_eval_summary.py` from
checked-in reports:
[mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md),
[baseline-2026-10.md](baseline-2026-10.md),
[inhouse-bundle-2026-12-13.md](inhouse-bundle-2026-12-13.md),
[presentation-stability.md](presentation-stability.md), and
[review-pilot-results-946.md](review-pilot-results-946.md).

## Badge: `fresh` (Fresh)

- **Schema version:** `qualified-eval-summary/1`
- **Generated at:** `2026-12-30`
- **Reference date:** `2026-12-30` (max age: `90` days)
- **Missing tiers:** none
- **Stale entries:** none
- **Reason:** All required tiers have executed entries within 90d
- **Validation passed:** `yes`

## ADR-0060 separation policy (cadence and budget)

- **Nightly `final_test` forbidden:** `yes`
- **Default max age:** `90` days
- **Recommended cadence:** `dev`=`on_change`, `final_test`=`on_release`, `deterministic_checks`=`ci`
- **Budget:** Deterministic checks run in CI at zero LLM cost. Dev runs execute on changes that affect extraction or prompts (about 1.5 h on a local LLM). Final test runs execute once per frozen configuration or release candidate (never nightly).

## Final Test

| Entry | Commit | Date | Corpus / Split | Model | Config | Metrics | Cadence | Report |
|---|---|---|---|---|---|---|---|---|
| `annoctr-test-mistral-5-nano` | `1cae1991` | `2026-12-29` | AnnoCTR (cyber layer) (`test`) | mistral-5-nano | `llm_provider`=vllm; `vllm_enable_thinking`=True; `llm_temperature`=0.6; `llm_seed`=13; `llm_max_output_tokens`=16384; `llm_parallelism`=4; `attack_release`=19.2; `cyner`=enabled; `prompt_fingerprint`=f92e8a1e502adf90 | `reports`=34; `gold_parent_techniques`=332; `ttp_precision`=0.712; `ttp_recall`=0.699; `ttp_f1_parent_micro`=0.705; `ttp_f1_per_document`=0.583; `ttp_exact_id_f1`=0.456; `seconds_per_report`=244.0 | `on_release` | [mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md) |
| `inhouse-mistral-5-nano` | `1cae1991` | `2026-12-29` | In-house CTI report bundle set (annotation of 2026-11-07) (`final_test`) | mistral-5-nano | `llm_provider`=vllm; `vllm_enable_thinking`=True; `llm_temperature`=0.6; `llm_seed`=13, 14; `llm_max_output_tokens`=16384; `llm_parallelism`=4; `attack_release`=19.2; `cyner`=enabled; `prompt_fingerprint`=f92e8a1e502adf90; `vision_provider`=vllm; `score_format`=inhouse-score/3; `source`=bundle | `reports_scored`=8/8; `ioc_f1`=0.603, 0.603; `technique_f1`=0.728, 0.706; `relations_covered_f1`=0.360, 0.403; `relations_stated_f1`=0.307, 0.348 | `on_release` | [mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md) |
| `inhouse-gold-v2-2026-12-13` | `d3744be4` | `2026-12-13` | In-house CTI report bundle set (gold v2) (`final_test`) | vLLM qwen4-35b-a3b (RadixArk/Qwen4-35B-A3B-NVFP4) | `llm_provider`=vllm; `vllm_enable_thinking`=False; `llm_temperature`=0; `llm_seed`=13; `llm_timeout`=600; `vision_provider`=vllm; `attack_release`=19.2; `score_format`=inhouse-score/3; `source`=bundle; `prompt_fingerprint`=272c6150c08be785 | `reports_scored`=8/8; `ioc_f1`=0.5638; `technique_precision`=0.7722; `technique_recall`=0.607; `technique_f1`=0.6797; `relations_stated_precision`=0.2075; `relations_stated_recall`=0.4; `relations_stated_f1`=0.2732; `negative_cases_violated`=9/36; `observables_exported`=0/15; `total_seconds`=8016.7 | `on_release` | [inhouse-bundle-2026-12-13.md](inhouse-bundle-2026-12-13.md) |
| `annoctr-test-sel-dcd685e` | `dcd685e` | `2026-10-11` | AnnoCTR (cyber layer) (`test`) | vLLM Inferact/Qwen3.8-27B-NVFP4 | `ttp_mode`=select; `llm_temperature`=0; `llm_seed`=13; `llm_parallelism`=1; `thinking`=off; `ttp_retrieval_exclude_cited`=True | `reports`=34; `gold_parent_techniques`=332; `ttp_precision`=0.679; `ttp_recall`=0.702; `ttp_f1_parent_micro`=0.69; `ttp_f1_per_document`=0.565; `ttp_exact_id_f1`=0.415; `candidate_ceiling`=0.895; `quotes_found_ratio`=1.0; `seconds_per_report`=366.9 | `on_release` | [baseline-2026-10.md](baseline-2026-10.md) |

## Dev

| Entry | Commit | Date | Corpus / Split | Model | Config | Metrics | Cadence | Report |
|---|---|---|---|---|---|---|---|---|
| `annoctr-dev-mistral-5-nano` | `1cae1991` | `2026-12-29` | AnnoCTR (cyber layer) (`dev`) | mistral-5-nano | `llm_provider`=vllm; `vllm_enable_thinking`=True; `llm_temperature`=0.6; `llm_seed`=13; `llm_max_output_tokens`=16384; `llm_parallelism`=4; `attack_release`=19.2; `cyner`=enabled; `prompt_fingerprint`=f92e8a1e502adf90 | `reports`=16; `gold_parent_techniques`=129; `ttp_precision`=0.585; `ttp_recall`=0.612; `ttp_f1_parent_micro`=0.599; `ttp_f1_per_document`=0.5; `ttp_exact_id_f1`=0.252; `seconds_per_report`=330.5 | `on_change` | [mistral-5-nano-2026-12.md](mistral-5-nano-2026-12.md) |
| `annoctr-dev-sel-dcd685e` | `dcd685e` | `2026-10-11` | AnnoCTR (cyber layer) (`dev`) | vLLM Inferact/Qwen3.8-27B-NVFP4 | `ttp_mode`=select; `llm_temperature`=0; `llm_seed`=13; `llm_parallelism`=1; `thinking`=off; `ttp_retrieval_exclude_cited`=True | `reports`=16; `gold_parent_techniques`=129; `ttp_precision`=0.571; `ttp_recall`=0.651; `ttp_f1_parent_micro`=0.609; `ttp_f1_per_document`=0.513; `ttp_exact_id_f1`=0.229; `candidate_ceiling`=0.954; `quotes_found_ratio`=1.0 | `on_change` | [baseline-2026-10.md](baseline-2026-10.md) |
| `review-effort-human-pilot-946` | `a4b98d96` | `2026-12-29` | Three in-house reports, one reviewer (`pilot`) | mistral-5-nano | `llm_temperature`=0.6; `llm_seed`=13; `pause_threshold_seconds`=300 | `active_minutes_sekoia`=18.4; `active_minutes_wiz`=7.2; `active_minutes_danfoss`=4.8; `entities_added`=0 | `manual` | [review-pilot-results-946.md](review-pilot-results-946.md) |

## Deterministic Checks

| Entry | Commit | Date | Corpus / Split | Model | Config | Metrics | Cadence | Report |
|---|---|---|---|---|---|---|---|---|
| `presentation-stability-1393` | `9119ee58` | `2026-12-23` | Synthetic presentation stability suite (#1393) (`synthetic`) | none (deterministic stages 1, 2, 3r, 4) | `stages`=1,2,3r,4; `llm`=disabled; `cyner`=disabled; `gliner`=disabled; `spacy`=disabled; `database`=none | `variants_conforming`=8; `variants_known_defect`=1; `variants_unexpected`=0; `negation_witness`=pass | `ci` | [presentation-stability.md](presentation-stability.md) |

## Limits and non-executed entries

- **`annoctr-test-mistral-5-nano`:** Clean-text benchmark only; does not measure IoCs, relationships, or PDF/OCR/table ingestion.
- **`annoctr-test-mistral-5-nano`:** One reading of the test split (ADR-0060): no spread between runs.
- **`annoctr-test-mistral-5-nano`:** CyNER was on; the shipped image has it off (ADR-0099).
- **`inhouse-mistral-5-nano`:** Small AI-assisted set (8 reports), arbitrated by one person.
- **`inhouse-mistral-5-nano`:** CyNER was on; the shipped image has it off (ADR-0099).
- **`annoctr-dev-mistral-5-nano`:** Dev split only (16 reports, 129 document-level parent techniques).
- **`annoctr-dev-mistral-5-nano`:** Does not measure IoCs, relationships, or PDF/OCR/table ingestion.
- **`inhouse-gold-v2-2026-12-13`:** Non-qualified reference re-measure: model qwen4-35b-a3b differs from the ADR-0100 qualified model Inferact/Qwen3.8-27B-NVFP4.
- **`inhouse-gold-v2-2026-12-13`:** Small AI-assisted pilot set (8 reports); delta against qualified-vllm-inhouse-2 mixes code and model changes and is not attributable.
- **`inhouse-gold-v2-2026-12-13`:** No enrichment relations are annotated in gold v2, so relations.with_enrichment equals relations.stated by construction.
- **`inhouse-gold-v2-2026-12-13`:** Run manifest records no commit; recorded commit is the evaluation worktree HEAD (base 739be178).
- **`annoctr-test-sel-dcd685e`:** Clean-text benchmark only; does not measure IoCs, relationships, or PDF/OCR/table ingestion.
- **`annoctr-test-sel-dcd685e`:** Run once per frozen configuration under ADR-0060; three reports were resumed after a temporary server outage.
- **`annoctr-test-sel-dcd685e`:** Quote presence does not prove semantic support for the claimed technique.
- **`annoctr-dev-sel-dcd685e`:** Dev split only (16 reports, 129 document-level parent techniques).
- **`annoctr-dev-sel-dcd685e`:** Does not measure IoCs, relationships, or PDF/OCR/table ingestion.
- **`annoctr-dev-sel-dcd685e`:** Timing on this re-run was not isolated due to shared CPU load.
- **`presentation-stability-1393`:** Synthetic texts only; does not measure real-document extraction or LLM variability.
- **`presentation-stability-1393`:** One known defect remains marked (#1392: defanged domain beside asp.net).
- **`presentation-stability-1393`:** Quote text formatting across line breaks is not compared.
- **`review-effort-human-pilot-946`:** One reviewer, who had settled the doubtful cases of the annotation.
- **`review-effort-human-pilot-946`:** No session without the review aids, so their effect is unknown.
- **`review-effort-human-pilot-946`:** The journal starts at the first decision: the times are a minimum.
- No non-executed entries recorded.

## Reproducible CLI commands

```bash
# Validate the default summary and ATT&CK script isolation
python3 scripts/publish_eval_summary.py --build-default --check-repo --validate

# Enforce freshness and tier completeness (exit 2 when stale or missing)
python3 scripts/publish_eval_summary.py --build-default --check-repo --validate --fail-on-stale --fail-on-missing

# Validate an externally supplied JSON artifact and render Markdown
python3 scripts/publish_eval_summary.py --input summary.json --check-repo --validate --out-md summary.md
```

Exit codes: `0` valid, `1` validation/policy/mock-LLM/leak/link/ATT&CK-script/I/O
error, `2` stale or missing badge when `--fail-on-stale` or `--fail-on-missing`
is set.
