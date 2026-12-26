# Shipped-Config Measurement Manifest and Drift Checker (#1377)

`evaluation/shipped_config_manifest.py` and `scripts/check_shipped_eval_config.py`
define the canonical shipped-config measurement manifest, drift checker,
provenance/qualification guard, and deterministic reference manifest ID contract
under [ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0098](../adr/0098-stage-2e-asks-its-model.md),
[ADR-0099](../adr/0099-cyner-off-by-default.md),
[ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md), and
[ADR-0121](../adr/0121-entity-type-verification-is-off-by-default.md). See also
[qualified-summary.md](qualified-summary.md), [README.md](README.md), and
[ner-swap-2026-11.md](ner-swap-2026-11.md).

> **Important:** All bundled outputs use synthetic offline fixtures
> (`source="synthetic_offline_fixture"`, `real_llm_executed=False`). No live
> Docker image build or real LLM execution was performed for this change.
> Synthetic runs validate manifest schema, drift detection, and isolation guards
> — never real-world extraction quality.

## Canonical shipped default profile

`SHIPPED_DEFAULT_PROFILE` (`ctiparsor-shipped-default/1`) records the
effective shipped defaults checked by `check_config_drift()`:

| Setting / Stage | Shipped Default | Expected Status | Reference |
|---|---|---|---|
| Stage 2 (`spaCy`) | model absent from default Docker image | `model_unavailable` | `Dockerfile` (`spacy` package only, no downloaded model) |
| Stage 2d (`CyNER`) | `CYNER_ENABLED=false` | `disabled_by_config` | [ADR-0099](../adr/0099-cyner-off-by-default.md) |
| Stage 2e (`GLiNER`) | `GLINER_ENABLED=true`, `GLINER_ENTITY_TYPES=identity,infrastructure,location` | `enabled` | [ADR-0098](../adr/0098-stage-2e-asks-its-model.md), `#977` |
| Stage 3t (entity type verification) | `ENABLE_ENTITY_TYPE_VERIFICATION=false` | `disabled_by_config` | [ADR-0121](../adr/0121-entity-type-verification-is-off-by-default.md) |
| Stage 1f (vision / figure reading) | `VISION_PROVIDER=auto` | `enabled` | `.env.example`, [ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md) |
| Stage 2f (CVE enrichment / cache) | `CVE_ENRICHMENT=false`, `cve_cache_state="disabled_by_config"` | `disabled_by_config` | `.env.example` |
| Stage 3doc (document-level relations) | `ENABLE_DOCUMENT_LEVEL_RELATIONS=true` | `ran` (enabled) | `.env.example`, `#1403` |
| Qualified LLM profile | `vllm` serving `Inferact/Qwen3.8-27B-NVFP4` (`NVFP4`) | — | [ADR-0100](../adr/0100-a-local-vllm-is-the-1-0-llm-configuration.md) |

`.env.example` retains `LLM_PROVIDER=anthropic` (ADR-0100 decision 4) while
qualified measurements use the local vLLM configuration above.

Each manifest also records:

- `image_digest` (container digest when applicable)
- `model` (`provider`, `model_id`, `revision`, `quantization`)
- `hashes` (`scorer_hash`, `annotation_guide_hash`, `input_hash`, `output_hash`)
- `restored_chunks_count`
- `usage_call_counts` (`#1410` semantics: explicit integer `0` is a valid
  measured zero; `null` means unavailable)
- `stage3doc_status` and `stage3doc_detail` (`#1403`)

## Execution status semantics (`disabled` vs `unavailable` vs `skipped`)

Every stage entry carries one of four explicit statuses:

| Status | Meaning | Valid Ablation State? |
|---|---|---|
| `enabled` | Stage was configured on and ran. | yes |
| `disabled_by_config` | Stage was intentionally turned off by configuration (e.g. `CYNER_ENABLED=false`). | yes |
| `model_unavailable` | Stage could not load its model weights (e.g. spaCy model absent from default Docker image). | no |
| `skipped` | Stage was bypassed at runtime without an explicit config disable. | **no** |

`check_config_drift()` emits an `error` finding for every `skipped` stage and
lists it in `skipped_stages_not_valid_ablations`. `compare_manifests()` marks
any comparison containing a `skipped` stage as `isolated_comparison=False`
(`comparison_kind="confounded_comparison"`).

## Provenance and qualified-summary exclusion policy

Runs distinguish three provenance kinds:

- **`release_build`** — build-time release artifact metadata; requires a
  non-empty `image_digest` and is excluded from executed qualified results.
- **`executed_image`** — run executed inside the pinned Docker image; requires
  a non-empty `image_digest`.
- **`dev_run`** — run executed from a source checkout; emits a `warning` when
  `image_digest` is empty because it cannot alone certify shipped Docker image
  parity.

Following [qualified-summary.md](qualified-summary.md), any run with
`real_llm_executed=False` or a model/provider identifier containing `mock`,
`fake`, `stub`, or `simulated` (whole-word, case-insensitive) is marked
`qualified_eligible=False` with explicit `qualification_exclusion_reasons`.

## Reference manifest ID contract

`compute_reference_manifest_id()` produces a deterministic SHA-256 prefix
(`manifest-<16 hex chars>`) over canonical JSON covering schema version,
`run_id`, `commit`, `provenance_kind`, `real_llm_executed`, `image_digest`,
`model`, `effective_flags`, `cve_cache_state`, `stage3doc_status`,
`restored_chunks_count`, `usage_call_counts`, `annotations_version`, `hashes`,
and sorted `stage_states`.

Downstream harnesses consume this ID to pin comparisons and replays to an exact
manifest:

- `#1365` — recall regression diagnostics for tools and IoCs
  ([recall-regression-1365.md](recall-regression-1365.md))
- `#1366` — campaign F1 funnel diagnostics
  ([campaign-f1-diagnostics-1366.md](campaign-f1-diagnostics-1366.md))
- `#1424` — stage ablation matrix harness
  ([stage-ablation-1424.md](stage-ablation-1424.md))
- `#1435` — LLM inference comparison harness
  ([llm-inference-comparison.md](llm-inference-comparison.md))

## Downstream handoff and evidence scope

The checker explicitly tracks which related diagnostic PRs validated only on
synthetic offline fixtures:

| PR | Issue | Harness | Evidence Scope | Real LLM | Pending Real-Data Action |
|---|---|---|---|---|---|
| `#1707` | `#1365` | Recall regression diagnostics | `synthetic_offline_fixture_only` | `false` | Replay archived `#1377` pairs using `reference_manifest_id`. |
| `#1708` | `#971` | Chunk signal filter harness | `synthetic_offline_fixture_only` | `false` | Replay AnnoCTR dev and archived internal chunk exports. |
| `#1710` | `#1366` | Campaign F1 funnel diagnostics | `synthetic_offline_fixture_only` | `false` | Replay archived `#1377` campaign traces and verify live parity. |

## Synthetic offline fixture summary

`build_synthetic_shipped_config_fixtures()` produces two offline manifests on
the same synthetic corpus (`synth-doc-alpha`, `synth-doc-beta`), same model, and
same annotations (`real_llm_executed=False`):

1. **`synth-shipped-default-1377`** — `executed_image` provenance matching
   `SHIPPED_DEFAULT_PROFILE` (`0` drift errors, `0` warnings; excluded from
   qualified release results because `real_llm_executed=False`).
2. **`synth-cyner-spacy-drift-1377`** — `dev_run` provenance enabling both
   Stage 2d (`CYNER_ENABLED=true`) and a local spaCy model, reproducing the
   1.1.0 CyNER+spaCy drift pattern (`2` drift errors + `1` missing
   `image_digest` warning).

Because the model and annotations match and no stage is skipped,
`compare_manifests()` classifies the pair as `isolated_ablation` over
`stage2_spacy_model_present`, `stage2_spacy_status`, `stage2d_cyner_enabled`,
and `stage2d_cyner_status`.

## CLI usage

```bash
# Show help
python scripts/check_shipped_eval_config.py --help

# Run on bundled synthetic fixtures (Markdown to stdout, exit 0)
python scripts/check_shipped_eval_config.py

# Emit JSON and write both artifacts
python scripts/check_shipped_eval_config.py --json --out-json /tmp/manifest.json --out-md /tmp/manifest.md

# Enforce zero drift (exits 2 when drift is detected)
python scripts/check_shipped_eval_config.py --strict-drift

# Validate an externally exported manifest or manifest bundle JSON
python scripts/check_shipped_eval_config.py --input path/to/manifest.json --strict-drift --json
```

Exit codes: `0` valid (and no drift when `--strict-drift` is set), `1` input /
JSON / schema / I/O error, `2` drift detected under `--strict-drift`.

## Limitations

- `real_llm_executed=False` for all bundled synthetic fixtures; a real Docker
  image build and live LLM measurement run remain pending.
- No production code (`pipeline/`, `api/`, `frontend/`) or default setting was
  changed by `#1377`.
- ADR-0060 remains enforced: this tooling detects drift and records provenance;
  it does not tune thresholds, prompts, or pipeline defaults.
