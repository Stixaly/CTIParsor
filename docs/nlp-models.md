# NLP model provenance and monitoring

CTIParsor downloads optional and default NLP models from upstream registries rather
than committing model weights to Git. This document describes how those models are
inventoried, verified offline, monitored for upstream changes, rebuilt, and rolled
back (#1466).

## Authoritative manifest

[requirements/nlp-models.toml](../requirements/nlp-models.toml) lists every NLP
model referenced by CTIParsor:

| Model ID | Provider / source | Env var | Default | Usage |
| --- | --- | --- | --- | --- |
| `all-MiniLM-L6-v2` | Hugging Face (`sentence-transformers/all-MiniLM-L6-v2`) | `TTP_EMBEDDING_MODEL` | yes | Stage 2c semantic TTP detection and ATT&CK retrieval index construction |
| `deberta-v3-large` | Hugging Face (`microsoft/deberta-v3-large`) | — | yes | Tokenizer and configuration of `gliner_large-v2.1`; its weights are not downloaded |
| `gliner_large-v2.1` | Hugging Face (`urchade/gliner_large-v2.1`) | `GLINER_MODEL` | yes | Stage 2e GLiNER named-entity recognition |
| `CyNER-2.0-DeBERTa-v3-base` | Hugging Face (`PranavaKailash/CyNER-2.0-DeBERTa-v3-base`) | `CYNER_MODEL` | no | Stage 2d optional CyNER NER (`CYNER_ENABLED=true`) |
| `en_core_web_lg` | spaCy (`explosion/spacy-models`, `en-core-web-lg`) | — | no | Stage 2 optional spaCy NER (not baked into default Docker image, #1377) |
| `en_core_web_sm` | spaCy (`explosion/spacy-models`, `en-core-web-sm`) | — | no | Stage 2 fallback optional spaCy NER (not baked into default Docker image, #1377) |

The license entries for the Hugging Face models are grounded in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) (`cardData.license` read on
2026-11-01). Note that some upstream training datasets still have unverified
licenses, as recorded in `license_notes`. The two optional spaCy models are not
installed by the Docker image or bootstrap; operators should verify the upstream
release license before installing them.

## Pinned revisions and digests

The manifest gives, for each Hugging Face model, the commit (`approved_revision`) and
the SHA-256 of every file CTIParsor loads (`expected_sha256`). They were read on
2026-12-30 in the cache the measurements ran on, and were still the current revisions
of the Hub that day.

[pipeline/model_pins.py](../pipeline/model_pins.py) downloads those files alone, at that
commit, and checks them before the model is loaded: at the bootstrap, in stages 2d and
2e when the model is missing, and when the committed indexes are rebuilt. A file that
differs is deleted and downloaded once more; if it still differs, the model is not
loaded. A complete cache is read without a request. Stages 2d and 2e load a model that is
in the cache without checking it again: the bootstrap is what checks an existing cache.

Not checked:

- a model named by `TTP_EMBEDDING_MODEL`, `GLINER_MODEL` or `CYNER_MODEL` that the
  manifest does not list (a warning says so);
- the embedding model when stage 2c downloads it itself, because the bootstrap did not run;
- the two spaCy models, which no installation step downloads. Their revision and digests
  are empty, and `inventory` reports it in `metadata_warnings`.

To lock a model once verified in a trusted cache:

1. For Hugging Face models, record the immutable 40-hex snapshot commit directory
   name in `approved_revision`.
2. Compute SHA-256 checksums for every weight and configuration file in that
   snapshot (`sha256sum <file>`) and add them under `[models.expected_sha256]`.
3. For spaCy models, record the exact release version (for example `3.8.0`) in
   `approved_revision` and add the verified archive/file SHA-256 entries.
4. Run `verify-cache --require-all` against the verified cache to confirm zero
   drift.

## Commands

[scripts/check_nlp_models.py](../scripts/check_nlp_models.py) uses only the Python
3.12+ standard library and provides three subcommands:

```bash
# Offline inventory + cross-check against docker/warm_models.py defaults
python scripts/check_nlp_models.py inventory --offline --markdown

# 100% offline cache verification (supports HF hub snapshots and flat layouts)
python scripts/check_nlp_models.py verify-cache --cache-dir "$HF_HOME"
python scripts/check_nlp_models.py verify-cache --cache-dir "$HF_HOME" --require-all

# Read-only upstream metadata check (no weight downloads, no manifest mutation)
python scripts/check_nlp_models.py check-updates --markdown
python scripts/check_nlp_models.py check-updates --fail-on-error --markdown
```

### Offline guarantees

- `inventory` and `verify-cache` never open network sockets.
- `check-updates` refuses all network calls and reports `skipped_offline` when
  `--offline` is passed or when `HF_HUB_OFFLINE`, `TRANSFORMERS_OFFLINE`, or
  `CTIPARSOR_OFFLINE` is truthy (`1`, `true`, `yes`, `on`).
- `check-updates` fetches only lightweight JSON metadata (`huggingface.co/api/models/<repo>`
  and GitHub releases for `explosion/spacy-models`). It never downloads model
  weights, never modifies the manifest, and never changes active model configuration.
- When an upstream endpoint fails, `check-updates` records `source_unavailable`
  and never treats the error as up to date. Pass `--fail-on-error` to exit with
  status `1` on source failures.

### Offline cache verification statuses

`verify-cache` reports one status per model:

- `verified` — revision matches `approved_revision` and every SHA-256 digest in
  `expected_sha256` matches.
- `hash_drift` — a required file is missing or its SHA-256 digest differs (exit `1`).
- `revision_mismatch` — the cached snapshot revision or spaCy version differs from
  `approved_revision` (exit `1`).
- `missing_cache` — no cache directory was found (exit `0` by default, exit `1`
  with `--require-all`).
- `unpinned_metadata` — cached files exist, but `approved_revision` or
  `expected_sha256` is not yet locked in the manifest.

## Periodic CI monitoring

[.github/workflows/nlp-models-check.yml](../.github/workflows/nlp-models-check.yml)
runs weekly (`cron: "19 6 * * 1"`), on pushes/PRs touching the manifest, checker,
[docker/warm_models.py](../docker/warm_models.py), or the workflow itself, and on
manual `workflow_dispatch`:

- Every run executes `inventory --offline` to validate the manifest and catch any
  drift against [docker/warm_models.py](../docker/warm_models.py).
- Scheduled runs and manual dispatches with `mode=check-updates` also run the
  read-only `check-updates` step and append the report to the GitHub step summary.
- The workflow holds only `contents: read` permissions and never modifies the
  repository or opens automated upgrades.

## Indexes requiring rebuild

Changing `all-MiniLM-L6-v2` (`TTP_EMBEDDING_MODEL`) invalidates the committed
embedding caches across both ATT&CK tracks:

- `pipeline/data/mitre_embeddings.npy`
- `pipeline/data/mitre_embeddings_meta.json`
- `pipeline/data/attack_retrieval_embeddings.npy`
- `pipeline/data/attack/20.0/mitre_embeddings.npy`
- `pipeline/data/attack/20.0/mitre_embeddings_meta.json`
- `pipeline/data/attack/20.0/attack_retrieval_embeddings.npy`

Rebuild with:

```bash
python scripts/build_indexes.py --only embeddings && python scripts/build_indexes.py --only retrieval
```

The other models (`gliner_large-v2.1`, `deberta-v3-large`, `CyNER-2.0-DeBERTa-v3-base`,
`en_core_web_lg`, `en_core_web_sm`) do not require rebuilding committed indexes.

## Evaluation gate and rollback

Before adopting any model revision update, replacement model, or license change,
run the evaluation gate required by
[ADR-0060](adr/0060-evaluation-protocol.md) and #1377 and review any license
change against [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

To roll back to a previously qualified revision:

1. Restore the prior `approved_revision` and `expected_sha256` entries in
   [requirements/nlp-models.toml](../requirements/nlp-models.toml).
2. Restore the corresponding `HF_HOME` snapshot (or reinstall the previously
   approved spaCy model version) and revert any `TTP_EMBEDDING_MODEL`,
   `GLINER_MODEL`, or `CYNER_MODEL` override.
3. For `all-MiniLM-L6-v2`, restore the matching `mitre_embeddings*` and
   `attack_retrieval_embeddings.npy` files from Git for both ATT&CK tracks.
4. Confirm with `python scripts/check_nlp_models.py verify-cache --cache-dir "$HF_HOME"`.
