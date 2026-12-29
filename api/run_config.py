"""Capture the execution configuration of a job so its bundle is reproducible
and auditable.

This module records the policy, environment flags, and model settings that
influenced a specific run. It NEVER captures secrets (API keys, tokens, etc.).
"""

import functools
import hashlib
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from api.logging_config import get_logger
from pipeline import attack_data
from pipeline.env_flags import env_bool

logger = get_logger(__name__)

# Allow-list, never a scan of os.environ: the process environment holds API
# keys (ANTHROPIC_API_KEY, MISTRAL_API_KEY) and this dict is persisted to the
# database and served over the API.  Adding a name here is a deliberate act.
_CAPTURED_ENV = (
    "TTP_EMBEDDING_MODEL", "TTP_TOP2_MARGIN", "TTP_MAX_CANDIDATES",
    "TTP_KEYWORD_GATE", "TTP_UNWRAP_LINES", "TTP_SEMANTIC_DOMAINS",
    "TTP_HIGH_THRESHOLD", "TTP_MEDIUM_THRESHOLD",
    "ENABLE_STIX_VERIFICATION", "ENABLE_TTP_VERIFICATION", "ENABLE_CONSENSUS",
    "CONSENSUS_PROVIDER", "LLM_PROVIDER", "LLM_PARALLELISM",
    "CYNER_ENABLED", "GLINER_MODEL", "SKIP_HEAVY_MODELS",
    "VLLM_ENABLE_THINKING", "REVIEW_CONTROL_SAMPLE_RATE", "PIPELINE_DISABLED_STAGES",
    "ENABLE_DOCUMENT_LEVEL_RELATIONS", "CVE_ENRICHMENT", "OCR_LANG",
    "LLM_TEMPERATURE", "LLM_SEED",
    "VLLM_TOP_P", "VLLM_TOP_K", "VLLM_THINKING_BUDGET_TOKENS",
    "TTP_MODE", "TTP_RETRIEVAL_CORPUS", "TTP_RETRIEVAL_METHOD", "TTP_CANDIDATES_PER_PASSAGE",
    "TTP_CANDIDATES_PER_CHUNK", "TTP_SELECT_MIN_QUOTE_WORDS", "TTP_SELECT_MAX_OUTPUT_TOKENS",
    "TTP_RETRIEVAL_EXCLUDE_CITED",
    "TTP_RETRIEVAL_KEYWORD_GATE", "TTP_SELECT_SKIPPED_CHUNKS",
    "TTP_ADVISORY_GATE",
    # Stage 3f select knobs (#935/#981).
    "TTP_PARENT_FALLBACK", "TTP_DEFINITION_CHARS", "TTP_HINT_CHARS",
    # The ATT&CK release the data files below are read from (ADR-0087).
    "ATTACK_RELEASE",
    # Stage 4: the marking and the author of the bundle.
    "STIX_TLP", "STIX_AUTHOR_NAME", "STIX_MENTIONS",
    # Stage 2 filters and switches.
    "GAZETTEER_POLICY", "BENIGN_IOC_FILTER", "GLINER_ENABLED", "GLINER_ENTITY_TYPES", "EXTRACT_HOST_ARTIFACTS",
    "GLINER_CHUNK_CHARS", "CYNER_CHUNK_CHARS", "NER_PRECISION_FILTERS", "SPACY_MAX_TEXT_CHARS",
    # Stage 3: prompt and response bounds, and the verification gates.
    "LLM_MAX_PROMPT_LENGTH", "LLM_DOC_MAX_PROMPT_LENGTH", "LLM_MAX_RESPONSE_LENGTH",
    "LLM_MAX_OUTPUT_TOKENS", "LLM_TIMEOUT", "LLM_JSON_SCHEMA",
    "STIX_VERIFY_MIN_RELS", "STIX_VERIFY_BATCH_SIZE", "STIX_VERIFY_HOLD_NON_STATEMENT", "TTP_VERIFY_MIN",
    "OBJECT_PROPERTIES",
    "STIX_VERIFY_CITE_FIRST", "STIX_VERIFY_BLIND", "STIX_VERIFY_MULTICLASS",
    "STIX_VERIFY_PARAGRAPH_FIRST", "CONSENSUS_DISAGREE_REVIEW",
    "COREF_RESOLUTION", "COREF_CHUNK_NOTES",
    # Two-pass relationship extraction (#964, ADR-0140): kept opt-in, off by
    # default after the published A/B measurement rejected it as a default.
    "TWO_PASS_RELATIONS", "TWO_PASS_PAIR_CAP", "TWO_PASS_GROUP_SIZE", "TWO_PASS_CONTEXT_CAP",
    # Vision provider (figures).
    "VISION_PROVIDER", "VISION_MODEL", "VISION_ASSUME_CAPABLE", "VISION_TIMEOUT_S",
    "FIGURES_MAX_READ",
    # The model each provider would use: names, never the keys or base URLs.
    "ANTHROPIC_MODEL", "GEMINI_MODEL", "MISTRAL_MODEL", "OLLAMA_MODEL",
    "LMSTUDIO_MODEL", "VLLM_MODEL",
)

# The data files whose content decides what a run emits: the ATT&CK, gazetteer
# and retrieval data of Stages 2b, 2c, 3c and 3f, the gazetteer's ordinary-word
# policy and context rules, the benign-indicator warning lists and the list of
# legitimate files and registry keys (ADR-0095).
_ROOT = Path(__file__).resolve().parent.parent
_DATA_DIR = _ROOT / "pipeline" / "data"
_DATA_FILES = (
    "mitre_index.json", "attack_relationships.json", "gazetteer.json",
    "mitre_embeddings.npy", "mitre_embeddings_meta.json",
    "attack_retrieval_corpus.json", "attack_retrieval_embeddings.npy",
    "warninglists.json", "legitimate_observables.json", "attack_revoked.json",
    "gazetteer_policy.json", "gazetteer_context_rules.json",
    "mitre_embeddings_manifest.json", "attack_manifest.json", "iana_tlds.json",
)

# Distributions whose version can change an extraction or a bundle.
_PACKAGES = (
    "stix2", "pydantic", "pdfplumber", "markitdown", "python-docx", "iocextract",
    "sentence-transformers", "transformers", "torch", "gliner",
    "anthropic", "openai", "google-re2",
    # Whether a cited rule leaves as an Indicator (ADR-0067/0070), and the
    # validation status.  parsuricata runs on `lark`, the module that is
    # actually imported: lark 1.x overwrites lark-parser's files and leaves its
    # metadata behind, so the two versions are read side by side.
    "yara-python", "pysigma", "parsuricata", "lark-parser", "lark", "stix2-validator",
    "spacy", "rapidfuzz",
)


@functools.lru_cache(maxsize=32)
def _sha256_of(path: str, mtime_ns: int, size: int) -> str:
    """Content hash, cached on (path, mtime, size): the embeddings file is
    megabytes and a worker records a manifest for every job."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _file_fingerprint(path: Path) -> str | None:
    try:
        st = path.stat()
        return _sha256_of(str(path), st.st_mtime_ns, st.st_size)[:16]
    except OSError:
        return None


def build_manifest() -> dict:
    """What a rerun needs to be the same run (ADR-0059): the exact LLM and NER
    models, a hash of the Stage 3 prompts, the content of the ATT&CK and
    gazetteer data, and the package versions.  git_rev pins the code; this
    pins what the code loaded."""
    from importlib import metadata

    def _version(dist: str) -> str | None:
        try:
            return metadata.version(dist)
        except metadata.PackageNotFoundError:
            return None

    llm: dict = {"model": None, "prompt_fingerprint": None, "sampling": None}
    try:
        from pipeline.stage3_llm import prompt_fingerprint, provider_label, sampling_options
        # #1436: an evaluation run keeps the manifest alone, so the vLLM options sent are named here too.
        sent = {field: o["value"] for field, o in _vllm_options().items() if o["state"] == "sent"}
        llm = {"model": provider_label(), "prompt_fingerprint": prompt_fingerprint(),
               "sampling": {**sampling_options(), **sent} or "provider default"}
    except Exception as exc:
        # The manifest says why it cannot pin the prompt, instead of a bare None.
        llm["error"] = f"{type(exc).__name__}: {exc}"

    models: dict[str, str | None] = {
        "embedding": os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2"),
        "cyner": None, "gliner": None,
    }
    # None: the module's dependencies are not installed, so the model never runs.
    try:
        from pipeline.stage2d_cyner import _MODEL_ID as _cyner_model
        models["cyner"] = _cyner_model
    except ImportError:
        pass
    try:
        from pipeline.stage2e_gliner import _GLINER_MODEL_ID as _gliner_model
        models["gliner"] = _gliner_model
    except ImportError:
        pass

    # `attack` is not wrapped: an unknown ATTACK_RELEASE must stop the caller
    # (the evaluation CLI refuses to start a run) instead of pinning another release.
    # The keys of `data` stay the bare names; the values are those of the files loaded.
    return {
        "llm": llm,
        "models": models,
        "attack": attack_data.describe(),
        "data": {name: _file_fingerprint(attack_data.resolve(_DATA_DIR / name)) for name in _DATA_FILES},
        "packages": {dist: _version(dist) for dist in _PACKAGES},
    }


def _resolve_git_rev() -> str | None:
    """Resolve the git revision for the run config.

    Prefers the local git repository; falls back to the CTIPARSOR_GIT_REV
    environment variable (set by the container build); returns None if neither
    is available.
    """
    try:
        project_root = Path(__file__).parent.parent
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 — git from PATH, fixed arguments
            capture_output=True,
            text=True,
            timeout=5,
            cwd=project_root,
        )
        if result.returncode == 0:
            rev = result.stdout.strip()
            if rev:
                return rev
    except (OSError, subprocess.SubprocessError):
        pass                      # no git binary, or it hung: the build stamp below

    # A container image carries no .git directory, so the build stamps the
    # revision into the environment instead (docker build --build-arg GIT_REV).
    # git wins when it is available: a developer checkout must never be
    # mislabelled by a stale variable.
    env_rev = os.getenv("CTIPARSOR_GIT_REV")
    if env_rev is not None:
        env_rev = env_rev.strip()
        if env_rev:
            return env_rev

    return None


# Who built a stored bundle: the run itself, or a finalize (manual or automatic).
BuildKind = Literal["run", "finalize", "quick"]


def utc_stamp() -> str:
    """The current UTC time, formatted as YYYY-MM-DDTHH:MM:SSZ."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def captured_env() -> dict[str, str]:
    """The allow-listed environment variables that are set, with their values.

    `VISION_PROVIDER` is the one exception: unset or empty it means `auto`
    (ADR-0094), which sends figures to the text's provider, so the record says
    `auto` instead of leaving the default to be inferred.  The same holds for
    the switches that are on by default (Stages 3d, 3f and 3doc): unset or
    blank, they are recorded as `true`; CYNER_ENABLED, off by default
    (ADR-0099), is recorded as `false`.  The Stage 3f select knobs
    (TTP_PARENT_FALLBACK, TTP_DEFINITION_CHARS, TTP_HINT_CHARS, #935/#981)
    are always recorded with their effective value.  `OCR_LANG` is always
    recorded, with the languages Stage 1 reads with
    (see `pipeline.stage1_ingestion.ocr_lang`), not the raw setting."""
    env = {}
    for var_name in _CAPTURED_ENV:
        val = os.getenv(var_name)
        if val is not None:
            env[var_name] = val
    if not env.get("VISION_PROVIDER", "").strip():
        env["VISION_PROVIDER"] = "auto"
    for var_name in ("ENABLE_STIX_VERIFICATION", "ENABLE_TTP_VERIFICATION",
                     "ENABLE_DOCUMENT_LEVEL_RELATIONS"):
        if not env.get(var_name, "").strip():
            env[var_name] = "true"
    if not env.get("CYNER_ENABLED", "").strip():
        env["CYNER_ENABLED"] = "false"
    env["EXTRACT_HOST_ARTIFACTS"] = "true" if env_bool("EXTRACT_HOST_ARTIFACTS") else "false"
    env["STIX_MENTIONS"] = "true" if env_bool("STIX_MENTIONS", default=True) else "false"
    # On by default (#955): constrain LLM answers to a JSON schema where the provider supports it.
    env["LLM_JSON_SCHEMA"] = "true" if env_bool("LLM_JSON_SCHEMA", default=True) else "false"
    # Off by default; when on, claims without a factual statement are held (#670).
    env["STIX_VERIFY_HOLD_NON_STATEMENT"] = "true" if env_bool("STIX_VERIFY_HOLD_NON_STATEMENT") else "false"
    # #975: the pass, and each property it writes (none by default until one is measured).
    from models.schemas import GOVERNED_PROPERTIES
    from pipeline.object_properties import properties_enabled, property_enabled
    env["OBJECT_PROPERTIES"] = "true" if properties_enabled() else "false"
    env.update({f"OBJECT_PROPERTY_{p.upper()}": "true" for p in sorted(GOVERNED_PROPERTIES) if property_enabled(p)})
    # The Stage 3f select knobs (#935/#981), recorded with their effective value
    # (false / 180 / 160 by default), so the record says which variant the run
    # used whether or not the variable was set.
    from pipeline.stage3f_ttp_select import definition_chars, hint_chars, parent_fallback
    env["TTP_PARENT_FALLBACK"] = "true" if parent_fallback() else "false"
    env["TTP_DEFINITION_CHARS"] = str(definition_chars())
    env["TTP_HINT_CHARS"] = str(hint_chars())
    # #962: the 3d form variants and the consensus policy, recorded with their
    # effective value (all off by default; batch size stays 40, justified by
    # the published measurement in docs/eval/verify3d-forms-2026-12-18.md).
    env["STIX_VERIFY_CITE_FIRST"] = "true" if env_bool("STIX_VERIFY_CITE_FIRST") else "false"
    env["STIX_VERIFY_BLIND"] = "true" if env_bool("STIX_VERIFY_BLIND") else "false"
    env["STIX_VERIFY_MULTICLASS"] = "true" if env_bool("STIX_VERIFY_MULTICLASS") else "false"
    env["STIX_VERIFY_PARAGRAPH_FIRST"] = "true" if env_bool("STIX_VERIFY_PARAGRAPH_FIRST") else "false"
    env["CONSENSUS_DISAGREE_REVIEW"] = "true" if env_bool("CONSENSUS_DISAGREE_REVIEW") else "false"
    # Coreference resolution (#951): off by default, recorded with its effective value.
    from pipeline import coref as _coref
    env["COREF_RESOLUTION"] = _coref.coref_setting()
    env["COREF_CHUNK_NOTES"] = "true" if _coref.chunk_notes_enabled() else "false"
    # Two-pass relationship extraction (#964, ADR-0140), recorded with the
    # effective values (off / 24 / 8 / 1500 by default).
    from pipeline.env_flags import env_int as _env_int
    from pipeline.stage3_llm import two_pass_relations_enabled
    env["TWO_PASS_RELATIONS"] = "true" if two_pass_relations_enabled() else "false"
    env["TWO_PASS_PAIR_CAP"] = str(_env_int("TWO_PASS_PAIR_CAP", default=24))
    env["TWO_PASS_GROUP_SIZE"] = str(_env_int("TWO_PASS_GROUP_SIZE", default=8))
    env["TWO_PASS_CONTEXT_CAP"] = str(_env_int("TWO_PASS_CONTEXT_CAP", default=1500))
    # The OCR languages Stage 1 reads with: the setting after the fallback to
    # the installed Tesseract data, or the default when it is unset.  With
    # OCR_LANG=auto the record says "auto"; the languages each page was read
    # with are in the stage 1 details of the run.
    from pipeline.stage1_ingestion import ocr_lang
    env["OCR_LANG"] = ocr_lang()
    return env


def build_record(policy: dict | None, *, kind: BuildKind, baseline_sha256: str | None = None,
                 export_mode: str | None = None) -> dict:
    """What built a stored bundle outside a run (ADR-0086): a finalize (`kind`
    "finalize") or the auto-finalize ("quick") rebuilds Stages 4+5 with the
    code, data, policy and environment of the process that serves it, not
    those the run captured.  `jobs.bundle_build_json`.

    No entity overrides here: Stages 4/5 never read them — they act in
    Stages 2-3, and a finalize reads rows the run already filtered.

    `baseline_sha256` names the baseline the bundle was merged with (ADR-0090);
    the key is absent for a bundle built without one (a full job).
    `export_mode` is the export mode the bundle was built in (ADR-0111); the
    key is absent for a bundle built before ADR-0111.
    """
    # #1450: a rebuild asks the provider and model its analysis was submitted with, over this process's own; the
    # figures' provider and model likewise (#1452).
    from api.llm_choice import Choice, as_values, as_vision_values
    from pipeline.stage3_llm import chosen_text
    from pipeline.vlm import chosen_vision
    chosen = chosen_text()
    figures = chosen_vision()
    record: dict = {
        "kind": kind,
        "built_at": utc_stamp(),
        "git_rev": _resolve_git_rev(),
        "policy": policy,
        "env": {**captured_env(), **(as_values(Choice(*chosen)) if chosen else {}),
                **(as_vision_values(figures) if figures else {})},
        "manifest": build_manifest(),
    }
    if baseline_sha256 is not None:
        record["baseline_sha256"] = baseline_sha256
    if export_mode is not None:
        record["export_mode"] = export_mode
    # #1447: the revision of the administrable settings this process applied; the key is absent without one.
    from api.admin_settings import applied_revision
    if applied_revision() is not None:
        record["settings_revision"] = applied_revision()
    return record


def run_build_record(run_config: dict | None, *, baseline_sha256: str | None = None,
                     export_mode: str | None = None) -> dict:
    """The build record of a run's own bundle: Stage 4 ran in the run's
    subprocess, with the code and data its run config captured at the start.
    None values when the run config could not be built.  `baseline_sha256` as
    for `build_record`.  `export_mode` (ADR-0111) names the export mode the run's
    bundle was built in; the key is absent when not given."""
    rc = run_config or {}
    record = {
        "kind": "run",
        "built_at": utc_stamp(),
        "git_rev": rc.get("git_rev"),
        "policy": rc.get("policy"),
        "env": rc.get("env"),
        "manifest": rc.get("manifest"),
    }
    if baseline_sha256 is not None:
        record["baseline_sha256"] = baseline_sha256
    if export_mode is not None:
        record["export_mode"] = export_mode
    return record


def _rules_indexed() -> dict[str, int] | None:
    """How many rules the store holds for each corpus; None when the store cannot be read."""
    try:
        from api.db import get_rule_conn
        from pipeline.detection.store import corpus_counts
        counts: dict[str, int] = {}
        with get_rule_conn() as conn:
            for row in corpus_counts(conn):      # one row per corpus and licence
                counts[row["corpus"]] = counts.get(row["corpus"], 0) + row["rules"]
        return counts
    except Exception as exc:
        logger.warning(f"[run config] the rule store could not be read: {type(exc).__name__}")
        return None


def data_versions() -> dict:
    """Which ATT&CK release and which detection corpora this analysis had (#1467).

    Read from the local files and the rule store, never from the network.  A corpus gives the
    revision of its files on disk and the number of its rules in the store: the store keeps no
    revision, so files synced since the last build are ahead of it.  What cannot be read is
    `"unknown"`.  Private corpora are counted, not named."""
    try:
        from pipeline.detection.provenance import build_analysis_provenance_link
        found = build_analysis_provenance_link(_ROOT)
    except Exception as exc:
        # The record says why it has no version, as `manifest.llm` does.
        return {"status": "unknown", "error": type(exc).__name__}
    indexed = _rules_indexed()
    for corpus in found["corpora"]:
        corpus["revision_or_hash"] = corpus["revision_or_hash"] or "unknown"
        corpus["rules_indexed"] = "unknown" if indexed is None else indexed.get(corpus["name"], 0)
    return {"status": "recorded", **{k: "unknown" if v is None else v for k, v in found.items()}}


def _vllm_options() -> dict:
    """The state of each vLLM text option that is set (#1436): `sent`, or `not_sent` with why.  `sent` is
    about the calls the run makes: a run that calls no model still says `sent`.  Read against LLM_MAX_OUTPUT_TOKENS:
    a call with a lower ceiling may not send the thinking budget."""
    from pipeline.stage3_llm import _MAX_OUTPUT_TOKENS, text_provider
    from pipeline.stage3e_consensus import consensus_enabled, consensus_provider
    from pipeline.vllm_options import vllm_text_options

    options = vllm_text_options(_MAX_OUTPUT_TOKENS)
    if options and text_provider() != "vllm" and not (consensus_enabled() and consensus_provider() == "vllm"):
        return {field: {"value": o["value"], "state": "not_sent", "reason": "no text call goes to vllm"}
                for field, o in options.items()}
    return options


def build_run_config(policy: dict | None = None) -> dict:
    """Build a JSON-serializable dict capturing the run configuration.

    Args:
        policy: The relationship policy dict used for the run.

    Returns:
        A dict with keys: recorded_at, git_rev, policy, embedding_model,
        ttp_thresholds, ner_thresholds, entity_overrides, stages, env,
        manifest, data_versions, and vllm_options when one is set.  The worker adds
        stage_report once the run is over.
    """
    # recorded_at
    recorded_at = utc_stamp()

    # git_rev
    git_rev = _resolve_git_rev()

    # embedding_model: the one requested.  The one loaded is only known once
    # Stage 2c has run: it is in stage_report, on the 2c entry ("embedding").
    embedding_model = os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2")

    # ttp_thresholds
    try:
        from pipeline.stage2c_ttp_semantic import _thresholds
        high, medium = _thresholds()
        ttp_thresholds: dict[str, float | str | None] = {"high": high, "medium": medium}
    except Exception as exc:
        # The record says why it has no threshold, as `manifest.llm` does.
        ttp_thresholds = {"high": None, "medium": None, "error": f"{type(exc).__name__}: {exc}"}

    # ner_thresholds (ADR-0051) — the per-type cutoffs Stage 2d/2e applied, so
    # a bundle built under a calibrated cutoff stays explainable after the next
    # recalibration moves it.  The stage default plus whatever rows overrode it.
    ner_thresholds: dict | None
    try:
        from pipeline.calibration import stage_default
        from pipeline.thresholds import calibration_enabled, overrides_for
        ner_thresholds = {
            "calibration_enabled": calibration_enabled(),
            **{
                source: {"default": stage_default(source), "overrides": overrides_for(source)}
                for source in ("cyner", "gliner")
            },
        }
    except Exception as exc:
        ner_thresholds = {"error": f"{type(exc).__name__}: {exc}"}

    # entity_overrides (ADR-0052) — how many analyst-grown deny / promote rows
    # were active for this run, and a hash of their content.  The rows
    # themselves are in the store and change afterwards; the counts say whether
    # any applied at all, the fingerprint whether the same ones did.
    entity_overrides: dict | None
    try:
        from pipeline.overrides import denied_keys, overrides_enabled, overrides_fingerprint, promoted_entries
        entity_overrides = {
            "enabled": overrides_enabled(),
            "deny": len(denied_keys()),
            "promote": len(promoted_entries()),
            "fingerprint": overrides_fingerprint(),
        }
    except Exception as exc:
        entity_overrides = {"error": f"{type(exc).__name__}: {exc}"}

    # stages
    #
    # Ask each stage its OWN availability predicate — the same call the worker
    # makes — instead of guessing from environment variables.  The env-var guess
    # was wrong in both directions on the stored jobs: it recorded
    # `semantic: True` when Stage 2c never ran (SKIP_HEAVY_MODELS aside,
    # semantic_available() also requires the embedding cache and a matching
    # manifest), and `llm: False` when the LLM did run, because LLM_PROVIDER
    # defaults to "anthropic" when unset.  A run config that misattributes the
    # bundle defeats the point of recording one at all (ADR-0024 Phase B).
    _skip_heavy = env_bool("SKIP_HEAVY_MODELS")

    def _ask(module: str, predicate: str) -> bool | None:
        """Call a stage's availability predicate; None if it cannot be asked."""
        try:
            mod = __import__(module, fromlist=[predicate])
            return bool(getattr(mod, predicate)())
        except Exception as exc:
            logger.warning(f"[run config] {module}.{predicate}() could not be asked, "
                           f"recorded as unknown: {type(exc).__name__}: {exc}")
            return None

    stages = {
        "gazetteer": True,
        "semantic": _ask("pipeline.stage2c_ttp_semantic", "semantic_available"),
        "cyner": _ask("pipeline.stage2d_cyner", "cyner_available"),
        "gliner": _ask("pipeline.stage2e_gliner", "gliner_available"),
        "llm": _ask("pipeline.stage3_llm", "_provider_ready"),
        # Same reasoning as the four predicates above: `_flag` answered from the
        # environment with a *third* vocabulary, so `ENABLE_CONSENSUS=1` was
        # recorded as consensus-on while stage 3e (which demanded the literal
        # "true") had it off, and `_flag` could not see that consensus also
        # needs CONSENSUS_PROVIDER != LLM_PROVIDER.
        "stix_verification": _ask("pipeline.stage3d_verify", "verify_enabled"),
        "ttp_verification": _ask("pipeline.stage3f_ttp_verify", "verify_enabled"),
        "consensus": _ask("pipeline.stage3e_consensus", "consensus_enabled"),
        # Kept alongside so a run can still be read as "heavy models were off"
        # rather than "the cache was missing" — the predicates conflate them.
        "skip_heavy_models": _skip_heavy,
    }

    run_config: dict = {
        "recorded_at": recorded_at,
        "git_rev": git_rev,
        "policy": policy,
        "embedding_model": embedding_model,
        "ttp_thresholds": ttp_thresholds,
        "ner_thresholds": ner_thresholds,
        "entity_overrides": entity_overrides,
        "stages": stages,
        "env": captured_env(),
        "manifest": build_manifest(),
        "data_versions": data_versions(),
    }
    # #1436: absent when no option is set.
    vllm_options = _vllm_options()
    if vllm_options:
        run_config["vllm_options"] = vllm_options
    # #1447: the revision of the administrable settings this run applied; the key is absent without one.
    from api.admin_settings import applied_revision
    if applied_revision() is not None:
        run_config["settings_revision"] = applied_revision()
    return run_config
