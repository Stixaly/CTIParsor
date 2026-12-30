"""The live side of the inference comparison (#1435): Stage 3 against a local server.

`LocalStage3` is a `provider_fn` for `evaluation.llm_inference_bench.run_comparison`.  One call
is the extraction of one document by Stage 3's own code (`stage3_llm.enrich_chunk`): its chunks,
its prompt, its answer schema and its parser.  Every earlier stage is left out, so the prompt does
not list what they detect; so are the verifications (3d) and the technique selection (3f).  What it
scores is therefore the extraction step alone, not the final bundle.

Local providers only.  The process it runs in is dedicated to the comparison: it sets the
provider's environment variables and the output ceiling of `pipeline.stage3_llm`.
"""
from __future__ import annotations

import json
import os
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from dataclasses import replace
from pathlib import Path
from typing import Any

from evaluation.llm_inference_bench import (
    LOCAL_PROVIDERS,
    BenchError,
    CorpusDoc,
    MatrixSpec,
    MatrixValidationError,
    ProviderResponse,
    check_tlp_egress,
)
from pipeline.env_flags import env_bool, env_bounded_int

_BASE_URL_VAR = {"vllm": "VLLM_BASE_URL", "ollama": "OLLAMA_BASE_URL", "lmstudio": "LMSTUDIO_BASE_URL"}
#: The gold layers this step can be scored on.
LAYERS = ("malware", "threat_actors", "tools", "ttps", "relationships")
_MODELS_TIMEOUT = 60
#: What each parameter may be.  Out of these, Stage 3 would replace the value (a temperature
#: above 2) or cut the prompt or the answer by characters, with the asked value in the report.
_RANGES = {"temperature": (0, 2), "seed": (0, 2**31 - 1), "concurrency": (1, 32),
           "max_output_tokens": (16, 12_000), "max_chars": (200, 12_000),
           "top_p": (0.01, 1), "top_k": (1, 1_000_000), "thinking_token_budget": (0, 1_000_000)}
#: The parameters only vLLM is sent, with their variable (#1436).
_VLLM_ONLY = {"top_p": "VLLM_TOP_P", "top_k": "VLLM_TOP_K", "thinking_token_budget": "VLLM_THINKING_BUDGET_TOKENS"}
#: The settings that change the request and that no parameter sets, with their default.
_AMBIENT = {"LLM_JSON_SCHEMA": "true", "VLLM_ENABLE_THINKING": "false", "COREF_RESOLUTION": "off",
            "LLM_TIMEOUT": "120", "LLM_MAX_PROMPT_LENGTH": "32000"}


def with_texts(docs: Sequence[CorpusDoc], base: Path) -> list[CorpusDoc]:
    """`docs` with their text: the inline `text`, else the file `input_ref` names under `base`."""
    out = []
    root = base.resolve()
    for doc in docs:
        text = doc.text
        if text is None and doc.input_ref:
            path = (root / doc.input_ref).resolve()
            if not path.is_relative_to(root):
                raise MatrixValidationError(f"Document {doc.doc_id!r}: input_ref leaves the corpus directory.")
            text = path.read_text(encoding="utf-8")
        if not (text or "").strip():
            raise MatrixValidationError(f"Document {doc.doc_id!r}: no text and no readable input_ref.")
        unknown = sorted(set(doc.gold_layers) - set(LAYERS))
        if unknown:
            raise MatrixValidationError(
                f"Document {doc.doc_id!r}: layers {unknown} cannot be scored on the extraction step "
                f"(expected some of {list(LAYERS)}).")
        out.append(replace(doc, text=text))
    return out


def check_params(params: Mapping[str, Any], label: str) -> None:
    """Refuse a value that Stage 3 would not send as it is written."""
    for name, value in params.items():
        low, high = _RANGES[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
            raise MatrixValidationError(f"{label}: {name} must be between {low} and {high}, not {value!r}")
        if name not in ("temperature", "top_p") and not isinstance(value, int):
            raise MatrixValidationError(f"{label}: {name} must be a whole number, not {value!r}")


def check_vllm_params(params: Mapping[str, Any], provider: str, label: str) -> None:
    """Refuse an option that Stage 3 would leave out of the request (#1436).  `params`: baseline and variant."""
    named = sorted(set(params) & set(_VLLM_ONLY))
    if named and provider != "vllm":
        raise MatrixValidationError(f"{label}: {named} are sent to vllm only, not to {provider!r}")
    if "thinking_token_budget" not in params:
        return
    if not env_bool("VLLM_ENABLE_THINKING"):
        raise MatrixValidationError(f"{label}: thinking_token_budget needs VLLM_ENABLE_THINKING=true")
    ceiling = params.get("max_output_tokens") or env_bounded_int("LLM_MAX_OUTPUT_TOKENS", default=8192)
    if params["thinking_token_budget"] >= ceiling:
        raise MatrixValidationError(f"{label}: thinking_token_budget must be below the output ceiling of {ceiling}")


def served_model(endpoint: str, model: str) -> str:
    """What the server says of `model`: its engine as `/v1/models` names it.  Refuses a model it does not serve."""
    import httpx

    try:
        answer = httpx.get(f"{endpoint.rstrip('/')}/v1/models", timeout=_MODELS_TIMEOUT, follow_redirects=False)
        answer.raise_for_status()            # a redirection is refused too
        listed = json.loads(answer.content).get("data") or []
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        # The type alone: the message carries the URL, which may hold credentials.
        raise BenchError(f"the server's /v1/models cannot be read: {type(exc).__name__}") from exc
    for entry in listed:
        if isinstance(entry, Mapping) and entry.get("id") == model:
            return f"{entry.get('owned_by') or 'unnamed engine'} (as /v1/models reports)"
    raise BenchError(f"the server does not serve {model!r}: "
                     f"{[e.get('id') for e in listed if isinstance(e, Mapping)]}")


class LocalStage3:
    """One document through the extraction of Stage 3, with the parameters of a variant."""

    def __init__(self, spec: MatrixSpec, docs: Sequence[CorpusDoc]) -> None:
        provider = spec.provider.strip().lower()
        if provider not in LOCAL_PROVIDERS:
            raise MatrixValidationError(f"live runs are for a local provider {sorted(LOCAL_PROVIDERS)}, "
                                        f"not {spec.provider!r}")
        if spec.modality != "text":
            raise MatrixValidationError("live runs compare the text extraction only")
        # Before anything is sent, /v1/models included.
        if not check_tlp_egress(spec, docs)["local"]:
            raise MatrixValidationError(f"{spec.endpoint!r} is not on a loopback or private host")
        check_params(spec.baseline_params, "baseline_params")
        check_vllm_params(spec.baseline_params, provider, "baseline_params")
        for variant in spec.variants:
            check_params(variant.params, variant.variant_id)
            check_vllm_params({**spec.baseline_params, **variant.params}, provider, variant.variant_id)
        self.server_version = served_model(spec.endpoint, spec.model)
        import openai

        from pipeline import stage3_llm
        from pipeline.llm_providers import PROVIDER_MODEL_ENV

        os.environ["LLM_PROVIDER"] = provider
        os.environ[_BASE_URL_VAR[provider]] = spec.endpoint.rstrip("/")
        os.environ[PROVIDER_MODEL_ENV[provider][0]] = spec.model
        # A client is built once, from the environment.  It must not follow a redirection:
        # the TLP check was made on the host of the endpoint, not on another (ADR-0097).
        setattr(stage3_llm, f"_{provider}_client", None)
        client = getattr(stage3_llm, f"_get_{provider}_client")()
        if client is None:
            raise BenchError("the openai package is not installed")
        setattr(stage3_llm, f"_{provider}_client",
                client.with_options(http_client=openai.DefaultHttpxClient(follow_redirects=False)))
        self.settings = {name: os.environ.get(name, "").strip() or default for name, default in _AMBIENT.items()}
        self._stage3, self._choice = stage3_llm, (provider, spec.model)
        self._default_ceiling = stage3_llm._MAX_OUTPUT_TOKENS

    def warm_up(self, doc: CorpusDoc, spec: MatrixSpec) -> None:
        """One extraction that is not scored, its duration kept apart.  A server that has just
        loaded the model answers its first call much later than the next ones (97 s against 10 s,
        measured), and that call would count against the baseline alone.  It is outside the
        budget caps too."""
        first = self(doc, dict(spec.baseline_params), spec, "warm-up", 0)
        self.settings["warm-up call"] = first.error or f"{first.duration_s:.1f} s, not in the tables"

    def _apply(self, params: Mapping[str, Any]) -> None:
        for name, var in (("temperature", "LLM_TEMPERATURE"), ("seed", "LLM_SEED"), *_VLLM_ONLY.items()):
            if params.get(name) is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = str(params[name])
        self._stage3._MAX_OUTPUT_TOKENS = int(params.get("max_output_tokens") or self._default_ceiling)

    def _chunk(self, text: str) -> tuple[Any, bool, bool, BaseException | None]:
        """(result, cut at the ceiling, the answer was read, the error of the request)."""
        from pipeline import llm_stats

        llm_stats.reset_last_call()
        try:
            with self._stage3.text_choice(self._choice):
                result = self._stage3.enrich_chunk(text, [], verify_rels=False, verify_ttps_on=False)
        except Exception as exc:             # one chunk's error must not lose the tokens of the others
            return None, False, False, exc
        return (result, llm_stats.last_call_at_ceiling(), self._stage3.last_chunk_answered(),
                llm_stats.last_call_error() if llm_stats.last_call_failed() else None)

    def __call__(self, doc: CorpusDoc, params: dict[str, Any], spec: MatrixSpec, variant_id: str,
                 repeat: int) -> ProviderResponse:
        from pipeline import llm_stats
        from pipeline.orchestrator import chunk_size_for
        from pipeline.stage1_ingestion import chunk_text

        self._apply(params)
        text = doc.text or ""
        size = int(params.get("max_chars") or chunk_size_for(len(text)))
        chunks = chunk_text(text, max_chars=size)
        before, start = llm_stats.snapshot(), time.monotonic()
        with ThreadPoolExecutor(max_workers=max(1, int(params.get("concurrency") or 1))) as pool:
            answers = [f.result() for f in [pool.submit(copy_context().run, self._chunk, c) for c in chunks]]
        seconds = time.monotonic() - start
        used = llm_stats.delta(before, llm_stats.snapshot())
        response = ProviderResponse(
            duration_s=round(seconds, 4), server_version=self.server_version,
            prompt_tokens=used.get("provider_prompt_tokens"), completion_tokens=used.get("provider_completion_tokens"),
            truncated=any(cut for _, cut, _, _ in answers), retries=used.get("provider_retries", 0),
        )
        errors = [e for *_, e in answers if e is not None]
        unread = sum(not read for _, _, read, e in answers if e is None)
        # A document with a chunk that failed is not scored: its missing names would
        # count as errors of the setting.  The tokens the server did report still
        # count against the budget.
        if errors:
            names = {type(e).__name__ for e in errors} | {type(e.__cause__).__name__ for e in errors if e.__cause__}
            response.timeout = any("Timeout" in n for n in names)
            response.error = f"{len(errors)} of {len(chunks)} calls failed: {', '.join(sorted(names))}"
        elif unread:
            response.json_error = True
            response.error = f"{unread} of {len(chunks)} answers could not be read"
        else:
            response.predictions = layers_of([result for result, *_ in answers])
        return response


def layers_of(results: Sequence[Any]) -> dict[str, list[str]]:
    """The scored layers of the chunks' results, one entry per value."""
    found: dict[str, set[str]] = {layer: set() for layer in LAYERS}
    for r in results:
        found["malware"].update(r.malware_families)
        found["threat_actors"].update(r.threat_actors)
        found["tools"].update(r.tools)
        found["ttps"].update(t.mitre_id for t in r.ttps if t.mitre_id)
        found["relationships"].update(
            f"{rel.source_value} {rel.relationship_type} {rel.target_value}" for rel in r.relationships)
    return {layer: sorted(values) for layer, values in found.items()}


def format_settings(settings: Mapping[str, str]) -> str:
    """The settings the matrix does not name, as the run had them."""
    return "## Other settings\n\n" + "".join(f"- `{name}={value}`\n" for name, value in settings.items())


def format_per_document(results: Mapping[str, Mapping[str, Any]]) -> str:
    """A table with one row per variant, document and repeat.  `results`: variant id to its `result.json`."""
    lines = [
        "## Per variant and document", "",
        "| Variant | Document | Repeat | Status | Cut | Precision | Recall | F1 | FP | FN | Seconds | Output tokens |",
        "|---|---|--:|---|---|--:|--:|--:|--:|--:|--:|--:|",
    ]

    def cell(value: Any) -> str:
        return "—" if value is None else f"{value:.3f}" if isinstance(value, float) else str(value)

    def score(quality: Mapping[str, Any], name: str) -> str:
        # Nothing to find and nothing found: there is no ratio to give.
        return "—" if not (quality["tp"] or quality["fp"] or quality["fn"]) else cell(quality[name])

    for variant, result in results.items():
        for quality, done in zip(result["quality"]["per_doc"], result["passes"], strict=True):
            lines.append("| " + " | ".join([
                f"`{variant}`", f"`{done['doc_id']}`", str(done["repeat"]), done["status"],
                "yes" if done["truncated"] else "no",
                *(score(quality, k) for k in ("precision", "recall", "f1")), cell(quality["fp"]), cell(quality["fn"]),
                "—" if done["duration_s"] is None else f"{done['duration_s']:.1f}",
                cell(done["completion_tokens"]),
            ]) + " |")
    return "\n".join(lines) + "\n"
