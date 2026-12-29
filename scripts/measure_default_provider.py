"""Measure the qualified LLM configuration (ADR-0159, which replaces the model and
settings of ADR-0100).

By default (`--provider vllm`): two runs of the qualified configuration on the
AnnoCTR test split, and two on the in-house set, with figure reading on
(`VISION_PROVIDER=vllm`), with a local server of the vLLM provider serving
`mistral-5-nano`, thinking on, at `LLM_TEMPERATURE=0.6`. The first run of each set
takes `LLM_SEED=13`, the second 14: with one seed the server gives the same answers
again, and the spread would say nothing. The local server is not billed.

`--provider anthropic` runs the same steps with the default `LLM_PROVIDER` of
the code. Every run of it is billed per call, and Anthropic takes no seed.

`--candidate MODEL` measures another model of a vLLM-compatible server before it
is qualified: two runs on the in-house set only. Reading AnnoCTR test is a
decision of its own (ADR-0060). Its runs are named after the model. Seeds and
timeout stay those of the qualified configuration, except that at temperature 0
both runs keep the same seed. Thinking, temperature,
LLM_MAX_OUTPUT_TOKENS and LLM_MAX_RESPONSE_LENGTH are the candidate's own: they
must be set, and the summary records them, with LLM_PARALLELISM and
TTP_SELECT_MAX_OUTPUT_TOKENS when they are set. Before the first run, the server
must list the model at /v1/models.

In both cases the scores and the spread between the two runs of each set are
written, and the spread is what gets published.

    python scripts/measure_default_provider.py --dry-run
    python scripts/measure_default_provider.py
    python scripts/measure_default_provider.py --provider anthropic --dry-run
    python scripts/measure_default_provider.py --candidate <model> --dry-run
    python scripts/measure_default_provider.py --estimate qualified-mistral-5-nano-inhouse-1 \
        --provider anthropic --price-in <USD per million input tokens> --price-out <USD per million output tokens>

Refuses to start unless the environment (or `.env`) names the chosen provider
as LLM_PROVIDER, and VISION_PROVIDER does not turn figure reading off (none) nor
send figures to another provider. For vllm it also requires VLLM_BASE_URL and every
setting of ADR-0159 (QUALIFIED_VLLM_* and QUALIFIED_VLLM_LIMITS below), and refuses
a VISION_MODEL that names another model. For anthropic it requires
ANTHROPIC_API_KEY, LLM_TEMPERATURE=0 and ANTHROPIC_MODEL to be the code's default.
None of the run names may exist yet. A candidate replaces the model, thinking,
temperature and limits of this list by its own, as said above.

The environment is read as `python -m evaluation` reads it: the process
environment first, then `.env` (python-dotenv does not override a variable
already set). The child processes get the checked values explicitly.

Standard library only, with the ranges of pipeline/env_flags.py. Each step is
`python -m evaluation ...` in a subprocess,
the commands of docs/eval/README.md. The summary goes to
data/eval/default-provider-<timestamp>.json, or
data/eval/candidate-<model>-<timestamp>.json for a candidate. Exit 0 when every step ran; the
first failing step stops the script, writes no summary, and exits with its code.

--estimate NAME reads a run already made (data/eval/runs/NAME or
data/eval/inhouse-runs/NAME) and counts its LLM requests and the characters of
each report. The records do not store tokens: input tokens are estimated from
the characters of the report text at CHARS_PER_TOKEN characters a token, which
is an approximation. Output tokens are not recorded anywhere; they are counted
only when --out-tokens-per-call is given. Prices are arguments, never constants.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:      # run as a script, only scripts/ is there
    sys.path.insert(0, str(REPO))

from pipeline.env_flags import ENV_NUMBER_BOUNDS, number_bound_problem  # noqa: E402 - standard library only

EVAL = REPO / "data" / "eval"

# pipeline/stage3_llm.py holds the defaults (LLM_PROVIDER, ANTHROPIC_MODEL). The
# model is read from that source, not copied here, so a change of the default
# is measured without editing this script; tests/test_measure_default_provider.py
# checks both against it.
DEFAULT_PROVIDER = "anthropic"


def _code_default_model() -> str:
    source = (REPO / "pipeline" / "llm_providers.py").read_text(encoding="utf-8")
    found = re.search(r'^DEFAULT_ANTHROPIC_MODEL = "([^"]+)"', source, re.MULTILINE)
    if found is None:
        raise SystemExit("pipeline/llm_providers.py: DEFAULT_ANTHROPIC_MODEL not found")
    return found.group(1)


DEFAULT_MODEL = _code_default_model()

#: The qualified configuration of ADR-0159 (the maintainer's decision of 2026-12-29).
QUALIFIED_VLLM_MODEL = "mistral-5-nano"
QUALIFIED_VLLM_THINKING = "true"
QUALIFIED_VLLM_TEMPERATURE = "0.6"
QUALIFIED_VLLM_SEED = "13"
QUALIFIED_VLLM_TIMEOUT = "600"
QUALIFIED_VLLM_LIMITS = {"LLM_MAX_OUTPUT_TOKENS": "16384", "LLM_MAX_RESPONSE_LENGTH": "100000",
                         "LLM_PARALLELISM": "4", "VISION_TIMEOUT_S": "600", "VISION_CONCURRENCY": "4"}

PROVIDERS = ("vllm", "anthropic")
#: Run names per provider: the qualified runs and the anthropic option keep
#: apart, so a run of one never blocks the other. The model is in the name: the
#: recorded `qualified-vllm-*` runs are those of ADR-0100's model.
RUN_PREFIX = {"vllm": "qualified-mistral-5-nano", "anthropic": "default-provider"}


#: The limits a candidate must state, and those recorded when they are set.
CANDIDATE_LIMITS = ("LLM_MAX_OUTPUT_TOKENS", "LLM_MAX_RESPONSE_LENGTH")
CANDIDATE_OPTIONAL_LIMITS = ("TTP_SELECT_MAX_OUTPUT_TOKENS", "LLM_PARALLELISM")

#: The other settings that change what the pipeline finds: recorded when they are set, never refused.
#: None of them holds an address or a key.
RECORDED_PREFIXES = ("ENABLE_", "STIX_VERIFY_", "TTP_")
RECORDED = {*ENV_NUMBER_BOUNDS, "LLM_JSON_SCHEMA", "CONSENSUS_PROVIDER", "CYNER_ENABLED", "GLINER_ENABLED"}


def candidate_slug(candidate: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", candidate.lower()).strip("-.")


def run_names(provider: str, candidate: str | None = None) -> dict[str, tuple[str, str]]:
    """The two AnnoCTR test runs and the two in-house runs of a provider; the in-house ones only for a candidate."""
    if candidate:
        slug = candidate_slug(candidate)
        return {"inhouse": (f"candidate-{slug}-inhouse-1", f"candidate-{slug}-inhouse-2")}
    prefix = RUN_PREFIX[provider]
    return {"annoctr": (f"{prefix}-annoctr-1", f"{prefix}-annoctr-2"),
            "inhouse": (f"{prefix}-inhouse-1", f"{prefix}-inhouse-2")}

# Rule of thumb for prose, approximate: no tokenizer is run here.
CHARS_PER_TOKEN = 4

# Figure reading follows LLM_PROVIDER when VISION_PROVIDER is unset, empty or
# auto (ADR-0094 item 12). These values keep figures with the text's provider.
VISION_ALLOWED = ("", "auto", "anthropic")

METRICS = ("precision", "recall", "f1")


# ── configuration ────────────────────────────────────────────────────────────

def read_dotenv(path: Path) -> dict[str, str]:
    """KEY=VALUE lines of a .env file: comments, `export`, quotes and inline
    comments on unquoted values are handled. A missing file is empty."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = value.split(" #", 1)[0].strip()
        values[key.strip()] = value
    return values


def effective(key: str, environ: dict, dotenv: dict, default: str | None = None) -> str | None:
    """The value python -m evaluation sees: the environment, then .env, then the default."""
    if key in environ:
        return environ[key]
    if key in dotenv:
        return dotenv[key]
    return default


def run_exists(name: str) -> bool:
    return (EVAL / "runs" / name).exists() or (EVAL / "inhouse-runs" / name).exists()


def check(environ: dict, dotenv: dict, provider: str = "vllm",
          candidate: str | None = None) -> tuple[dict, list[str]]:
    """The settings the measurement runs with, and why it must not start."""
    expected = candidate or QUALIFIED_VLLM_MODEL

    def get(key: str, default: str | None = None) -> str | None:
        return effective(key, environ, dotenv, default)

    problems: list[str] = []
    chosen = (get("LLM_PROVIDER", DEFAULT_PROVIDER) or "").strip().lower()
    if chosen != provider:
        problems.append(f"LLM_PROVIDER is {chosen!r}: the measurement is of {provider!r}")

    if provider == "anthropic":
        if not (get("ANTHROPIC_API_KEY") or "").strip():
            problems.append("ANTHROPIC_API_KEY is not set (in the environment or .env)")
        model = (get("ANTHROPIC_MODEL", DEFAULT_MODEL) or "").strip()
        if model != DEFAULT_MODEL:
            problems.append(f"ANTHROPIC_MODEL is {model!r}: the decision is about the default, {DEFAULT_MODEL!r}")
        model_or_default = model or DEFAULT_MODEL
        vision_allowed = VISION_ALLOWED
    else:
        if not (get("VLLM_BASE_URL") or "").strip():
            problems.append("VLLM_BASE_URL is not set (in the environment or .env)")
        model = (get("VLLM_MODEL") or "").strip()
        if model != expected:
            which = "candidate" if candidate else "qualified model"
            problems.append(f"VLLM_MODEL is {model!r}: the {which} is {expected!r}")
        thinking = (get("VLLM_ENABLE_THINKING") or "").strip().lower()
        off = thinking in ("false", "0", "no", "off")
        if candidate and not off and thinking not in ("true", "1", "yes", "on"):
            problems.append(f"VLLM_ENABLE_THINKING is {thinking!r}: say whether the candidate thinks (true or false)")
        elif not candidate and thinking != QUALIFIED_VLLM_THINKING:
            problems.append(f"VLLM_ENABLE_THINKING is {thinking!r}: the qualified configuration has "
                            f"{QUALIFIED_VLLM_THINKING!r}")
        timeout = (get("LLM_TIMEOUT") or "").strip()
        if timeout != QUALIFIED_VLLM_TIMEOUT:
            problems.append(f"LLM_TIMEOUT is {timeout!r}: the qualified configuration uses {QUALIFIED_VLLM_TIMEOUT}")
        seed = (get("LLM_SEED") or "").strip()
        if seed != QUALIFIED_VLLM_SEED:
            problems.append(f"LLM_SEED is {seed!r}: the qualified configuration uses {QUALIFIED_VLLM_SEED}")
        vision_model = (get("VISION_MODEL") or "").strip()
        if vision_model and vision_model != expected:
            problems.append(f"VISION_MODEL is {vision_model!r}: the figures would be read by another model "
                            f"than {expected!r}")
        model_or_default = expected
        vision_allowed = ("", "auto", "vllm")

    temperature = get("LLM_TEMPERATURE")
    try:
        value = float(temperature) if temperature is not None else -1.0
    except ValueError:
        value = -1.0
    wanted = float(QUALIFIED_VLLM_TEMPERATURE) if provider == "vllm" else 0.0
    if candidate and not 0.0 <= value <= 2.0:
        problems.append(f"LLM_TEMPERATURE is {temperature!r}: set the candidate's temperature, from 0 to 2")
    elif not candidate and value != wanted:
        problems.append(f"LLM_TEMPERATURE is {temperature!r}: the two runs must be at {wanted:g} "
                        "(unset, the provider's own sampling applies)")

    limits: dict[str, str] = {}
    if candidate:
        for key in CANDIDATE_LIMITS + CANDIDATE_OPTIONAL_LIMITS:
            raw = (get(key) or "").strip()
            out_of_range = number_bound_problem(key, raw)     # the pipeline would use its own default instead
            if raw.isascii() and raw.isdigit() and int(raw) > 0 and not out_of_range:
                limits[key] = raw
            elif raw or key in CANDIDATE_LIMITS:
                problems.append(f"{key} is {raw!r}: set the candidate's limit, a positive integer"
                                + (f" ({out_of_range})" if out_of_range else ""))
        select, output = (int(limits.get(k, 0)) for k in ("TTP_SELECT_MAX_OUTPUT_TOKENS", "LLM_MAX_OUTPUT_TOKENS"))
        if output and select > output:
            problems.append(f"TTP_SELECT_MAX_OUTPUT_TOKENS is {select}: the pipeline would cut it to "
                            f"LLM_MAX_OUTPUT_TOKENS, {output}")
    elif provider == "vllm":
        limits = dict(QUALIFIED_VLLM_LIMITS)
        if (get("TTP_SELECT_MAX_OUTPUT_TOKENS") or "").strip():
            problems.append("TTP_SELECT_MAX_OUTPUT_TOKENS is set: the qualified configuration leaves it unset")
        for key, limit in limits.items():
            raw = (get(key) or "").strip()
            if raw != limit:
                problems.append(f"{key} is {raw!r}: the qualified configuration uses {limit}")
    if provider == "vllm":
        if (get("VLLM_BASE_URL") or "").strip().rstrip("/").endswith("/v1"):
            problems.append("VLLM_BASE_URL ends with /v1: the pipeline adds it, give the address without it")

    vision = (get("VISION_PROVIDER", "") or "").strip().lower()
    if vision == "none":
        problems.append("VISION_PROVIDER=none turns figure reading off: the default journey reads figures (item 12)")
    elif vision not in vision_allowed:
        problems.append(f"VISION_PROVIDER is {vision!r}: figures would go to another provider than the text's")

    for name in (n for pair in run_names(provider, candidate).values() for n in pair):
        if run_exists(name):
            problems.append(f"run {name!r} already exists: a measurement uses fresh run names")

    settings: dict
    if provider == "anthropic":
        settings = {"provider": provider, "temperature": "0",
                    "vision_provider": vision or "auto", "model": model_or_default}
    else:
        settings = {"provider": provider, "temperature": QUALIFIED_VLLM_TEMPERATURE, "seed": QUALIFIED_VLLM_SEED,
                    "thinking": QUALIFIED_VLLM_THINKING, "timeout": QUALIFIED_VLLM_TIMEOUT,
                    "vision_provider": "vllm", "model": model_or_default, "limits": limits,
                    "other_settings": {k: v for k, v in sorted({**dotenv, **environ}.items())
                                       if (k in RECORDED or k.startswith(RECORDED_PREFIXES))
                                       and v.strip() and k not in limits}}
        if candidate:
            settings |= {"candidate": candidate, "temperature": f"{value:g}", "thinking": "false" if off else "true"}
    return settings, problems


def child_environment(settings: dict, environ: dict) -> dict:
    """The environment of the child processes: the checked values, set explicitly."""
    env = dict(environ)
    env["LLM_PROVIDER"] = settings["provider"]
    env["LLM_TEMPERATURE"] = settings["temperature"]
    env["VISION_PROVIDER"] = settings["vision_provider"]
    if settings["provider"] == "anthropic":
        env["ANTHROPIC_MODEL"] = settings["model"]
    else:
        env["VLLM_MODEL"] = settings["model"]
        env["VLLM_ENABLE_THINKING"] = settings["thinking"]
        env["LLM_TIMEOUT"] = settings["timeout"]
        env["LLM_SEED"] = settings["seed"]
        env.update(settings["limits"])
    return env


def run_seeds(settings: dict) -> dict[str, str]:
    """The seed of each run: above temperature 0, the second run of a set takes the next one. None for anthropic."""
    if "seed" not in settings:
        return {}
    seed = int(settings["seed"])
    step = int(float(settings["temperature"]) > 0)
    return {name: str(seed + i * step)
            for pair in run_names(settings["provider"], settings.get("candidate")).values()
            for i, name in enumerate(pair)}


def served_model(base_url: str, model: str, api_key: str = "") -> tuple[dict | None, str | None]:
    """What the server says of `model` at /v1/models, or why the measurement must not start.
    A server may answer with the model it has loaded, whatever name the request gives."""
    root = base_url.strip().rstrip("/")
    if not root.startswith(("http://", "https://")):
        return None, "VLLM_BASE_URL is not an http(s) address"
    try:
        request = urllib.request.Request(f"{root}/v1/models",  # noqa: S310 - checked above
                                         headers={"Authorization": f"Bearer {api_key}"} if api_key else {})
        with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310 - checked above
            listed = json.load(answer)["data"]
        entry = next((m for m in listed if m.get("id") == model), None)
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as exc:
        return None, f"the server's /v1/models could not be read ({type(exc).__name__})"
    if entry is None:
        return None, f"the server does not list {model!r} at /v1/models"
    return {k: entry[k] for k in ("id", "context_length", "max_model_len", "reasoning") if k in entry}, None


# ── the steps ────────────────────────────────────────────────────────────────

def plan(python: str, provider: str = "vllm", candidate: str | None = None) -> list[tuple[str, list[str], bool]]:
    """(label, argv, capture stdout). Only inhouse-compare prints its result."""
    ev = [python, "-m", "evaluation"]
    names = run_names(provider, candidate)
    annoctr, inhouse = names.get("annoctr", ()), names["inhouse"]
    i1, i2 = inhouse
    steps: list[tuple[str, list[str], bool]] = []
    for name in annoctr:
        steps.append((f"run {name}", [*ev, "run", "--split", "test", "--name", name], False))
        steps.append((f"score {name}", [*ev, "score", "--name", name], False))
    for name in inhouse:
        steps.append((f"inhouse-run {name}", [*ev, "inhouse-run", "--name", name], False))
        steps.append((f"inhouse-score {name}", [*ev, "inhouse-score", "--name", name, "--from", "bundle"], False))
    if annoctr:
        steps.append(("compare AnnoCTR",
                      [*ev, "compare", "--a", annoctr[0], "--b", annoctr[1], "--task", "ttp"], False))
    steps.append(("inhouse-compare", [*ev, "inhouse-compare",
                                      str(EVAL / "inhouse-runs" / i1 / "score-bundle.json"),
                                      str(EVAL / "inhouse-runs" / i2 / "score-bundle.json")], True))
    return steps


def spread(first: dict, second: dict) -> dict:
    """Per metric: the two values and the second minus the first (None when one is missing)."""
    out = {}
    for m in METRICS:
        a, b = first.get(m), second.get(m)
        out[m] = {"run_1": a, "run_2": b,
                  "difference": None if a is None or b is None else round(b - a, 4)}
    return out


def inhouse_spread(micro_1: dict, micro_2: dict) -> dict:
    """The spread for each in-house layer that both runs scored."""
    return {layer: spread(micro_1[layer], micro_2[layer])
            for layer in sorted(set(micro_1) & set(micro_2))
            if isinstance(micro_1[layer], dict) and isinstance(micro_2[layer], dict)}


def git_head() -> str | None:
    proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else None


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _llm_manifest(run_json: Path) -> dict | None:
    return ((_load(run_json).get("manifest") or {}).get("llm")) if run_json.exists() else None


def summarise(settings: dict) -> dict:
    """The summary of the runs, read from the files the steps wrote."""
    candidate = settings.get("candidate")
    names = run_names(settings["provider"], candidate)
    annoctr = {}
    for name in names.get("annoctr", ()):
        score = _load(EVAL / "runs" / name / "score.json")
        annoctr[name] = {"documents_scored": score.get("documents_scored"),
                         "documents_failed": score.get("documents_failed"),
                         "technique_micro": score["ttp"]["technique_micro"],
                         "seconds_per_document": score.get("seconds_per_document"),
                         "llm": score.get("llm")}
    inhouse = {}
    for name in names["inhouse"]:
        score = _load(EVAL / "inhouse-runs" / name / "score-bundle.json")
        inhouse[name] = {"documents": score.get("documents"),
                         "documents_failed": score.get("documents_failed"),
                         "documents_unscored": score.get("documents_unscored"),
                         "micro": score.get("micro"),
                         "llm": _llm_manifest(EVAL / "inhouse-runs" / name / "run.json")}
    i1, i2 = names["inhouse"]
    qualified = settings["provider"] == "vllm"
    summary = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "decision": (f"none yet: {candidate} is a candidate, measured on the in-house set only" if candidate
                     else "ADR-0159 (the qualified configuration)" if qualified
                     else "ADR-0094 item 11 (decision 13), the anthropic option"),
        "commit": git_head(),
        "provider": settings["provider"],
        "model": settings["model"],
        "llm_temperature": float(settings["temperature"]),
        "thinking": settings["thinking"] == "true" if qualified else None,
        "llm_seed": {name: int(seed) for name, seed in run_seeds(settings).items()} or None,
        "limits": settings.get("limits"),
        "other_settings": settings.get("other_settings"),
        "vision_provider": settings["vision_provider"],
        "billed": not qualified,
        "inhouse": {
            "runs": inhouse,
            "spread_micro": inhouse_spread(inhouse[i1]["micro"] or {}, inhouse[i2]["micro"] or {}),
        },
    }
    if candidate:
        sampled = float(settings["temperature"]) > 0
        summary |= {
            "served_model": settings.get("served_model"),
            "sampled": sampled,
            "notes": [
                "thinking is what the requests ask for (chat_template_kwargs.enable_thinking); a model may ignore it",
                "llm_temperature is that of the text; figures are read at temperature 0",
                "answers are sampled: a run cannot be reproduced exactly, and two runs give a first idea of the "
                "spread, not its bounds" if sampled else "temperature 0: the spread is what the server does not repeat",
            ],
        }
    if annoctr:
        a1, a2 = names["annoctr"]
        compare_file = EVAL / "compare" / f"{a1}__vs__{a2}__ttp.json"
        summary["annoctr_test"] = {
            "runs": annoctr,
            "spread_technique_micro": spread(annoctr[a1]["technique_micro"], annoctr[a2]["technique_micro"]),
            "compare": _load(compare_file).get("results") if compare_file.exists() else None,
        }
    return summary


def measure(steps: list[tuple[str, list[str], bool]], settings: dict, environ: dict,
            runner=subprocess.run) -> int:
    env = child_environment(settings, environ)
    seeds = run_seeds(settings)
    captured = ""
    for label, argv, capture in steps:
        print(f"== {label}", flush=True)
        name = argv[argv.index("--name") + 1] if "--name" in argv else None
        proc = runner(argv, cwd=REPO, env={**env, "LLM_SEED": seeds[name]} if name in seeds else env, check=False,
                      capture_output=capture, text=True)
        if proc.returncode != 0:
            print(f"step failed: {label} (exit {proc.returncode}); no summary written", file=sys.stderr)
            return proc.returncode or 1
        if capture:
            captured = proc.stdout
    summary = summarise(settings)
    # The result of the existing comparison command, as it printed it.
    summary["inhouse"]["compare"] = json.loads(captured) if captured.strip() else None
    EVAL.mkdir(parents=True, exist_ok=True)
    candidate = settings.get("candidate")
    prefix = f"candidate-{candidate_slug(candidate)}" if candidate else "default-provider"
    path = EVAL / f"{prefix}-{time.strftime('%Y-%m-%d-%H%M%S')}.json"
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"summary written to {path}")
    return 0


# ── estimate ─────────────────────────────────────────────────────────────────

def estimate_run(run_dir: Path, out_tokens_per_call: int | None) -> dict:
    """Counts for one run directory. Each docs/*.json record is one document.
    LLM requests: Stage 3 counts its provider requests; 3d and 3f count their
    answers (one per call, batches included)."""
    docs = []
    for path in sorted((run_dir / "docs").glob("*.json")):
        record = _load(path)
        stages = {s["stage"]: s.get("counts") or {} for s in record.get("stages") or []}
        chars = int(stages.get("1", {}).get("chars", 0))
        s3 = stages.get("3", {})
        s3d = stages.get("3d", {})
        s3f = stages.get("3f", {})
        calls = {
            "3": int(s3.get("provider_calls", s3.get("llm_calls", 0))),
            "3d": sum(int(s3d.get(k, 0)) for k in ("ok", "unparsed", "failed")),
            "3f": sum(int(s3f.get(k, 0)) for k in ("ok", "unparsed", "failed", "truncated")),
        }
        tokens_in = round(chars / CHARS_PER_TOKEN)
        docs.append({"doc_id": record.get("doc_id", path.stem), "error": record.get("error"),
                     "chars": chars, "llm_calls": calls, "llm_requests": sum(calls.values()),
                     "input_tokens_estimated": tokens_in,
                     "output_tokens_estimated": (sum(calls.values()) * out_tokens_per_call
                                                 if out_tokens_per_call is not None else None)})
    return {"run_dir": str(run_dir), "documents": docs}


def estimate(name: str, out_tokens_per_call: int | None) -> dict | None:
    dirs = [d for d in (EVAL / "runs" / name, EVAL / "inhouse-runs" / name) if (d / "docs").is_dir()]
    if not dirs:
        return None
    return {"name": name, "runs": [estimate_run(d, out_tokens_per_call) for d in dirs]}


def price_total(runs: list[dict], price_in: float | None, price_out: float | None) -> dict:
    docs = [d for r in runs for d in r["documents"]]
    tokens_in = sum(d["input_tokens_estimated"] for d in docs)
    requests = sum(d["llm_requests"] for d in docs)
    out_known = bool(docs) and all(d["output_tokens_estimated"] is not None for d in docs)
    tokens_out = sum(d["output_tokens_estimated"] or 0 for d in docs) if out_known else None
    total = {"documents": len(docs), "documents_in_error": sum(1 for d in docs if d["error"]),
             "llm_requests": requests, "input_tokens_estimated": tokens_in,
             "output_tokens_estimated": tokens_out, "cost_usd": None}
    if price_in is not None:
        cost = tokens_in * price_in / 1e6
        if tokens_out is not None and price_out is not None:
            cost += tokens_out * price_out / 1e6
        total["cost_usd"] = round(cost, 4)
    return total


def print_estimate(result: dict, price_in: float | None, price_out: float | None, billed: bool = True) -> None:
    print(f"{result['name']}: estimate from the recorded run(s)")
    print(f"  rule: input tokens = report characters / {CHARS_PER_TOKEN} (approximate; the prompt "
          "template and entity list added per call are not counted)")
    for run in result["runs"]:
        print(f"  {run['run_dir']}")
        for d in run["documents"]:
            flag = f"  ERROR {d['error']}" if d["error"] else ""
            print(f"    {d['doc_id']:<40} {d['chars']:>9} chars  {d['llm_requests']:>4} requests  "
                  f"{d['input_tokens_estimated']:>8} input tokens{flag}")
    total = price_total(result["runs"], price_in, price_out)
    print("total:")
    for key, value in total.items():
        print(f"  {key}: {value}")
    if not billed:
        print("  vLLM is not billed: the local server has no per-token price, so no cost is estimated")
    elif total["output_tokens_estimated"] is None:
        print("  output tokens are not recorded: pass --out-tokens-per-call to estimate them")


# ── command line ─────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None, environ: dict | None = None,
         dotenv: dict | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--provider", choices=PROVIDERS, default="vllm",
                        help="the configuration measured: vllm (the qualified one, ADR-0159) or anthropic (billed)")
    parser.add_argument("--candidate", metavar="MODEL",
                        help="another model of a vLLM-compatible server, not qualified: in-house set only")
    parser.add_argument("--dry-run", action="store_true", help="check, then print the commands; run nothing")
    parser.add_argument("--estimate", metavar="NAME", help="estimate the cost of a run already made")
    parser.add_argument("--price-in", type=float, help="USD per million input tokens (estimate, anthropic only)")
    parser.add_argument("--price-out", type=float, help="USD per million output tokens (estimate, anthropic only)")
    parser.add_argument("--out-tokens-per-call", type=int,
                        help="assumed output tokens per LLM request (estimate; not recorded)")
    args = parser.parse_args(argv)
    if args.candidate is not None:
        args.candidate = args.candidate.strip()
        if args.provider != "vllm":
            parser.error("--candidate needs --provider vllm")
        if not candidate_slug(args.candidate):
            parser.error("--candidate needs the name of a model")
        if args.candidate == QUALIFIED_VLLM_MODEL:
            parser.error(f"{QUALIFIED_VLLM_MODEL} is the qualified model: measure it without --candidate")

    if args.estimate:
        result = estimate(args.estimate, args.out_tokens_per_call)
        if result is None:
            print(f"no run named {args.estimate!r} with docs/ under data/eval/runs or data/eval/inhouse-runs",
                  file=sys.stderr)
            return 1
        billed = args.provider == "anthropic"
        print_estimate(result, args.price_in if billed else None,
                       args.price_out if billed else None, billed=billed)
        return 0

    environ = dict(os.environ) if environ is None else environ
    dotenv = read_dotenv(REPO / ".env") if dotenv is None else dotenv
    settings, problems = check(environ, dotenv, args.provider, args.candidate)
    if problems:
        for p in problems:
            print(f"refused: {p}", file=sys.stderr)
        return 1
    steps = plan(sys.executable, args.provider, args.candidate)
    if args.dry_run:
        print(f"settings: {settings}")
        for label, cmd, _ in steps:
            print(f"{label}: {' '.join(cmd)}")
        return 0
    if args.candidate:
        settings["served_model"], problem = served_model(
            effective("VLLM_BASE_URL", environ, dotenv) or "", args.candidate,
            (effective("VLLM_API_KEY", environ, dotenv) or "").strip())
        if problem:
            print(f"refused: {problem}", file=sys.stderr)
            return 1
    return measure(steps, settings, environ)


if __name__ == "__main__":
    sys.exit(main())
