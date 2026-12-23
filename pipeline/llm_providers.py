"""The text providers, and the variable that names each one's model with its default.

A module of its own, without any import: api/llm_choice.py checks a choice of provider in a worker's
subprocess BEFORE pipeline.stage3_llm is imported, because that import freezes the settings (#1447).
"""
from __future__ import annotations

#: One place for the Anthropic default, because it was three and they disagreed:
#: the call site said `claude-3-5-sonnet-latest` while the log label and
#: .env.example both said `claude-sonnet-4-6`, so the model actually used was not
#: the one the logs reported. 3-5-sonnet is also several generations behind.
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-5-5"

#: The env var and the default of each provider's model name.
PROVIDER_MODEL_ENV: dict[str, tuple[str, str]] = {
    "anthropic": ("ANTHROPIC_MODEL", DEFAULT_ANTHROPIC_MODEL),
    "gemini":    ("GEMINI_MODEL", "gemini-2.5-pro"),
    "mistral":   ("MISTRAL_MODEL", "mistral-small-latest"),
    "ollama":    ("OLLAMA_MODEL", "llama3.2"),
    "lmstudio":  ("LMSTUDIO_MODEL", "lmstudio-model"),
    "vllm":      ("VLLM_MODEL", "vllm-model"),
}
