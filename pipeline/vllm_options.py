"""Request options for a vLLM server, shared by Stage 3 and Stage 1f.

One place because both stages talk to the same server and must agree: a
thinking switch honoured by the text calls but not the figure reads would be
half a setting.
"""
from __future__ import annotations

import logging
import os

from pipeline.env_flags import bounded_number, env_bool

logger = logging.getLogger(__name__)

#: Optional request fields of the text calls (#1436), and the variable that sets each.  `top_p` is a standard
#: field; `top_k` and `thinking_token_budget` are vLLM's own.  The figure reads do not send them.
TEXT_OPTIONS = {
    "top_p": "VLLM_TOP_P",
    "top_k": "VLLM_TOP_K",
    "thinking_token_budget": "VLLM_THINKING_BUDGET_TOKENS",
}

#: The (variable, motive) pairs already warned about: once per process.
_warned: set[tuple[str, str]] = set()


def vllm_extra_body() -> dict:
    """Extra body fields sent with every vLLM chat request.

    Qwen3-family chat templates think before answering unless told not to, and
    vLLM passes `chat_template_kwargs` straight to the template. Measured on
    Qwen3.8-27B served by vLLM 0.27: with thinking on, the Stage 3 extraction
    prompt spent the whole 8192-token output budget reasoning (31k characters)
    and returned no content after 431 s, so the chunk was skipped. With it off,
    the same chunk went through extraction, Stage 3d and Stage 3f in 106 s.

    Off unless VLLM_ENABLE_THINKING is true. A template that does not read
    `enable_thinking` ignores it, so the default is harmless for other models.
    """
    return {
        "chat_template_kwargs": {
            "enable_thinking": env_bool("VLLM_ENABLE_THINKING", default=False),
        },
    }


def vllm_text_options(max_tokens: int) -> dict[str, dict]:
    """The state of each option of TEXT_OPTIONS that is set, for a call with `max_tokens` output tokens:
    {field: {"value": ..., "state": "sent"}} or {..., "state": "not_sent", "reason": ...}.

    "sent" says the field is in the request.  The server does not say whether it followed it.

    A value out of its ENV_NUMBER_BOUNDS range is not sent (#1246).  A thinking budget is not sent either when
    thinking is off, or when it is not below the output ceiling of the call.  The budget also needs the server
    to run with --reasoning-parser and --reasoning-config.
    """
    out: dict[str, dict] = {}
    for field, var in TEXT_OPTIONS.items():
        raw = os.getenv(var, "").strip()
        if not raw:
            continue
        value, why = bounded_number(var, raw)
        motive = "invalid"
        if why is None and value is not None and field == "thinking_token_budget":
            if not vllm_extra_body()["chat_template_kwargs"]["enable_thinking"]:
                motive, why = "thinking", "thinking is off (VLLM_ENABLE_THINKING)"
            elif value >= max_tokens:
                motive, why = "ceiling", f"is not below the output ceiling of {max_tokens} tokens"
        if why is None:
            out[field] = {"value": value, "state": "sent"}
            continue
        out[field] = {"value": raw if value is None else value, "state": "not_sent", "reason": why}
        if (var, motive) not in _warned:
            _warned.add((var, motive))
            logger.warning("%s=%r is not sent: %s", var, raw, why)
    return out


def vllm_text_extra_body(max_tokens: int) -> dict:
    """vllm_extra_body() plus the options that are sent with a text call.  With none set, the same body."""
    sent = {field: o["value"] for field, o in vllm_text_options(max_tokens).items() if o["state"] == "sent"}
    return {**vllm_extra_body(), **sent}
