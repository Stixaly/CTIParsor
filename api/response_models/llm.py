"""Response models of api/routes/llm.py."""
from pydantic import Field

from api.response_models import Response as ApiResponse


class EgressVerdict(ApiResponse):
    """`EgressDecision.record()` of pipeline/egress.py, plus the reason of a refusal."""

    tlp: str
    provider: str
    host: str | None
    local: bool
    allowed: bool
    reason: str = Field(description="Why the report may not go there; empty when it may.")


class EgressPreview(ApiResponse):
    """GET /api/llm/egress."""

    tlp: str = Field(description="The marking that applies: the one asked for, else the default (STIX_TLP, AMBER).")
    text: EgressVerdict = Field(description="The Stage 3 provider, and whether the report's text may go to it.")
    figures: EgressVerdict | None = Field(
        description="The Stage 1f provider; null when the vision setting names no backend (nothing is sent).")


class ModelProbe(ApiResponse):
    """Whether the configured model answers.  Only a local server is probed: a
    hosted provider is never called from the diagnostic (ADR-0112)."""

    probed: bool = Field(description="False when no probe ran (provider not configured, or hosted).")
    reachable: bool | None = Field(description="null when not probed; otherwise whether the server lists the model.")
    detail: str = Field(default="", description="Why not reachable, or why the server does not serve the model. "
                                                "A status or an exception class, never a URL or a key.")


class VisionStatus(ApiResponse):
    """The Stage 1f figure-reading side of the installation."""

    provider: str | None = Field(description="The vision provider VISION_PROVIDER resolves to (under `auto`, the text "
                                             "provider); null when it names no backend.")
    model: str | None = Field(description="The vision model, when one is named or defaulted.")
    image_probe: bool | None = Field(description="Whether the image-capability probe passed; null when it did not run.")
    probed: bool = Field(description="False when the probe did not run (no backend, waived, hosted, or no key).")
    waived: bool = Field(description="True when VISION_ASSUME_CAPABLE waives the probe.")
    reason: str = Field(default="", description="Why the probe did not pass or did not run.")


class Stage3Status(ApiResponse):
    """Would Stage 3 (LLM enrichment) run on this installation?"""

    would_run: bool
    provider_ready: bool
    egress_allowed: bool = Field(description="Whether the default marking (STIX_TLP) may go to the text provider.")
    reasons: list[str] = Field(default_factory=list, description="Why Stage 3 would not run; empty when it would.")


class LlmDiagnostic(ApiResponse):
    """GET /api/llm/diagnostic (ADR-0112): the install-level LLM state.  No secret
    in the answer: provider and model names, the host the egress record already
    exposes, booleans, and the NAMES of the missing settings — never a key or a
    base URL."""

    provider: str = Field(description="LLM_PROVIDER as the pipeline reads it.")
    model: str = Field(description="The model that provider would use.")
    provider_configured: bool = Field(description="Whether the provider has what it needs (a key, the SDK) to call.")
    missing: list[str] = Field(description="The NAMES of what the provider still lacks (env var names); never values.")
    model_probe: ModelProbe
    vision: VisionStatus
    egress: EgressPreview = Field(description="The egress verdicts for the default marking (STIX_TLP, AMBER if unset).")
    stage3: Stage3Status
    configuration_doc: str = Field(description="Where the qualified configuration (ADR-0100) is documented, to copy.")
