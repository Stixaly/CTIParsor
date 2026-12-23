"""Response models of api/routes/llm.py."""
from pydantic import BaseModel, ConfigDict, Field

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


class ModelSuggestion(ApiResponse):
    """A copyable correction for the `.env`: never applied automatically (#1443)."""

    variable: str = Field(description="The setting to change: VLLM_MODEL, OLLAMA_MODEL or LMSTUDIO_MODEL; for the "
                                      "image probe VISION_MODEL, or VLLM_MODEL when the vision model inherits it.")
    value: str = Field(description="The model id the server serves, the only one the configured name plausibly meant.")


class ModelProbe(ApiResponse):
    """Whether the configured model answers.  Only a local server is probed: a
    hosted provider is never called from the diagnostic (ADR-0112)."""

    probed: bool = Field(description="False when no probe ran (provider not configured, or hosted).")
    reachable: bool | None = Field(description="null when not probed; otherwise whether the server lists the model.")
    detail: str = Field(default="", description="Why not reachable, or why the server does not serve the model. "
                                                "A status or an exception class, never a URL or a key.")
    status: str = Field(description="ok, not_probed, model_absent, empty_list, access_denied (HTTP 401 or 403), "
                                    "timeout, unreachable, http_error, redirect_refused or invalid_response.")
    timeout_s: float | None = Field(description="The TOTAL budget the probe ran under (LLM_PROBE_TIMEOUT_S, 3 s by "
                                                "default); null when not probed.")
    available_models: list[str] = Field(default_factory=list, description="The model ids the server lists at "
                                        "/v1/models: at most 50, each at most 200 characters, redacted; never a URL.")
    suggestion: ModelSuggestion | None = Field(default=None, description="The one served id the configured name "
                                               "plausibly meant; null when none or several match.")


class ProviderChoice(ApiResponse):
    """One provider an administrator may choose (LLM_ADMIN_PROVIDERS), as the worker sees it (#1450)."""

    provider: str
    model: str = Field(description="The active model for the active provider; for another, the one the deployment "
                                   "names for it.")
    host: str | None = Field(description="The host the deployment's own address names; it cannot be changed here.")
    local: bool = Field(description="Whether the host is local, so that every TLP marking may go to it.")
    configured: bool = Field(description="Whether the worker has what it needs (a key, the SDK) to call it.")
    missing: list[str] = Field(description="The NAMES of what it lacks; never a value.")
    model_probe: ModelProbe


class VisionStatus(ApiResponse):
    """The Stage 1f figure-reading side of the installation."""

    provider: str | None = Field(description="The vision provider VISION_PROVIDER resolves to (under `auto`, the text "
                                             "provider); null when it names no backend.")
    model: str | None = Field(description="The vision model, when one is named or defaulted.")
    model_source: str | None = Field(description="Where the vision model comes from: VISION_MODEL, VLLM_MODEL (a vLLM "
                                                 "server inherits it), `default` (the provider's default), or null.")
    image_probe: bool | None = Field(description="Whether the image-capability probe passed; null when it did not run. "
                                                 "Listed by the server is not capable: only a passed image "
                                                 "request is true.")
    probed: bool = Field(description="False when the probe did not run (no backend, waived, hosted, or no key).")
    waived: bool = Field(description="True when VISION_ASSUME_CAPABLE waives the probe.")
    status: str = Field(description="ok, not_probed, model_absent, empty_list, access_denied, timeout, unreachable, "
                                    "http_error, redirect_refused, invalid_response, no_backend, waived, no_model, "
                                    "withdrawn (the revision names a vision provider this deployment no longer allows) "
                                    "or incompatible (the server lists the model but refuses an image or does not "
                                    "announce the capability).")
    reason: str = Field(default="", description="Why the probe did not pass or did not run.")
    timeout_s: float | None = Field(description="The TOTAL budget the image probe ran under (VISION_PROBE_TIMEOUT_S, "
                                                "10 s by default); null when not probed.")
    available_models: list[str] = Field(default_factory=list, description="The model ids the vision server lists: at "
                                        "most 50, each at most 200 characters, redacted; never a URL.")
    suggestion: ModelSuggestion | None = Field(default=None, description="The one served id the vision model name "
                                               "plausibly meant; null when none or several match.")


class OcrState(ApiResponse):
    """The OCR side of the installation (#1452): the engine, and the languages OCR_LANG asks for against the ones
    Tesseract has data for.  Nothing is read or downloaded: the languages are listed, no page is OCR'd."""

    status: str = Field(description="ok, engine_missing, languages_unknown, language_missing or not_probed (the API "
                                    "process has no OCR engine and judges nothing).")
    missing: list[str] = Field(default_factory=list, description="The engine parts not found: tesseract, pdftoppm, "
                                                                 "pytesseract/pdf2image.")
    language: str = Field(description="OCR_LANG as the environment gives it; `auto` when unset.")
    used: str | None = Field(default=None, description="The languages a page is read with: `auto`, or the languages "
                                                       "Tesseract has data for; null when not probed or the engine "
                                                       "is missing.")
    missing_languages: list[str] = Field(default_factory=list, description="The languages of OCR_LANG with no data.")
    installed_languages: list[str] = Field(default_factory=list, description="The languages Tesseract has data for: "
                                                                           "at most 200, sorted.")
    max_pages: int = Field(description="OCR_MAX_PAGES as the code reads it; 0 is no limit.")
    reason: str = Field(default="", description="Why the state is not ok; a URL or a credential is never shown.")


class Stage3Status(ApiResponse):
    """Would Stage 3 (LLM enrichment) run on this installation?"""

    would_run: bool
    provider_ready: bool
    egress_allowed: bool = Field(description="Whether the default marking (STIX_TLP) may go to the text provider.")
    reasons: list[str] = Field(default_factory=list, description="Why Stage 3 would not run; empty when it would.")


class WorkerDiagnostic(ApiResponse):
    """One queue loop that runs now, and the state of the diagnostic it published (#1442)."""

    worker_id: str = Field(description="The queue loop's id (`host:pid:hex`).")
    built_at: str | None = Field(description="When it published its diagnostic (database clock); null when it has not.")
    state: str = Field(description="current, stale (published more than 900 s ago) or pending (nothing published).")


class EvaluatedBy(ApiResponse):
    """Who computed the answer, and how fresh it is (#1442)."""

    role: str = Field(description="The API's role: `all` evaluates here; `api` serves the worker's published answer.")
    state: str = Field(description="current, stale, pending (a worker runs but has published nothing) or no_worker "
                                   "(no queue loop runs: the queued reports wait).")
    built_at: str | None = Field(description="When the served answer was computed; null when computed here or absent.")
    workers: list[WorkerDiagnostic] = Field(default_factory=list,
                                            description="The queue loops that run now (role api).")
    divergent: list[str] = Field(default_factory=list, description="The fields whose value differs between the running "
                                                                   "workers' answers, sorted.")


class LlmDiagnostic(ApiResponse):
    """GET /api/llm/diagnostic (ADR-0112): the install-level LLM state.  No secret
    in the answer: provider and model names, the host the egress record already
    exposes, booleans, and the NAMES of the missing settings — never a key or a
    base URL."""

    provider: str = Field(description="The text provider a new analysis would use: the one chosen in the settings, "
                                      "else LLM_PROVIDER.")
    model: str = Field(description="The model that provider would use.")
    provider_configured: bool = Field(description="Whether the provider has what it needs (a key, the SDK) to call.")
    missing: list[str] = Field(description="The NAMES of what the provider still lacks (env var names); never values.")
    model_probe: ModelProbe
    choices: list[ProviderChoice] = Field(default_factory=list, description="The providers an administrator may "
                                          "choose; empty when the worker is of an earlier version.")
    vision: VisionStatus
    ocr: OcrState | None = Field(default=None, description="The OCR state (#1452); null when the worker is of an "
                                                           "earlier version and published none.")
    egress: EgressPreview = Field(description="The egress verdicts for the default marking (STIX_TLP, AMBER if unset).")
    stage3: Stage3Status
    configuration_doc: str = Field(description="Where the qualified configuration (ADR-0100) is documented, to copy.")
    evaluated_by: EvaluatedBy = Field(description="Which process evaluated these probes, and whether the answer is "
                                                  "current: the worker that runs the steps, not the API (#1442).")


class DiagnosticRefresh(ApiResponse):
    """POST /api/llm/diagnostic/refresh: the request is recorded (202)."""

    requested_at: str = Field(description="When the refresh was requested (database clock in role api, this "
                                          "process's clock in role all).")


class InferenceStep(ApiResponse):
    """One step of the on-demand inference test (#1445): a status and a fixed sentence, never the prompt, the
    image or the model's answer."""

    status: str = Field(description="ok, not_configured, egress_refused, disabled, not_allowed, timeout, unreachable, "
                                    "access_denied, model_absent, http_error, incompatible, empty_answer, truncated, "
                                    "invalid_answer, wrong_answer or failed.")
    provider: str | None = Field(description="The provider's name (LLM_PROVIDER or VISION_PROVIDER); null when "
                                            "unknown.")
    model: str | None = Field(description="The model's name; null when unknown. Never a URL or a key.")
    duration_ms: int | None = Field(description="How long the step ran, in milliseconds.")
    detail: str = Field(description="A fixed sentence for the status, plus an HTTP code or a budget. Never an "
                                    "exception message, a URL, a key, a prompt or an answer.")
    structured: str = Field(description="json_schema when a schema was sent with the request, none otherwise.")
    probe_waived: bool | None = Field(description="Vision only: true when VISION_ASSUME_CAPABLE waives the probe; "
                                                  "null for the text step.")


class InferenceTestBody(BaseModel):
    """The provider and the model to test before they are saved (#1450), and optionally the figures' provider and
    model (#1452): a body without them is the one of #1450."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(max_length=40)
    model: str = Field(max_length=200)
    vision_provider: str | None = Field(default=None, max_length=40,
                                        description="The vision provider to test (#1452); with vision_model.")
    vision_model: str | None = Field(default=None, max_length=200,
                                     description="The vision model to test (#1452); needs vision_provider.")


class InferenceCandidate(ApiResponse):
    """The provider and the model a test was asked for."""

    provider: str
    model: str


class InferenceTestRequested(ApiResponse):
    """POST /api/llm/inference-test: the request is recorded (202)."""

    request_id: str = Field(description="The identifier of this test: a uuid4 in hex.")
    requested_at: str = Field(description="When the request was recorded (database clock).")


class InferenceTestStatus(ApiResponse):
    """GET /api/llm/inference-test: the state of the last test and its two answers (#1445)."""

    state: str = Field(description="none (no test yet), queued (waits for a worker), running, done, or expired "
                                   "(never taken, or taken and not finished in time).")
    request_id: str | None = Field(description="The identifier of the last test; null when none.")
    requested_at: str | None = Field(description="When it was requested (database clock).")
    started_at: str | None = Field(description="When a worker took it; null while queued.")
    finished_at: str | None = Field(description="When it finished; null while queued or running.")
    worker_id: str | None = Field(description="The queue loop that took it (`host:pid:hex`); null while queued.")
    candidate: InferenceCandidate | None = Field(description="The provider and model the test was asked for (#1450); "
                                                             "null when it tests the active settings.")
    vision_candidate: InferenceCandidate | None = Field(description="The figures' provider and model the test was "
                                                                   "asked for (#1452); null when it asked for none.")
    text: InferenceStep | None = Field(description="The text step; null while unknown or when the stored answer "
                                                   "does not read.")
    vision: InferenceStep | None = Field(description="The vision step; null while unknown or when the stored answer "
                                                     "does not read.")
