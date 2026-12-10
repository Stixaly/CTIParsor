"""What the TLP egress policy (ADR-0097) allows, before a report is imported, and the
install-level LLM diagnostic of ADR-0112 (`GET /api/llm/diagnostic`).

`GET /api/llm/egress` reads the environment only: no network, no LLM client.  The
diagnostic is the one that may probe — a local provider only, bounded, and it
never returns a secret (no key, no base URL).
"""
from fastapi import APIRouter, HTTPException, Query

from api.response_models.llm import EgressPreview, LlmDiagnostic
from pipeline import egress
from pipeline.egress import EgressDecision

router = APIRouter(prefix="/api/llm", tags=["llm"])


def _verdict(decision: EgressDecision) -> dict:
    return {**decision.record(), "reason": decision.reason}


@router.get("/egress", response_model=EgressPreview, response_model_exclude_unset=True,
            responses={400: {"description": "Unknown TLP level."}})
def get_egress(tlp: str | None = Query(None, description="CLEAR, GREEN, AMBER, AMBER+STRICT or RED; "
                                                         "absent = the default marking.")):
    """May a report marked `tlp` go to the configured text and figure providers?"""
    from pipeline.orchestrator import text_egress
    from pipeline.vlm import vision_provider_name

    try:
        level = egress.effective_tlp(tlp)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    named = vision_provider_name()
    return {
        "tlp": level,
        "text": _verdict(text_egress(level)),
        "figures": _verdict(egress.decide(level, named)) if named else None,
    }


@router.get("/diagnostic", response_model=LlmDiagnostic)
def get_diagnostic():
    """The install-level LLM state (ADR-0112): the configured provider and what it
    is missing, whether its model answers (probed on a local server only), whether
    the image probe passes, whether the default marking may leave for the
    providers, and whether Stage 3 would run.  No secret in the answer: no API
    key, no base URL — names, booleans and the names of the missing settings."""
    from pipeline.llm_diagnostic import diagnostic

    return diagnostic()
