"""The STIX types a report may choose to extract (ADR-0117): what the import form offers."""
from fastapi import APIRouter

from api.response_models.extraction_scope import ExtractionScopeOptions
from pipeline.extraction_scope import PRESETS, SELECTABLE_SCO_TYPES, offered_types

router: APIRouter = APIRouter(prefix="/api/extraction-scope", tags=["extraction-scope"])


@router.get("", response_model=ExtractionScopeOptions, response_model_exclude_unset=True)
def get_extraction_scope():
    """The types this installation offers, in the order of offer, with their kind (sdo or sco), and the presets.
    Without a choice a job extracts every type (the `everything` preset)."""
    return {
        "types": [{"type": t, "kind": "sco" if t in SELECTABLE_SCO_TYPES else "sdo"} for t in offered_types()],
        "presets": [{"name": name, "types": None if types is None else sorted(types)}
                    for name, types in PRESETS.items()],
        "default": "everything",
    }
