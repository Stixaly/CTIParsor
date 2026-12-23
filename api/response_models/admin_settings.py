"""Response models of the administrable settings (GET and PUT /api/settings/llm, the preview, the history and the
restore, #1447, #1448, #1449, ADR-0148, ADR-0149, ADR-0150)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SettingBounds(BaseModel):
    """The range a value must lie in (ENV_NUMBER_BOUNDS)."""

    lo: float
    hi: float
    integer: bool


class SettingItem(BaseModel):
    """One administrable setting: the value a new analysis would use, and where it comes from."""

    key: str
    value: float | int | bool | None = Field(description="The value a new analysis would use; null: not sent.")
    source: Literal["revision", "deployment", "default"]
    deployment_value: float | int | bool | None = Field(
        description="The value the environment gives on its own, without the revision.")
    default: float | int | bool | None
    bounds: SettingBounds | None
    unit: str
    kind: Literal["int", "float", "bool"]
    group: str
    description: str
    providers: list[str] | None = Field(description="The providers that read the setting; null: all of them.")
    has_effect: bool = Field(description="Whether the active provider reads the setting.")
    applies: Literal["next_analysis"]


class LlmChoice(BaseModel):
    """The provider and the model of the text (#1450).  Their keys and their addresses stay in the deployment."""

    provider: str = Field(description="The provider a new analysis would use.")
    model: str = Field(description="The model a new analysis would ask for.")
    source: Literal["revision", "deployment"]
    deployment_provider: str = Field(description="LLM_PROVIDER, which applies without a choice.")
    deployment_model: str
    allowed: list[str] = Field(description="The providers that may be chosen: LLM_ADMIN_PROVIDERS and the "
                                           "deployment's own. Their state is in GET /api/llm/diagnostic (`choices`).")
    model_keys: dict[str, str] = Field(description="The setting that names the model of each allowed provider: a "
                                                   "saved set holds LLM_PROVIDER and that one, or neither.")
    refused: bool = Field(description="True when the active revision names a provider this deployment no longer "
                                      "allows: a new analysis fails until another one is saved.")


class VisionChoice(BaseModel):
    """The figures' provider and model (#1452, Stage 1f).  Their keys and their addresses stay in the deployment."""

    provider: str = Field(description="`auto` (the figures follow the text), `none` (no figure is sent), or the vision "
                                      "provider a new analysis reads them with.")
    model: str | None = Field(description="The vision model a new analysis reads the figures with; null when none is "
                                          "set (`auto` and `none` take none of their own).")
    source: Literal["revision", "deployment"]
    deployment_provider: str = Field(description="VISION_PROVIDER as the environment gives it; `auto` when unset.")
    deployment_model: str | None = Field(description="VISION_MODEL as the environment gives it; null when unset.")
    allowed: list[str] = Field(description="The vision providers that may be chosen: the providers the deployment "
                                           "allows that have a vision backend.")
    refused: bool = Field(description="True when the active revision names a vision provider this deployment no "
                                      "longer allows: a new analysis fails until another one is saved.")


class VisionSide(BaseModel):
    """The figure choice before or after a saved set (#1452): its setting, its model, where it comes from, and the
    provider and the model the figures go to (null when no figure is sent)."""

    provider: str
    model: str | None
    source: Literal["revision", "deployment"]
    figures_provider: str | None
    figures_model: str | None


class VisionChoiceChange(BaseModel):
    """The figure choice a new analysis would use before and after a saved set (#1452)."""

    old: VisionSide
    new: VisionSide


class OcrLangSetting(BaseModel):
    """The language the scanned pages are OCR'd in (OCR_LANG, #1452): the value a new analysis reads, where it comes
    from, and what the environment gives on its own."""

    value: str = Field(description="`auto`, or the Tesseract language codes a new analysis reads the pages in.")
    source: Literal["revision", "deployment", "default"]
    deployment_value: str = Field(description="OCR_LANG as the environment gives it; `auto` when unset.")


class OcrLangChange(BaseModel):
    """The OCR_LANG a new analysis reads before and after a saved set (#1452)."""

    old: str
    new: str


class LlmSettingsResponse(BaseModel):
    """The active revision (null: none, the deployment's values apply) and the settings."""

    revision: int | None
    provider: str = Field(description="The text provider a new analysis would use.")
    choice: LlmChoice
    ocr_lang: OcrLangSetting = Field(description="The OCR language a new analysis reads (#1452).")
    vision_choice: VisionChoice = Field(description="The figures' provider and model a new analysis reads (#1452).")
    max_attempts: int = Field(description="How many times one call is tried in all; fixed in the code.")
    settings: list[SettingItem]


class SettingChange(BaseModel):
    """One setting whose value or source a saved set would change (#1448)."""

    key: str
    old_value: float | int | bool | None
    old_source: Literal["revision", "deployment", "default"]
    new_value: float | int | bool | None
    new_source: Literal["revision", "deployment", "default"]
    unit: str
    applies: Literal["next_analysis"]


class ChoiceSide(BaseModel):
    """A provider and a model, and whether a revision or the deployment gives them."""

    provider: str
    model: str
    source: Literal["revision", "deployment"]


class ChoiceChange(BaseModel):
    """The provider and the model a new analysis would use, before and after the set (#1450)."""

    old: ChoiceSide
    new: ChoiceSide


class SettingWarning(BaseModel):
    """A setting of the set that has no effect, or a budget too small for it (#1448)."""

    key: str
    message: str


class ProviderState(BaseModel):
    """The provider's state from the diagnostic already published: nothing is probed for it (#1448)."""

    name: str
    state: Literal["ok", "failed", "unknown"]
    detail: str


class LlmSettingsPreview(BaseModel):
    """What saving a set would do.  Writes nothing; `valid` is false only for a refused value or combination."""

    revision: int | None
    valid: bool
    errors: dict[str, str] = Field(description="Each refused field and why; a value is never shown.")
    changes: list[SettingChange]
    choice_change: ChoiceChange | None = Field(description="The change of provider or model (#1450); null: none.")
    ocr_lang_change: OcrLangChange | None = Field(description="The change of OCR_LANG (#1452); null: none.")
    vision_choice_change: VisionChoiceChange | None = Field(
        description="The change of the figures' provider or model, or of where the figures go (#1452); null: none.")
    warnings: list[SettingWarning]
    provider: ProviderState


class RevisionChange(BaseModel):
    """One name whose override differs between two revisions (#1449).  A null value is the deployment's value,
    as the revision held no override for the name.  A name the registry no longer holds has no unit, and its
    values are the stored text."""

    key: str
    old_value: float | int | bool | str | None
    new_value: float | int | bool | str | None
    unit: str
    administrable: bool = Field(description="Whether the registry holds the name today.")


class RevisionItem(BaseModel):
    """One revision of the history, with its author, its reason and its changes against the revision before it."""

    revision: int
    created_at: str = Field(description="When the revision was appended, UTC, ISO 8601.")
    author: str | None = Field(description="The username of the author; null when unknown or when there is no account.")
    reason: str = Field(description="The reason stored with the revision; for a restore, it starts with "
                                    "`Restored from revision <n>`.")
    changes: list[RevisionChange]


class LlmRevisionList(BaseModel):
    """One page of the history, the newest revision first."""

    active: int | None = Field(description="The active revision (the newest); null when there is none.")
    revisions: list[RevisionItem]
    next_before: int | None = Field(description="Pass it as `before` for the next page; null on the last page.")


class LlmComparison(BaseModel):
    """The changes from one revision to another; revision 0 is the state before any revision."""

    from_revision: int
    to_revision: int
    changes: list[RevisionChange]
