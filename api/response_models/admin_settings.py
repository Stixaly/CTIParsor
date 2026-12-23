"""Response models of the administrable settings (GET and PUT /api/settings/llm, the preview, #1447, #1448,
ADR-0148, ADR-0149)."""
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
    applies: Literal["next_analysis"]


class LlmSettingsResponse(BaseModel):
    """The active revision (null: none, the deployment's values apply) and the settings."""

    revision: int | None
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
    warnings: list[SettingWarning]
    provider: ProviderState
