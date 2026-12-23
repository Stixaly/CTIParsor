"""Response models of the administrable settings (GET /api/settings/llm, #1447, ADR-0148)."""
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
