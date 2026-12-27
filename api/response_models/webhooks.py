"""Response models of api/routes/webhooks.py (#684, ADR-0157)."""
from datetime import datetime
from typing import Literal

from pydantic import Field

from api.response_models import Response as ApiResponse


class WebhookRecord(ApiResponse):
    """One administered webhook destination.  The signing key is never part of it."""

    name: str
    url: str
    key_id: str = Field(description="The key of WEBHOOK_KEYS_FILE that signs its deliveries.")
    events: list[str]
    created_at: str
    updated_at: str


class DeliveryRecord(ApiResponse):
    """One event at one destination."""

    event_id: str = Field(description="The same at each attempt: the receiver drops an event it has already seen.")
    event_type: str
    job_id: str
    occurred_at: datetime
    state: Literal["pending", "delivered", "dead"]
    attempts: int
    next_attempt_at: datetime | None = Field(description="None once the delivery is over.")
    http_status: int | None
    error: str | None
    updated_at: datetime


class ReplayResult(ApiResponse):
    """POST /api/webhooks/{name}/replay."""

    queued: int = Field(description="The dead deliveries that will be sent again.")
