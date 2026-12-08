"""HTTP request and response schemas for the alert webhook and the FastAPI entrypoint."""

from __future__ import annotations

from pydantic import BaseModel, Field

from highfleet_warden.config import ALLOWED_ACTIONS, Settings


class WebhookAlert(BaseModel):
    """Single alert item parsed from an Alertmanager webhook payload."""

    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)


class WebhookPayload(BaseModel):
    """Alertmanager webhook request body."""

    alerts: list[WebhookAlert] = Field(default_factory=list)


class WebhookResponse(BaseModel):
    """Summary returned by POST /webhook."""

    accepted: int
    deduplicated: int


class HealthResponse(BaseModel):
    """Service status returned by GET /health."""

    status: str
    version: str
    agent_framework: str
    agent_model: str
    decision_api: str
    decision_model: str
    decision_configured: bool
    telegram_chat_enabled: bool
    telegram_bash_approval: bool
    cooldown_seconds: int
    allowed_actions: list[str]

    @classmethod
    def from_settings(cls, settings: Settings, version: str) -> HealthResponse:
        return cls(
            status="ok",
            version=version,
            agent_framework="pydantic-ai+monty",
            agent_model=settings.warden_model,
            decision_api=f"{settings.decision_api_url}/decisions",
            decision_model=settings.decision_model,
            decision_configured=bool(settings.ai_gateway_api_key),
            telegram_chat_enabled=settings.telegram_chat_enabled,
            telegram_bash_approval=True,
            cooldown_seconds=settings.cooldown_seconds,
            allowed_actions=list(ALLOWED_ACTIONS),
        )
