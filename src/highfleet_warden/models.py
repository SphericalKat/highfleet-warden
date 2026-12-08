"""Shared Pydantic output schemas and runtime dependency dataclasses."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from pydantic import BaseModel, Field


@dataclass(frozen=True)
class AlertFingerprint:
    """Stable deduplication key for a firing Alertmanager alert."""

    alertname: str
    node: str
    instance: str
    vmid: str
    unit: str


class WebhookAlert(BaseModel):
    """Single alert item parsed from an Alertmanager webhook payload."""

    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)


class WebhookPayload(BaseModel):
    """Alertmanager webhook request body."""

    alerts: list[WebhookAlert] = Field(default_factory=list)


class FiringAlert(BaseModel):
    """Normalized firing alert parsed once at the webhook boundary."""

    alertname: str = "UnknownAlert"
    severity: str = "warning"
    instance: str = ""
    node: str = ""
    vmid: str = ""
    unit: str = ""
    container: str = ""
    summary: str = ""
    description: str = ""

    @property
    def fingerprint(self) -> AlertFingerprint:
        return AlertFingerprint(
            alertname=self.alertname,
            node=self.node,
            instance=self.instance,
            vmid=self.vmid,
            unit=self.unit,
        )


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


@dataclass(frozen=True)
class SSHExecOptions:
    """Execution options for SSHClient commands."""

    timeout_seconds: float = 15.0
    use_bash: bool = False
    stdin_bytes: bytes | None = None
    strip_output: bool = True


@dataclass(frozen=True)
class SSHResult:
    """Typed result of an SSH command execution."""

    returncode: int
    stdout: str
    stderr: str


class DecisionResult(BaseModel):
    """Calibrated safety and action probabilities from the Decisions API."""

    model: str = ""
    action: str = "none"
    action_probability: float = 0.0
    action_confidence: float = 0.0
    is_safe_probability: float = 0.0


class RemediationResult(BaseModel):
    """Outcome of attempting an allowlisted auto-remediation action."""

    status: str
    reason: str = ""
    action: str = ""
    node: str = ""
    target: str = ""
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str = ""


class InvestigationReport(BaseModel):
    """Human-readable investigation findings produced by the alert investigation agent."""

    headline: str = Field(
        description="One short, plain-English sentence stating what happened and whether it is a real issue."
    )
    key_findings: list[str] = Field(
        default_factory=list,
        description="2 to 4 short, scannable bullet points (under 15 words each) with the most useful facts. No raw query echoes or log walls.",
    )
    next_step: str = Field(
        default="",
        description="One short sentence telling the human what to do next, or empty if nothing is needed.",
    )
    target_node: str = Field(
        default="",
        description="Affected Proxmox node name if applicable, else empty.",
    )
    target_unit: str = Field(
        default="",
        description="Affected systemd unit name without .service suffix if applicable, else empty.",
    )
    target_vmid: str = Field(
        default="",
        description="Affected numeric Proxmox VMID if applicable, else empty.",
    )
    target_container: str = Field(
        default="",
        description="Affected Docker container name inside an LXC if applicable, else empty.",
    )
    manual_command: str = Field(
        default="",
        description="Exact safe shell command for the operator if human intervention is needed.",
    )


class OperatorReply(BaseModel):
    """Concise, scannable Telegram reply from the interactive operator agent."""

    headline: str = Field(
        description="One crisp sentence answering the user or confirming what was done."
    )
    details: list[str] = Field(
        default_factory=list,
        description="Up to 5 short scannable bullet points (under 18 words each). No walls of text, no em dashes.",
    )


class AlertTriageRecord(BaseModel):
    """Structured audit record for a triaged firing alert."""

    alert: FiringAlert
    investigation: InvestigationReport | None
    agent_error: str | None
    decision: DecisionResult | None
    decision_error: str | None
    action: RemediationResult
    telegram_sent: bool
    telegram_error: str | None


@dataclass(frozen=True)
class ApprovalPromptResult:
    """Result of sending an inline approval prompt to Telegram."""

    ok: bool
    message_id: int | None
    error: str | None


@dataclass(frozen=True)
class ApprovalOutcome:
    """Outcome of waiting for an operator's inline approval decision."""

    approved: bool
    message_id: int | None
    prompt_html: str
    reason: str


class TelegramUser(BaseModel):
    """Subset of Telegram User fields used for authorization."""

    id: int = 0


class TelegramChat(BaseModel):
    """Subset of Telegram Chat fields used for routing replies."""

    id: int = 0


class TelegramMessage(BaseModel):
    """Subset of Telegram Message fields parsed from getUpdates."""

    message_id: int = 0
    chat: TelegramChat = Field(default_factory=TelegramChat)
    from_user: TelegramUser = Field(default_factory=TelegramUser, alias="from")
    text: str = ""

    model_config = {"populate_by_name": True}


class TelegramCallbackQuery(BaseModel):
    """Subset of Telegram CallbackQuery fields parsed from getUpdates."""

    id: str = ""
    from_user: TelegramUser = Field(default_factory=TelegramUser, alias="from")
    data: str = ""
    message: TelegramMessage | None = None

    model_config = {"populate_by_name": True}


class TelegramUpdate(BaseModel):
    """Single update returned by Telegram Bot API getUpdates."""

    update_id: int
    message: TelegramMessage | None = None
    callback_query: TelegramCallbackQuery | None = None


@dataclass
class InvestigationDeps:
    alert: FiringAlert
    collected_evidence: list[str]


@dataclass
class OperatorDeps:
    chat_id: str
    user_id: str
    progress_msg_id: int | None = None
    tool_steps: list[str] = field(default_factory=list)


@dataclass
class PendingApproval:
    future: asyncio.Future[bool]
    user_id: str
    chat_id: str
    message_id: int | None
    prompt_html: str
    target: str
    command: str
