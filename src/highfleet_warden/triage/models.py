"""Typed domain models for the alert triage subsystem."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field


@dataclass(frozen=True)
class AlertFingerprint:
    """Stable deduplication key for a firing Alertmanager alert."""

    alertname: str
    node: str
    instance: str
    vmid: str
    unit: str


class FiringAlert(BaseModel):
    """Normalized firing alert parsed once at the webhook seam."""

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


class DecisionResult(BaseModel):
    """Calibrated safety and action probabilities from the Decisions API."""

    model: str = ""
    action: str = "none"
    action_probability: float = 0.0
    action_confidence: float = 0.0
    is_safe_probability: float = 0.0


class RemediationResult(BaseModel):
    """Outcome of attempting an allowlisted auto-remediation action."""

    status: Literal["executed", "blocked", "failed", "skipped", "manual_required"]
    reason: str = ""
    action: str = ""
    node: str = ""
    target: str = ""
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str = ""


@dataclass(frozen=True)
class AlertSummary:
    """Transport-neutral view of one triaged alert for chat delivery."""

    alertname: str
    severity: str
    node: str
    target: str
    headline: str
    findings: tuple[str, ...]
    next_step: str
    investigation_error: str
    outcome: str
    outcome_detail: str
    decision_note: str
    manual_command: str


Notify = Callable[[AlertSummary], Awaitable[str | None]]
"""Deliver one alert summary; return None on success or an error description."""


class AlertTriageRecord(BaseModel):
    """Structured audit record for a triaged firing alert."""

    alert: FiringAlert
    investigation: InvestigationReport | None
    agent_error: str | None
    decision: DecisionResult | None
    decision_error: str | None
    action: RemediationResult
    notified: bool
    notify_error: str | None

    def to_summary(self) -> AlertSummary:
        """Flatten this record into the summary a chat transport renders."""
        alert, report, action = self.alert, self.investigation, self.action
        decision_note = ""
        if self.decision is not None:
            pct = round(self.decision.action_probability * 100)
            decision_note = f"{self.decision.action}, {pct}%"
        elif self.decision_error:
            decision_note = f"decision error: {self.decision_error[:120]}"
        if action.status == "executed":
            outcome_detail = f"{action.action} on {action.node}/{action.target}"
        else:
            outcome_detail = action.reason or action.error or action.status
        return AlertSummary(
            alertname=alert.alertname,
            severity=alert.severity,
            node=alert.node,
            target=alert.vmid or alert.unit or alert.node or alert.instance,
            headline=report.headline if report else alert.summary,
            findings=tuple(f.strip() for f in report.key_findings[:4] if f.strip())
            if report
            else (),
            next_step=report.next_step if report else "",
            investigation_error="" if report else (self.agent_error or "")[:240],
            outcome=action.status,
            outcome_detail=outcome_detail,
            decision_note=decision_note,
            manual_command=report.manual_command
            if report and action.status != "executed"
            else "",
        )


@dataclass
class InvestigationDeps:
    alert: FiringAlert
    collected_evidence: list[str]
