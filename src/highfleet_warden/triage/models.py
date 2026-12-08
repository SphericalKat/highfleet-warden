"""Typed domain models for the alert triage subsystem."""

from __future__ import annotations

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


@dataclass
class InvestigationDeps:
    alert: FiringAlert
    collected_evidence: list[str]
