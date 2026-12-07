"""Shared Pydantic output schemas and runtime dependency dataclasses."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from pydantic import BaseModel, Field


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


@dataclass
class InvestigationDeps:
    alert_info: dict[str, str]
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
