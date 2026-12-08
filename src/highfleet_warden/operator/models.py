"""Typed domain models for the transport-agnostic SRE operator."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from pydantic import BaseModel, Field

ToolCallback = Callable[[str], Awaitable[None]]


@dataclass(frozen=True)
class ApprovalDecision:
    """Typed operator approval outcome: whether the action ran and why not."""

    approved: bool
    reason: str = ""


ApproveCallback = Callable[[str, str, str], Awaitable[ApprovalDecision]]


@dataclass(frozen=True)
class ChatTurn:
    """Single message in an operator conversation history."""

    role: str
    content: str


class OperatorReply(BaseModel):
    """Concise, scannable reply from the interactive SRE operator agent."""

    headline: str = Field(
        description="One crisp sentence answering the user or confirming what was done."
    )
    details: list[str] = Field(
        default_factory=list,
        description="Up to 5 short scannable bullet points (under 18 words each). No walls of text, no em dashes.",
    )


@dataclass
class OperatorDeps:
    """Per-run callbacks injected into the operator agent's Monty toolbox."""

    on_tool: ToolCallback | None = None
    approve: ApproveCallback | None = None
