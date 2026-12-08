"""Typed domain models and internal UI protocol for the Telegram operator subsystem."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import BaseModel, Field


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


@dataclass(frozen=True)
class ApprovalOutcome:
    """Outcome of waiting for an operator's inline approval decision."""

    approved: bool
    message_id: int | None
    prompt_html: str
    reason: str


class OperatorUI(Protocol):
    """Internal seam between OperatorToolbox and TelegramOperator's live UI/approval state."""

    async def report_tool(self, deps: OperatorDeps, summary: str) -> None: ...

    async def request_approval(
        self, deps: OperatorDeps, title: str, target: str, body: str
    ) -> ApprovalOutcome: ...

    async def edit_message(self, chat_id: str, message_id: int | None, text_html: str) -> None: ...
