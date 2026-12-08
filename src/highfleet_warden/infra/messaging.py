"""Transport-neutral alert delivery contracts shared by triage and chat transports."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class SendResult:
    """Outcome of delivering one alert message to a chat transport."""

    ok: bool
    message_id: int | None = None
    error: str | None = None


class AlertSender(Protocol):
    """Async callable that delivers one pre-rendered alert message to an operator chat."""

    async def __call__(
        self, message_html: str, chat_id: str | int | None = None
    ) -> SendResult: ...
