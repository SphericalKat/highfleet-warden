"""Transport-neutral alert delivery result shared by triage and chat transports."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SendResult:
    """Outcome of delivering one alert message to a chat transport."""

    ok: bool
    message_id: int | None = None
    error: str | None = None
