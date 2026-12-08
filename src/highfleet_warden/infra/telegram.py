"""Stateless Telegram Bot API HTTP transport."""

from __future__ import annotations

from dataclasses import dataclass

import httpx
from pydantic import BaseModel, Field, ValidationError

from highfleet_warden.config import Settings
from highfleet_warden.telemetry import MetricsRegistry, log_json


@dataclass(frozen=True)
class SendResult:
    """Result of sending a Telegram message or approval prompt."""

    ok: bool
    message_id: int | None = None
    error: str | None = None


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


class TelegramBot:
    """Thin async HTTP client for Telegram Bot API endpoints."""

    def __init__(self, settings: Settings, metrics: MetricsRegistry) -> None:
        self._settings = settings
        self._metrics = metrics
        self._base_url = f"https://api.telegram.org/bot{settings.telegram_bot_token}"

    async def send_message(self, message_html: str, chat_id: str | None = None) -> SendResult:
        target_chat = (chat_id or self._settings.telegram_chat_id).strip()
        if not self._settings.telegram_bot_token or not target_chat:
            return SendResult(ok=False, error="telegram not configured")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{self._base_url}/sendMessage",
                    json={
                        "chat_id": target_chat,
                        "text": message_html[:3900],
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                )
                resp.raise_for_status()
                msg_id = resp.json().get("result", {}).get("message_id")
                self._metrics.inc("telegram_sent_total")
                return SendResult(ok=True, message_id=int(msg_id) if msg_id is not None else None)
        except (httpx.HTTPError, ValueError) as exc:
            self._metrics.inc("telegram_errors_total")
            return SendResult(ok=False, error=str(exc))

    async def send_approval_prompt(
        self, chat_id: str, prompt_html: str, approval_id: str
    ) -> SendResult:
        if not self._settings.telegram_bot_token or not chat_id:
            return SendResult(ok=False, error="telegram not configured")
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{self._base_url}/sendMessage",
                    json={
                        "chat_id": chat_id,
                        "text": prompt_html,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                        "reply_markup": {
                            "inline_keyboard": [
                                [
                                    {"text": "✅ Approve", "callback_data": f"approve:{approval_id}"},
                                    {"text": "❌ Deny", "callback_data": f"deny:{approval_id}"},
                                ]
                            ]
                        },
                    },
                )
                resp.raise_for_status()
                msg_id = resp.json().get("result", {}).get("message_id")
                self._metrics.inc("telegram_sent_total")
                return SendResult(ok=True, message_id=int(msg_id) if msg_id is not None else None)
        except (httpx.HTTPError, ValueError) as exc:
            self._metrics.inc("telegram_errors_total")
            return SendResult(ok=False, error=str(exc))

    async def edit_message(self, chat_id: str, message_id: int | None, text_html: str) -> None:
        if not self._settings.telegram_bot_token or not chat_id or message_id is None:
            return
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                await client.post(
                    f"{self._base_url}/editMessageText",
                    json={
                        "chat_id": chat_id,
                        "message_id": message_id,
                        "text": text_html[:3900],
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                        "reply_markup": {"inline_keyboard": []},
                    },
                )
        except httpx.HTTPError as exc:
            log_json("telegram_edit_error", chat_id=chat_id, message_id=message_id, error=str(exc))

    async def send_typing(self, chat_id: str) -> None:
        if not self._settings.telegram_bot_token:
            return
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    f"{self._base_url}/sendChatAction",
                    json={"chat_id": chat_id, "action": "typing"},
                )
        except httpx.HTTPError as exc:
            log_json("telegram_typing_error", chat_id=chat_id, error=str(exc))

    async def answer_callback(self, callback_query_id: str, text: str) -> None:
        if not self._settings.telegram_bot_token or not callback_query_id:
            return
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    f"{self._base_url}/answerCallbackQuery",
                    json={"callback_query_id": callback_query_id, "text": text[:180]},
                )
        except httpx.HTTPError as exc:
            log_json("telegram_callback_answer_error", error=str(exc))

    async def get_updates(
        self, client: httpx.AsyncClient, offset: int
    ) -> list[TelegramUpdate]:
        resp = await client.get(
            f"{self._base_url}/getUpdates",
            params={
                "offset": offset,
                "timeout": 25,
                "allowed_updates": '["message","callback_query"]',
            },
        )
        resp.raise_for_status()
        updates: list[TelegramUpdate] = []
        for raw in resp.json().get("result", []):
            try:
                updates.append(TelegramUpdate.model_validate(raw))
            except ValidationError as exc:
                log_json("telegram_update_parse_error", error=str(exc))
        return updates
