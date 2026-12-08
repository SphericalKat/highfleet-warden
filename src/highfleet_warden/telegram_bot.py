"""Telegram bot runtime built on python-telegram-bot for alerts, chat, and inline approvals."""

from __future__ import annotations

import asyncio
import contextlib
import html
import secrets
from collections.abc import AsyncGenerator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions, Update
from telegram.constants import ChatAction, ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from highfleet_warden.config import Settings
from highfleet_warden.operator.models import (
    ApproveCallback,
    ChatTurn,
    OperatorReply,
    ToolCallback,
)
from highfleet_warden.telemetry import MetricsRegistry, log_json

_NO_PREVIEW = LinkPreviewOptions(is_disabled=True)


@dataclass(frozen=True)
class SendResult:
    """Outcome of sending a Telegram message."""

    ok: bool
    message_id: int | None = None
    error: str | None = None


@dataclass
class _PendingApproval:
    future: asyncio.Future[bool]
    user_id: str
    chat_id: int
    message_id: int
    prompt_html: str


class OperatorRunner(Protocol):
    """Callable contract matching Operator.run without importing the operator implementation."""

    async def __call__(
        self,
        prompt: str,
        *,
        history: Sequence[ChatTurn] = (),
        on_tool: ToolCallback | None = None,
        approve: ApproveCallback | None = None,
    ) -> OperatorReply: ...


class TelegramRuntime:
    """Manages the python-telegram-bot Application for alert delivery and interactive chat."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        run_operator: OperatorRunner | None = None,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._run_operator = run_operator
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._chat_history: dict[int, list[ChatTurn]] = {}
        self._app: Application[Any, Any, Any, Any, Any, Any] | None = None

        if settings.telegram_bot_token:
            app = (
                ApplicationBuilder()
                .token(settings.telegram_bot_token)
                .concurrent_updates(True)
                .build()
            )
            app.add_handler(CommandHandler(["whoami", "clear"], self._on_command))
            app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self._on_message))
            app.add_handler(CallbackQueryHandler(self._on_callback_query))
            self._app = app

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncGenerator[None, None]:
        """Start and cleanly shut down python-telegram-bot polling inside an async lifespan."""
        if self._app is None:
            yield
            return
        await self._app.initialize()
        await self._app.start()
        if self._app.updater is not None:
            await self._app.updater.start_polling(allowed_updates=["message", "callback_query"])
        try:
            yield
        finally:
            if self._app.updater is not None and self._app.updater.running:
                await self._app.updater.stop()
            await self._app.stop()
            await self._app.shutdown()

    async def send_message(self, message_html: str, chat_id: str | int | None = None) -> SendResult:
        target = chat_id if chat_id is not None else self._settings.telegram_chat_id.strip()
        if self._app is None or not target:
            return SendResult(ok=False, error="telegram not configured")
        try:
            sent = await self._app.bot.send_message(
                chat_id=target,
                text=message_html[:3900],
                parse_mode=ParseMode.HTML,
                link_preview_options=_NO_PREVIEW,
            )
            self._metrics.inc("telegram_sent_total")
            return SendResult(ok=True, message_id=sent.message_id)
        except TelegramError as exc:
            self._metrics.inc("telegram_errors_total")
            return SendResult(ok=False, error=str(exc))

    async def _on_command(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        if (
            update.effective_message is None
            or update.effective_chat is None
            or update.effective_user is None
        ):
            return
        cmd = (update.effective_message.text or "").split()[0].split("@")[0]
        user_id = str(update.effective_user.id)
        chat_id = update.effective_chat.id

        if cmd == "/whoami":
            authorized = "yes" if user_id in self._settings.telegram_allowed_user_ids else "no"
            await self.send_message(
                f"<b>Your Telegram user ID:</b> <code>{html.escape(user_id)}</code>\n"
                f"<b>Authorized:</b> {authorized}",
                chat_id=chat_id,
            )
            return

        if user_id not in self._settings.telegram_allowed_user_ids:
            log_json("telegram_unauthorized", user_id=user_id, chat_id=chat_id)
            return

        if cmd == "/clear":
            self._chat_history.pop(chat_id, None)
            await self.send_message("Cleared conversation history.", chat_id=chat_id)

    async def _on_message(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        if (
            self._app is None
            or self._run_operator is None
            or update.effective_message is None
            or update.effective_chat is None
            or update.effective_user is None
        ):
            return
        text = (update.effective_message.text or "").strip()
        if not text:
            return

        chat_id = update.effective_chat.id
        user_id = str(update.effective_user.id)
        if user_id not in self._settings.telegram_allowed_user_ids:
            log_json("telegram_unauthorized", user_id=user_id, chat_id=chat_id)
            return

        self._metrics.inc("telegram_commands_total")
        await self._send_typing(chat_id)

        history = self._chat_history.setdefault(chat_id, [])
        progress_msg_id: int | None = None
        tool_steps: list[str] = []

        async def _on_tool(summary: str) -> None:
            nonlocal progress_msg_id
            tool_steps.append(summary[:140])
            lines = [f"• <code>{html.escape(step)}</code>" for step in tool_steps[-12:]]
            text_html = "<b>Working...</b>\n" + "\n".join(lines)
            if progress_msg_id is None:
                res = await self.send_message(text_html, chat_id=chat_id)
                if res.ok and res.message_id is not None:
                    progress_msg_id = res.message_id
            else:
                await self._edit_message(chat_id, progress_msg_id, text_html)
            await self._send_typing(chat_id)

        async def _approve(title: str, target: str, preview: str) -> tuple[bool, str]:
            return await self._request_approval(chat_id, user_id, title, target, preview)

        try:
            reply = await self._run_operator(
                text,
                history=tuple(history),
                on_tool=_on_tool,
                approve=_approve,
            )
            await self._finalize_progress(chat_id, progress_msg_id, tool_steps)
            history.append(ChatTurn(role="user", content=text[:500]))
            history.append(ChatTurn(role="assistant", content=reply.headline[:500]))
            del history[:-10]
            await self.send_message(format_operator_reply(reply), chat_id=chat_id)
            log_json(
                "telegram_command_handled",
                user_id=user_id,
                text=text[:200],
                headline=reply.headline,
            )
        except Exception as exc:  # noqa: BLE001 - isolate operator agent failures per Telegram message
            await self._finalize_progress(chat_id, progress_msg_id, tool_steps)
            log_json("telegram_command_error", user_id=user_id, error=str(exc))
            await self.send_message(
                f"<b>Error</b>\n{html.escape(str(exc)[:300])}", chat_id=chat_id
            )

    async def _on_callback_query(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if query is None or query.from_user is None:
            return
        user_id = str(query.from_user.id)
        data = query.data or ""

        if user_id not in self._settings.telegram_allowed_user_ids:
            await query.answer("Unauthorized.")
            log_json("telegram_callback_unauthorized", user_id=user_id, data=data[:64])
            return

        if ":" not in data:
            await query.answer("Unknown action.")
            return

        action, approval_id = data.split(":", 1)
        if action not in ("approve", "deny"):
            await query.answer("Unknown action.")
            return

        pending = self._pending_approvals.get(approval_id)
        if pending is None or pending.future.done():
            await query.answer("Expired or already handled.")
            return

        if pending.user_id != user_id:
            await query.answer("Only the requester can approve this.")
            return

        approved = action == "approve"
        pending.future.set_result(approved)
        await query.answer("Approved, running..." if approved else "Denied.")
        status_text = "✅ Approved" if approved else "❌ Denied by user"
        await self._edit_message(
            pending.chat_id,
            pending.message_id,
            f"{pending.prompt_html}\n\n<b>Status:</b> {status_text}",
        )

    async def _request_approval(
        self,
        chat_id: int,
        user_id: str,
        title: str,
        target: str,
        preview: str,
    ) -> tuple[bool, str]:
        if self._app is None:
            return False, "error: telegram not configured"
        approval_id = secrets.token_hex(6)
        prompt_html = (
            f"<b>{html.escape(title)}</b> ({html.escape(target)})\n\n"
            f"<pre>{html.escape(preview[:3000])}</pre>"
        )
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("✅ Approve", callback_data=f"approve:{approval_id}"),
                    InlineKeyboardButton("❌ Deny", callback_data=f"deny:{approval_id}"),
                ]
            ]
        )
        try:
            sent = await self._app.bot.send_message(
                chat_id=chat_id,
                text=prompt_html,
                parse_mode=ParseMode.HTML,
                link_preview_options=_NO_PREVIEW,
                reply_markup=keyboard,
            )
            self._metrics.inc("telegram_sent_total")
        except TelegramError as exc:
            self._metrics.inc("telegram_errors_total")
            return False, f"error: failed to send Telegram approval prompt ({exc})"

        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()
        self._pending_approvals[approval_id] = _PendingApproval(
            future=future,
            user_id=user_id,
            chat_id=chat_id,
            message_id=sent.message_id,
            prompt_html=prompt_html,
        )
        log_json(
            "telegram_approval_requested",
            approval_id=approval_id,
            user_id=user_id,
            title=title,
            target=target,
        )
        try:
            approved = await asyncio.wait_for(
                future, timeout=self._settings.approval_timeout_seconds
            )
        except TimeoutError:
            self._metrics.inc("telegram_approvals_denied_total")
            await self._edit_message(
                chat_id,
                sent.message_id,
                f"{prompt_html}\n\n<b>Status:</b> Timed out (not executed)",
            )
            log_json("telegram_approval_timeout", approval_id=approval_id, target=target)
            return False, f"denied: approval timed out after {int(self._settings.approval_timeout_seconds)}s"
        finally:
            self._pending_approvals.pop(approval_id, None)

        if not approved:
            self._metrics.inc("telegram_approvals_denied_total")
            log_json("telegram_approval_denied", approval_id=approval_id, target=target)
            return False, "denied by user"

        self._metrics.inc("telegram_approvals_granted_total")
        await self._send_typing(chat_id)
        return True, ""

    async def _finalize_progress(
        self, chat_id: int, message_id: int | None, tool_steps: list[str]
    ) -> None:
        if message_id is None or not tool_steps:
            return
        lines = [f"• <code>{html.escape(step)}</code>" for step in tool_steps[-12:]]
        count = len(tool_steps)
        label = "1 tool call" if count == 1 else f"{count} tool calls"
        await self._edit_message(
            chat_id, message_id, f"<b>Tools run ({label})</b>\n" + "\n".join(lines)
        )

    async def _edit_message(self, chat_id: int, message_id: int, text_html: str) -> None:
        if self._app is None:
            return
        try:
            await self._app.bot.edit_message_text(
                chat_id=chat_id,
                message_id=message_id,
                text=text_html[:3900],
                parse_mode=ParseMode.HTML,
                link_preview_options=_NO_PREVIEW,
            )
        except TelegramError as exc:
            log_json("telegram_edit_error", chat_id=chat_id, message_id=message_id, error=str(exc))

    async def _send_typing(self, chat_id: int) -> None:
        if self._app is None:
            return
        try:
            await self._app.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
        except TelegramError as exc:
            log_json("telegram_typing_error", chat_id=chat_id, error=str(exc))


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return "\n\n".join(blocks)[:3900]
