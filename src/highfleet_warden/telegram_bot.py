"""Telegram bot runtime built on python-telegram-bot for alerts, chat, and inline approvals."""

from __future__ import annotations

import asyncio
import contextlib
import html
import re
import secrets
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic_ai.messages import ModelMessage
from telegram import (
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    LinkPreviewOptions,
    Update,
)
from telegram.constants import ChatAction, ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CallbackQueryHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from highfleet_warden.config import Settings
from highfleet_warden.operator.models import (
    ApprovalDecision,
    ApproveCallback,
    OperatorReply,
    OperatorRunResult,
    ToolCallback,
)
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.triage.models import AlertSummary

_NO_PREVIEW = LinkPreviewOptions(is_disabled=True)
_MAX_MESSAGE_CHARS = 3900
_MAX_PREVIEW_CHARS = 2600
_CHAT_HISTORY_LIMIT = 12
_CHAT_IDLE_SECONDS = 24 * 60 * 60
_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9]*)[^>]*>")


@dataclass
class _PendingApproval:
    future: asyncio.Future[bool]
    user_id: str
    chat_id: int
    message_id: int
    prompt_html: str


@dataclass(frozen=True)
class _SendOutcome:
    """Result of one outbound send: a message id on success, else an error text."""

    message_id: int | None = None
    error: str | None = None


class ChatOutbox(Protocol):
    """Outbound chat operations TelegramRuntime needs."""

    async def send(
        self, chat_id: int | str, text_html: str, buttons: Sequence[tuple[str, str]] = ()
    ) -> int:
        """Send one HTML message; return its message id or raise on failure."""
        ...

    async def edit(self, chat_id: int | str, message_id: int, text_html: str) -> None: ...

    async def typing(self, chat_id: int | str) -> None: ...


class OperatorRunner(Protocol):
    """Callable contract matching Operator.run without importing the operator implementation."""

    async def __call__(
        self,
        prompt: str,
        *,
        message_history: Sequence[ModelMessage] = (),
        on_tool: ToolCallback | None = None,
        approve: ApproveCallback | None = None,
    ) -> OperatorRunResult: ...


class TelegramRuntime:
    """Manages the python-telegram-bot Application for alert delivery and interactive chat."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        run_operator: OperatorRunner | None = None,
        outbox: ChatOutbox | None = None,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._run_operator = run_operator
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._chat_history: dict[int, list[ModelMessage]] = {}
        self._chat_last_active: dict[int, float] = {}
        self._chat_locks: dict[int, asyncio.Lock] = {}
        self._app: Application[Any, Any, Any, Any, Any, Any] | None = None
        self._outbox: ChatOutbox | None = outbox

        if self._outbox is None and settings.telegram_bot_token:
            app = (
                ApplicationBuilder()
                .token(settings.telegram_bot_token)
                .concurrent_updates(True)
                .build()
            )
            app.add_handler(MessageHandler(filters.TEXT, self._on_text))
            app.add_handler(CallbackQueryHandler(self._on_callback_query))
            app.add_error_handler(self._on_error)
            self._app = app
            self._outbox = _BotOutbox(app)

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncGenerator[None, None]:
        """Start and cleanly shut down python-telegram-bot polling inside an async lifespan."""
        if self._app is None:
            yield
            return
        if not await self._start():
            yield
            return
        try:
            yield
        finally:
            for pending in self._pending_approvals.values():
                if not pending.future.done():
                    pending.future.set_result(False)
            await self._stop()

    async def send_alert(self, summary: AlertSummary) -> str | None:
        """Deliver one alert summary; return None on success or an error description."""
        target = self._settings.telegram_chat_id.strip()
        if not target:
            return "telegram not running"
        return (await self._send(target, format_alert_message(summary))).error

    async def handle_message(self, chat_id: int, user_id: str, text: str) -> None:
        """Handle one incoming chat message: commands and operator turns."""
        parts = text.split()
        if not parts:
            return
        command = parts[0].split("@")[0].lower()
        if command == "/whoami":
            authorized = "yes" if user_id in self._settings.telegram_allowed_user_ids else "no"
            await self._send(
                chat_id,
                f"<b>Your Telegram user ID:</b> <code>{html.escape(user_id)}</code>\n"
                f"<b>Authorized:</b> {authorized}",
            )
            return
        if user_id not in self._settings.telegram_allowed_user_ids:
            log_json("telegram_unauthorized", user_id=user_id, chat_id=chat_id)
            return
        if command == "/clear":
            async with self._chat_lock(chat_id):
                self._chat_history.pop(chat_id, None)
            await self._send(chat_id, "Cleared conversation history.")
            return
        run_operator = self._run_operator
        if run_operator is None:
            return
        self._prune_idle_chats()
        self._chat_last_active[chat_id] = time.monotonic()
        self._metrics.inc("telegram_commands_total")
        await self._typing(chat_id)
        async with self._chat_lock(chat_id):
            await self._run_turn(run_operator, text.strip(), chat_id, user_id)

    async def handle_callback(
        self,
        user_id: str,
        data: str,
        answer: Callable[[str], Awaitable[None]] | None = None,
    ) -> str:
        """Resolve one inline-button callback; return the toast text to answer with.

        When ``answer`` is provided, it runs before the prompt is edited so the
        callback toast reaches the user first.
        """
        toast: str
        pending: _PendingApproval | None = None
        status_text = ""
        if user_id not in self._settings.telegram_allowed_user_ids:
            log_json("telegram_callback_unauthorized", user_id=user_id, data=data[:64])
            toast = "Unauthorized."
        elif ":" not in data:
            toast = "Unknown action."
        else:
            action, approval_id = data.split(":", 1)
            candidate = self._pending_approvals.get(approval_id)
            if action not in ("approve", "deny"):
                toast = "Unknown action."
            elif candidate is None or candidate.future.done():
                toast = "Expired or already handled."
            elif candidate.user_id != user_id:
                toast = "Only the requester can approve this."
            else:
                approved = action == "approve"
                candidate.future.set_result(approved)
                pending = candidate
                status_text = "✅ Approved" if approved else "❌ Denied by user"
                toast = "Approved, running..." if approved else "Denied."
        if answer is not None:
            await answer(toast)
        if pending is not None:
            await self._try_edit(
                pending.chat_id,
                pending.message_id,
                f"{pending.prompt_html}\n\n<b>Status:</b> {status_text}",
            )
        return toast

    async def _start(self) -> bool:
        """Initialize and start polling, degrading gracefully when Telegram is unavailable."""
        if self._app is None:
            return False
        try:
            await self._app.initialize()
            await self._app.start()
            if self._app.updater is not None:
                await self._app.updater.start_polling(
                    allowed_updates=["message", "callback_query"],
                    bootstrap_retries=3,
                    error_callback=self._log_error,
                )
        except (TelegramError, RuntimeError) as exc:
            log_json("telegram_startup_error", error=str(exc))
            await self._stop()
            return False
        return True

    async def _stop(self) -> None:
        if self._app is None:
            return
        if self._app.updater is not None and self._app.updater.running:
            with contextlib.suppress(TelegramError, RuntimeError):
                await self._app.updater.stop()
        if self._app.running:
            with contextlib.suppress(TelegramError, RuntimeError):
                await self._app.stop()
        with contextlib.suppress(TelegramError, RuntimeError):
            await self._app.bot.shutdown()
        with contextlib.suppress(TelegramError, RuntimeError):
            await self._app.shutdown()

    async def _run_turn(
        self,
        run_operator: OperatorRunner,
        text: str,
        chat_id: int,
        user_id: str,
    ) -> None:
        history = self._chat_history.setdefault(chat_id, [])
        progress_msg_id: int | None = None
        tool_steps: list[str] = []

        async def _on_tool(summary: str) -> None:
            nonlocal progress_msg_id
            tool_steps.append(summary[:140])
            text_html = "<b>Working...</b>\n" + _format_tool_bullets(tool_steps)
            if progress_msg_id is None:
                progress_msg_id = (await self._send(chat_id, text_html)).message_id
            else:
                await self._try_edit(chat_id, progress_msg_id, text_html)
            await self._typing(chat_id)

        async def _approve(title: str, target: str, preview: str) -> ApprovalDecision:
            return await self._request_approval(chat_id, user_id, title, target, preview)

        try:
            result = await run_operator(
                text,
                message_history=tuple(history),
                on_tool=_on_tool,
                approve=_approve,
            )
        except Exception as exc:  # noqa: BLE001 - isolate operator agent failures per Telegram message
            await self._finalize_progress(chat_id, progress_msg_id, tool_steps)
            log_json("telegram_command_error", user_id=user_id, error=str(exc))
            await self._send(chat_id, f"<b>Error</b>\n{html.escape(str(exc)[:300])}")
            return

        await self._finalize_progress(chat_id, progress_msg_id, tool_steps)
        history.extend(result.new_messages)
        del history[:-_CHAT_HISTORY_LIMIT]
        await self._send(chat_id, format_operator_reply(result.reply))
        log_json(
            "telegram_command_handled",
            user_id=user_id,
            text=text[:200],
            headline=result.reply.headline,
        )

    async def _on_error(  # design: ignore[DESIGN004] - PTB error-handler signature, cannot inline
        self, _update: object, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        self._log_error(context.error)

    def _log_error(self, error: object) -> None:
        log_json("telegram_error", error=str(error))

    async def _on_text(  # design: ignore[DESIGN004] - PTB handler callback, thin by contract
        self, update: Update, _context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        message = update.effective_message
        chat = update.effective_chat
        user = update.effective_user
        if message is None or chat is None or user is None:
            return
        await self.handle_message(chat.id, str(user.id), message.text or "")

    async def _on_callback_query(  # design: ignore[DESIGN004] - PTB handler callback, thin by contract
        self, update: Update, _context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        query = update.callback_query
        if query is None or query.from_user is None:
            return

        async def _answer(text: str) -> None:
            try:
                await query.answer(text)
            except TelegramError as exc:
                log_json("telegram_callback_answer_error", error=str(exc))

        await self.handle_callback(str(query.from_user.id), query.data or "", _answer)

    async def _request_approval(
        self,
        chat_id: int,
        user_id: str,
        title: str,
        target: str,
        preview: str,
    ) -> ApprovalDecision:
        if self._outbox is None:
            return ApprovalDecision(approved=False, reason="error: telegram not configured")
        approval_id = secrets.token_hex(6)
        prompt_html = (
            f"<b>{html.escape(title)}</b> ({html.escape(target)})\n\n"
            f"<pre>{_truncate_html(html.escape(preview), _MAX_PREVIEW_CHARS)}</pre>"
        )
        buttons = (
            ("✅ Approve", f"approve:{approval_id}"),
            ("❌ Deny", f"deny:{approval_id}"),
        )
        sent = await self._send(chat_id, prompt_html, buttons)
        if sent.message_id is None:
            return ApprovalDecision(
                approved=False,
                reason=f"error: failed to send Telegram approval prompt ({sent.error})",
            )
        message_id = sent.message_id

        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()
        self._pending_approvals[approval_id] = _PendingApproval(
            future=future,
            user_id=user_id,
            chat_id=chat_id,
            message_id=message_id,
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
            await self._try_edit(
                chat_id,
                message_id,
                f"{prompt_html}\n\n<b>Status:</b> Timed out (not executed)",
            )
            log_json("telegram_approval_timeout", approval_id=approval_id, target=target)
            return ApprovalDecision(
                approved=False,
                reason=(
                    f"denied: approval timed out after "
                    f"{int(self._settings.approval_timeout_seconds)}s"
                ),
            )
        finally:
            self._pending_approvals.pop(approval_id, None)

        if not approved:
            self._metrics.inc("telegram_approvals_denied_total")
            log_json("telegram_approval_denied", approval_id=approval_id, target=target)
            return ApprovalDecision(approved=False, reason="denied by user")

        self._metrics.inc("telegram_approvals_granted_total")
        await self._typing(chat_id)
        return ApprovalDecision(approved=True)

    async def _finalize_progress(
        self, chat_id: int, message_id: int | None, tool_steps: list[str]
    ) -> None:
        if message_id is None or not tool_steps:
            return
        count = len(tool_steps)
        label = "1 tool call" if count == 1 else f"{count} tool calls"
        await self._try_edit(
            chat_id,
            message_id,
            f"<b>Tools run ({label})</b>\n" + _format_tool_bullets(tool_steps),
        )

    async def _send(
        self, chat_id: int | str, text_html: str, buttons: Sequence[tuple[str, str]] = ()
    ) -> _SendOutcome:
        """Send one message, counting success and failure exactly once."""
        outbox = self._outbox
        if outbox is None or (isinstance(outbox, _BotOutbox) and not outbox.active):
            return _SendOutcome(error="telegram not running")
        try:
            message_id = await outbox.send(chat_id, text_html, buttons)
        except (TelegramError, RuntimeError) as exc:
            self._metrics.inc("telegram_errors_total")
            log_json("telegram_send_error", chat_id=chat_id, error=str(exc))
            return _SendOutcome(error=str(exc))
        self._metrics.inc("telegram_sent_total")
        return _SendOutcome(message_id=message_id)

    async def _try_edit(self, chat_id: int, message_id: int, text_html: str) -> None:
        if self._outbox is None:
            return
        try:
            await self._outbox.edit(chat_id, message_id, text_html)
        except (TelegramError, RuntimeError) as exc:
            log_json(
                "telegram_edit_error", chat_id=chat_id, message_id=message_id, error=str(exc)
            )

    async def _typing(self, chat_id: int) -> None:
        if self._outbox is None:
            return
        try:
            await self._outbox.typing(chat_id)
        except (TelegramError, RuntimeError) as exc:
            log_json("telegram_typing_error", chat_id=chat_id, error=str(exc))

    def _chat_lock(self, chat_id: int) -> asyncio.Lock:
        lock = self._chat_locks.get(chat_id)
        if lock is None:
            lock = asyncio.Lock()
            self._chat_locks[chat_id] = lock
        return lock

    def _prune_idle_chats(self) -> None:
        """Drop history, idle locks, and activity stamps for chats older than the TTL."""
        now = time.monotonic()
        for chat_id, last_active in list(self._chat_last_active.items()):
            if now - last_active <= _CHAT_IDLE_SECONDS:
                continue
            lock = self._chat_locks.get(chat_id)
            if lock is not None and lock.locked():
                continue
            self._chat_history.pop(chat_id, None)
            self._chat_locks.pop(chat_id, None)
            self._chat_last_active.pop(chat_id, None)


class _BotOutbox:
    """Production ChatOutbox backed by a running python-telegram-bot Application."""

    def __init__(self, app: Application[Any, Any, Any, Any, Any, Any]) -> None:
        self._app = app

    @property
    def active(self) -> bool:
        """Whether the backing PTB application is polling."""
        return self._app.running

    async def send(
        self, chat_id: int | str, text_html: str, buttons: Sequence[tuple[str, str]] = ()
    ) -> int:
        if not self._app.running:
            raise RuntimeError("telegram not running")
        markup = (
            InlineKeyboardMarkup(
                [[InlineKeyboardButton(label, callback_data=data) for label, data in buttons]]
            )
            if buttons
            else None
        )
        sent = await self._app.bot.send_message(
            chat_id=chat_id,
            text=_truncate_html(text_html),
            parse_mode=ParseMode.HTML,
            link_preview_options=_NO_PREVIEW,
            reply_markup=markup,
        )
        return sent.message_id

    async def edit(self, chat_id: int | str, message_id: int, text_html: str) -> None:
        if not self._app.running:
            raise RuntimeError("telegram not running")
        await self._app.bot.edit_message_text(
            chat_id=chat_id,
            message_id=message_id,
            text=_truncate_html(text_html),
            parse_mode=ParseMode.HTML,
            link_preview_options=_NO_PREVIEW,
        )

    async def typing(self, chat_id: int | str) -> None:
        if not self._app.running:
            raise RuntimeError("telegram not running")
        await self._app.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return _truncate_html("\n\n".join(blocks))


def format_alert_message(summary: AlertSummary) -> str:
    """Render one alert summary as Telegram-safe HTML."""
    esc = html.escape
    badge = {"critical": "🔴", "warning": "🟡", "info": "🟢"}.get(
        summary.severity.lower(), "⚪"
    )
    header = f"{badge} <b>{esc(summary.alertname)}</b>"
    if summary.node:
        suffix = (
            f" / {esc(summary.target)}"
            if summary.target and summary.target != summary.node
            else ""
        )
        header += f"  ({esc(summary.node)}{suffix})"
    return "\n\n".join([header, *_format_body_blocks(summary)])


def _format_body_blocks(summary: AlertSummary) -> list[str]:
    """Render findings, outcome, and manual command blocks for one alert summary."""
    esc = html.escape
    blocks: list[str] = []
    if summary.headline:
        blocks.append(esc(summary.headline))
    bullets = [f"• {esc(finding)}" for finding in summary.findings]
    if bullets:
        blocks.append("<b>Findings</b>\n" + "\n".join(bullets))
    if summary.next_step:
        blocks.append(f"<b>Next step</b>\n{esc(summary.next_step)}")
    if summary.investigation_error:
        blocks.append(f"<b>Investigation failed</b>\n{esc(summary.investigation_error)}")
    note = f" ({esc(summary.decision_note)})" if summary.decision_note else ""
    if summary.outcome == "executed":
        blocks.append(
            f"<b>Auto-fixed</b>\nRan <code>{esc(summary.outcome_detail)}</code>{note}"
        )
    elif summary.outcome == "manual_required":
        blocks.append(f"<b>Status</b>\nNo automated action taken{note}")
    else:
        blocks.append(
            f"<b>Status</b>\n{esc(summary.outcome)}: {esc(summary.outcome_detail)}{note}"
        )
    if summary.manual_command:
        blocks.append(f"<b>Command</b>\n<pre>{esc(summary.manual_command)}</pre>")
    return blocks


def _format_tool_bullets(tool_steps: list[str]) -> str:
    return "\n".join(f"• <code>{html.escape(step)}</code>" for step in tool_steps[-12:])


def _truncate_html(text_html: str, limit: int = _MAX_MESSAGE_CHARS) -> str:
    if _utf16_len(text_html) <= limit:
        return text_html
    first = _trim_partial(_cut_to_units(text_html, limit))
    budget = limit - _utf16_len(_closing_tags(first))
    cut = _trim_partial(_cut_to_units(text_html, budget))
    return cut + _closing_tags(cut)


def _cut_to_units(text: str, budget: int) -> str:
    low, high = 0, len(text)
    while low < high:
        mid = (low + high + 1) // 2
        if _utf16_len(text[:mid]) <= budget:
            low = mid
        else:
            high = mid - 1
    return text[:low]


def _trim_partial(text: str) -> str:
    last_tag = text.rfind("<")
    if last_tag > text.rfind(">"):
        text = text[:last_tag]
    last_entity = text.rfind("&")
    if last_entity > text.rfind(";"):
        text = text[:last_entity]
    return text


def _closing_tags(text: str) -> str:
    stack: list[str] = []
    for match in _TAG_RE.finditer(text):
        closing, name = match.group(1), match.group(2).lower()
        if not closing:
            stack.append(name)
            continue
        for index in range(len(stack) - 1, -1, -1):
            if stack[index] == name:
                del stack[index:]
                break
    return "".join(f"</{name}>" for name in reversed(stack))


def _utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2
