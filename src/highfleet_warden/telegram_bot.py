"""Telegram bot runtime built on python-telegram-bot for alerts, chat, and inline approvals."""

from __future__ import annotations

import asyncio
import contextlib
import html
import re
import secrets
import time
from collections.abc import AsyncGenerator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from pydantic_ai.messages import ModelMessage
from telegram import (
    CallbackQuery,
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
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from highfleet_warden.config import Settings
from highfleet_warden.infra.messaging import SendResult
from highfleet_warden.operator.models import (
    ApprovalDecision,
    ApproveCallback,
    OperatorReply,
    OperatorRunResult,
    ToolCallback,
)
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.triage.models import (
    AlertTriageRecord,
    DecisionResult,
    FiringAlert,
    InvestigationReport,
    RemediationResult,
)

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
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._run_operator = run_operator
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._chat_history: dict[int, list[ModelMessage]] = {}
        self._chat_last_active: dict[int, float] = {}
        self._chat_locks: dict[int, asyncio.Lock] = {}
        self._app: Application[Any, Any, Any, Any, Any, Any] | None = None

        if settings.telegram_bot_token:
            app = (
                ApplicationBuilder()
                .token(settings.telegram_bot_token)
                .concurrent_updates(True)
                .build()
            )
            app.add_handler(CommandHandler("whoami", self._on_command))
            app.add_handler(CommandHandler("clear", self._on_command))
            app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self._on_message))
            app.add_handler(CallbackQueryHandler(self._on_callback_query))
            app.add_error_handler(self._on_error)
            self._app = app

    @contextlib.asynccontextmanager
    async def running(self, _app: object = None) -> AsyncGenerator[None, None]:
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

    async def send_message(
        self,
        message_html: str,
        chat_id: str | int | None = None,
        *,
        reply_markup: InlineKeyboardMarkup | None = None,
    ) -> SendResult:
        target = chat_id if chat_id is not None else self._settings.telegram_chat_id.strip()
        if self._app is None or not self._app.running or not target:
            return SendResult(ok=False, error="telegram not running")
        try:
            sent = await self._app.bot.send_message(
                chat_id=target,
                text=_truncate_html(message_html),
                parse_mode=ParseMode.HTML,
                link_preview_options=_NO_PREVIEW,
                reply_markup=reply_markup,
            )
        except (TelegramError, RuntimeError) as exc:
            self._metrics.inc("telegram_errors_total")
            return SendResult(ok=False, error=str(exc))
        self._metrics.inc("telegram_sent_total")
        return SendResult(ok=True, message_id=sent.message_id)

    async def send_alert(self, record: AlertTriageRecord) -> SendResult:
        """Render a triage record and deliver it to the configured operator chat."""
        return await self.send_message(format_alert_message(record))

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

    async def _on_error(  # design: ignore[DESIGN004] - PTB error-handler signature, cannot inline
        self, _update: object, context: ContextTypes.DEFAULT_TYPE
    ) -> None:
        self._log_error(context.error)

    def _log_error(self, error: object) -> None:
        log_json("telegram_error", error=str(error))

    async def _on_command(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        if (
            update.effective_message is None
            or update.effective_chat is None
            or update.effective_user is None
        ):
            return
        parts = (update.effective_message.text or "").split()
        if not parts:
            return
        cmd = parts[0].split("@")[0].lower()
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
            async with self._chat_lock(chat_id):
                self._chat_history.pop(chat_id, None)
            await self.send_message("Cleared conversation history.", chat_id=chat_id)

    async def _on_message(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        run_operator = self._run_operator
        if (
            self._app is None
            or run_operator is None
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

        self._prune_idle_chats()
        self._chat_last_active[chat_id] = time.monotonic()
        self._metrics.inc("telegram_commands_total")
        await self._send_typing(chat_id)
        async with self._chat_lock(chat_id):
            await self._run_turn(run_operator, text, chat_id, user_id)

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
                res = await self.send_message(text_html, chat_id=chat_id)
                if res.ok and res.message_id is not None:
                    progress_msg_id = res.message_id
            else:
                await self._edit_message(chat_id, progress_msg_id, text_html)
            await self._send_typing(chat_id)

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
            await self.send_message(
                f"<b>Error</b>\n{html.escape(str(exc)[:300])}", chat_id=chat_id
            )
            return

        await self._finalize_progress(chat_id, progress_msg_id, tool_steps)
        history.extend(result.new_messages)
        del history[:-_CHAT_HISTORY_LIMIT]
        await self.send_message(format_operator_reply(result.reply), chat_id=chat_id)
        log_json(
            "telegram_command_handled",
            user_id=user_id,
            text=text[:200],
            headline=result.reply.headline,
        )

    async def _on_callback_query(self, update: Update, _context: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        if query is None or query.from_user is None:
            return
        user_id = str(query.from_user.id)
        data = query.data or ""

        if user_id not in self._settings.telegram_allowed_user_ids:
            await self._answer_callback(query, "Unauthorized.")
            log_json("telegram_callback_unauthorized", user_id=user_id, data=data[:64])
            return

        if ":" not in data:
            await self._answer_callback(query, "Unknown action.")
            return

        action, approval_id = data.split(":", 1)
        if action not in ("approve", "deny"):
            await self._answer_callback(query, "Unknown action.")
            return

        pending = self._pending_approvals.get(approval_id)
        if pending is None or pending.future.done():
            await self._answer_callback(query, "Expired or already handled.")
            return

        if pending.user_id != user_id:
            await self._answer_callback(query, "Only the requester can approve this.")
            return

        approved = action == "approve"
        pending.future.set_result(approved)
        await self._answer_callback(query, "Approved, running..." if approved else "Denied.")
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
    ) -> ApprovalDecision:
        if self._app is None:
            return ApprovalDecision(approved=False, reason="error: telegram not configured")
        approval_id = secrets.token_hex(6)
        prompt_html = (
            f"<b>{html.escape(title)}</b> ({html.escape(target)})\n\n"
            f"<pre>{_truncate_html(html.escape(preview), _MAX_PREVIEW_CHARS)}</pre>"
        )
        keyboard = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("✅ Approve", callback_data=f"approve:{approval_id}"),
                    InlineKeyboardButton("❌ Deny", callback_data=f"deny:{approval_id}"),
                ]
            ]
        )
        sent = await self.send_message(prompt_html, chat_id=chat_id, reply_markup=keyboard)
        if not sent.ok or sent.message_id is None:
            return ApprovalDecision(
                approved=False,
                reason=f"error: failed to send Telegram approval prompt ({sent.error})",
            )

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
        await self._send_typing(chat_id)
        return ApprovalDecision(approved=True)

    async def _finalize_progress(
        self, chat_id: int, message_id: int | None, tool_steps: list[str]
    ) -> None:
        if message_id is None or not tool_steps:
            return
        count = len(tool_steps)
        label = "1 tool call" if count == 1 else f"{count} tool calls"
        await self._edit_message(
            chat_id,
            message_id,
            f"<b>Tools run ({label})</b>\n" + _format_tool_bullets(tool_steps),
        )

    async def _edit_message(self, chat_id: int, message_id: int, text_html: str) -> None:
        if self._app is None or not self._app.running:
            return
        try:
            await self._app.bot.edit_message_text(
                chat_id=chat_id,
                message_id=message_id,
                text=_truncate_html(text_html),
                parse_mode=ParseMode.HTML,
                link_preview_options=_NO_PREVIEW,
            )
        except (TelegramError, RuntimeError) as exc:
            log_json("telegram_edit_error", chat_id=chat_id, message_id=message_id, error=str(exc))

    async def _send_typing(self, chat_id: int) -> None:
        if self._app is None or not self._app.running:
            return
        try:
            await self._app.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
        except (TelegramError, RuntimeError) as exc:
            log_json("telegram_typing_error", chat_id=chat_id, error=str(exc))

    async def _answer_callback(self, query: CallbackQuery, text: str) -> None:
        try:
            await query.answer(text)
        except TelegramError as exc:
            log_json("telegram_callback_answer_error", error=str(exc))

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


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return _truncate_html("\n\n".join(blocks))


def format_alert_message(record: AlertTriageRecord) -> str:
    """Render one triage record as Telegram-safe HTML."""
    alert = record.alert
    esc = html.escape
    badge = {"critical": "🔴", "warning": "🟡", "info": "🟢"}.get(alert.severity.lower(), "⚪")
    target = alert.vmid or alert.unit or alert.node or alert.instance
    header = f"{badge} <b>{esc(alert.alertname)}</b>"
    if alert.node:
        suffix = f" / {esc(target)}" if target and target != alert.node else ""
        header += f"  ({esc(alert.node)}{suffix})"

    blocks: list[str] = [header]
    blocks.extend(_format_investigation_blocks(alert, record.investigation, record.agent_error))
    blocks.append(_format_status_block(record.decision, record.decision_error, record.action))

    if record.action.status != "executed" and record.investigation and record.investigation.manual_command:
        blocks.append(f"<b>Command</b>\n<pre>{esc(record.investigation.manual_command)}</pre>")

    return "\n\n".join(blocks)


def _format_investigation_blocks(
    alert: FiringAlert,
    report: InvestigationReport | None,
    agent_error: str | None,
) -> list[str]:
    esc = html.escape
    if report:
        blocks = [esc(report.headline)]
        bullets = [f"• {esc(b.strip())}" for b in report.key_findings[:4] if b.strip()]
        if bullets:
            blocks.append("<b>Findings</b>\n" + "\n".join(bullets))
        if report.next_step:
            blocks.append(f"<b>Next step</b>\n{esc(report.next_step)}")
        return blocks
    if agent_error:
        return [f"<b>Investigation failed</b>\n{esc(agent_error[:240])}"]
    if alert.summary:
        return [esc(alert.summary)]
    return []


def _format_status_block(
    decision: DecisionResult | None,
    decision_error: str | None,
    action_result: RemediationResult,
) -> str:
    esc = html.escape
    decision_note = ""
    if decision:
        pct = round(decision.action_probability * 100)
        decision_note = f" (<code>{esc(decision.action)}</code>, {pct}%)"
    elif decision_error:
        decision_note = f" (decision error: {esc(decision_error[:120])})"

    if action_result.status == "executed":
        return (
            f"<b>Auto-fixed</b>\nRan <code>{esc(action_result.action)}</code> "
            f"on <code>{esc(action_result.node)}/{esc(action_result.target)}</code>"
        )
    if action_result.status == "manual_required":
        return f"<b>Status</b>\nNo automated action taken{decision_note}"
    reason = action_result.reason or action_result.error or action_result.status
    return f"<b>Status</b>\n{esc(action_result.status)}: {esc(reason)}{decision_note}"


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
