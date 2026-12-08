"""Deep interactive Telegram operator lifecycle: polling, chat history, inline approvals, and agent runs."""

from __future__ import annotations

import asyncio
import contextlib
import html
import secrets
from collections.abc import AsyncGenerator, Coroutine

import httpx
from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.infra.telegram import TelegramBot, TelegramCallbackQuery, TelegramMessage
from highfleet_warden.operator.agent import build_operator_agent
from highfleet_warden.operator.models import (
    ApprovalOutcome,
    OperatorDeps,
    OperatorReply,
    PendingApproval,
)
from highfleet_warden.operator.toolbox import OperatorToolbox
from highfleet_warden.telemetry import MetricsRegistry, log_json


class TelegramOperator:
    """Owns Telegram polling, interactive chat history, inline approvals, and operator agent runs."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        ssh: SSHClient,
        inspector: ProxmoxInspector,
        bot: TelegramBot,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._bot = bot
        self._pending_approvals: dict[str, PendingApproval] = {}
        self._chat_history: dict[str, list[dict[str, str]]] = {}
        self._background_tasks: set[asyncio.Task[None]] = set()
        toolbox = OperatorToolbox(settings, ssh, inspector, self)
        self._agent = build_operator_agent(settings, toolbox, metrics)

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncGenerator[None, None]:
        """Run the Telegram polling loop in the background for the duration of the context."""
        poll_task: asyncio.Task[None] | None = None
        if self._settings.telegram_bot_token:
            poll_task = asyncio.create_task(self.run_polling())
        try:
            yield
        finally:
            if poll_task is not None:
                poll_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await poll_task

    async def run_polling(self) -> None:
        if not self._settings.telegram_bot_token:
            return
        offset = 0
        async with httpx.AsyncClient(timeout=35.0) as client:
            while True:
                try:
                    updates = await self._bot.get_updates(client, offset)
                    for update in updates:
                        offset = max(offset, update.update_id + 1)
                        if update.message is not None:
                            self._spawn(self._handle_message(update.message))
                        if update.callback_query is not None:
                            self._spawn(self._handle_callback_query(update.callback_query))
                except asyncio.CancelledError:
                    raise
                except (httpx.HTTPError, ValueError) as exc:
                    log_json("telegram_poll_error", error=str(exc))
                    await asyncio.sleep(5.0)

    async def report_tool(self, deps: OperatorDeps, summary: str) -> None:
        if not self._settings.telegram_bot_token or not deps.chat_id:
            return
        deps.tool_steps.append(summary[:140])
        recent = deps.tool_steps[-12:]
        lines = [f"• <code>{html.escape(step)}</code>" for step in recent]
        text_html = "<b>Working...</b>\n" + "\n".join(lines)
        if deps.progress_msg_id is None:
            res = await self._bot.send_message(text_html, chat_id=deps.chat_id)
            if res.ok and res.message_id is not None:
                deps.progress_msg_id = res.message_id
        else:
            await self._bot.edit_message(deps.chat_id, deps.progress_msg_id, text_html)
        await self._bot.send_typing(deps.chat_id)

    async def edit_message(self, chat_id: str, message_id: int | None, text_html: str) -> None:
        await self._bot.edit_message(chat_id, message_id, text_html)

    async def request_approval(
        self,
        deps: OperatorDeps,
        title: str,
        target: str,
        body: str,
    ) -> ApprovalOutcome:
        approval_id = secrets.token_hex(6)
        prompt_html = (
            f"<b>{html.escape(title)}</b> ({html.escape(target)})\n\n"
            f"<pre>{html.escape(body[:3000])}</pre>"
        )
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()
        prompt_res = await self._bot.send_approval_prompt(deps.chat_id, prompt_html, approval_id)
        if not prompt_res.ok:
            return ApprovalOutcome(
                approved=False,
                message_id=None,
                prompt_html=prompt_html,
                reason=f"error: failed to send Telegram approval prompt ({prompt_res.error})",
            )

        self._pending_approvals[approval_id] = PendingApproval(
            future=future,
            user_id=deps.user_id,
            chat_id=deps.chat_id,
            message_id=prompt_res.message_id,
            prompt_html=prompt_html,
            target=target,
            command=body[:500],
        )
        log_json(
            "telegram_approval_requested",
            approval_id=approval_id,
            user_id=deps.user_id,
            title=title,
            target=target,
        )
        try:
            approved = await asyncio.wait_for(
                future, timeout=self._settings.approval_timeout_seconds
            )
        except TimeoutError:
            self._metrics.inc("telegram_approvals_denied_total")
            await self._bot.edit_message(
                deps.chat_id,
                prompt_res.message_id,
                f"{prompt_html}\n\n<b>Status:</b> Timed out (not executed)",
            )
            log_json("telegram_approval_timeout", approval_id=approval_id, target=target)
            return ApprovalOutcome(
                approved=False,
                message_id=prompt_res.message_id,
                prompt_html=prompt_html,
                reason=f"denied: approval timed out after {int(self._settings.approval_timeout_seconds)}s",
            )
        finally:
            self._pending_approvals.pop(approval_id, None)

        if not approved:
            self._metrics.inc("telegram_approvals_denied_total")
            log_json("telegram_approval_denied", approval_id=approval_id, target=target)
            return ApprovalOutcome(False, prompt_res.message_id, prompt_html, "denied by user")

        self._metrics.inc("telegram_approvals_granted_total")
        await self._bot.send_typing(deps.chat_id)
        return ApprovalOutcome(True, prompt_res.message_id, prompt_html, "")

    async def _handle_message(self, msg: TelegramMessage) -> None:
        text = msg.text.strip()
        if not text:
            return
        chat_id = str(msg.chat.id) if msg.chat.id else ""
        user_id = str(msg.from_user.id) if msg.from_user.id else ""
        if not chat_id or not user_id:
            return

        cmd = text.split()[0].split("@")[0]
        if cmd == "/whoami":
            authorized = "yes" if user_id in self._settings.telegram_allowed_user_ids else "no"
            await self._bot.send_message(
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
            await self._bot.send_message("Cleared conversation history.", chat_id=chat_id)
            return

        self._metrics.inc("telegram_commands_total")
        await self._bot.send_typing(chat_id)

        history = self._chat_history.setdefault(chat_id, [])
        history_text = ""
        if history:
            recent = history[-6:]
            history_text = (
                "Recent conversation:\n"
                + "\n".join(f"{m['role']}: {m['content']}" for m in recent)
                + "\n\n"
            )

        prompt = f"{history_text}User request: {text}"
        deps = OperatorDeps(chat_id=chat_id, user_id=user_id)
        try:
            run_res = await self._agent.run(
                prompt,
                deps=deps,
                usage_limits=UsageLimits(request_limit=self._settings.request_limit),
            )
            reply = run_res.output
            await self._finalize_progress(deps)
            history.append({"role": "user", "content": text[:500]})
            history.append({"role": "assistant", "content": reply.headline[:500]})
            del history[:-10]
            await self._bot.send_message(format_operator_reply(reply), chat_id=chat_id)
            log_json(
                "telegram_command_handled",
                user_id=user_id,
                text=text[:200],
                headline=reply.headline,
            )
        except Exception as exc:  # noqa: BLE001 - isolate operator agent failures per Telegram message
            await self._finalize_progress(deps)
            log_json("telegram_command_error", user_id=user_id, error=str(exc))
            await self._bot.send_message(
                f"<b>Error</b>\n{html.escape(str(exc)[:300])}", chat_id=chat_id
            )

    async def _handle_callback_query(self, cb: TelegramCallbackQuery) -> None:
        cb_id = cb.id
        user_id = str(cb.from_user.id) if cb.from_user.id else ""
        data = cb.data

        if user_id not in self._settings.telegram_allowed_user_ids:
            await self._bot.answer_callback(cb_id, "Unauthorized.")
            log_json("telegram_callback_unauthorized", user_id=user_id, data=data[:64])
            return

        if ":" not in data:
            await self._bot.answer_callback(cb_id, "Unknown action.")
            return

        action, approval_id = data.split(":", 1)
        if action not in ("approve", "deny"):
            await self._bot.answer_callback(cb_id, "Unknown action.")
            return

        pending = self._pending_approvals.get(approval_id)
        if pending is None or pending.future.done():
            await self._bot.answer_callback(cb_id, "Expired or already handled.")
            if cb.message and cb.message.chat.id and cb.message.message_id:
                text = cb.message.text or "Approval prompt"
                await self._bot.edit_message(
                    str(cb.message.chat.id),
                    cb.message.message_id,
                    f"{html.escape(text)}\n\n<b>Status:</b> Expired",
                )
            return

        if pending.user_id != user_id:
            await self._bot.answer_callback(cb_id, "Only the requester can approve this.")
            return

        approved = action == "approve"
        pending.future.set_result(approved)
        await self._bot.answer_callback(cb_id, "Approved, running..." if approved else "Denied.")
        status_text = "Approved, running..." if approved else "❌ Denied by user"
        await self._bot.edit_message(
            pending.chat_id,
            pending.message_id,
            f"{pending.prompt_html}\n\n<b>Status:</b> {status_text}",
        )

    async def _finalize_progress(self, deps: OperatorDeps) -> None:
        if deps.progress_msg_id is None or not deps.tool_steps:
            return
        recent = deps.tool_steps[-12:]
        lines = [f"• <code>{html.escape(step)}</code>" for step in recent]
        count = len(deps.tool_steps)
        label = "1 tool call" if count == 1 else f"{count} tool calls"
        await self._bot.edit_message(
            deps.chat_id,
            deps.progress_msg_id,
            f"<b>Tools run ({label})</b>\n" + "\n".join(lines),
        )

    def _spawn(self, coro: Coroutine[object, object, None]) -> None:
        task = asyncio.create_task(coro)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return "\n\n".join(blocks)[:3900]
