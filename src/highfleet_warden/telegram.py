"""Telegram Bot API client, inline approval workflow, and interactive polling loop."""

from __future__ import annotations

import asyncio
import html
import secrets
from collections.abc import Awaitable, Callable, Coroutine

import httpx
from pydantic import ValidationError

from highfleet_warden.config import Settings
from highfleet_warden.models import (
    ApprovalOutcome,
    ApprovalPromptResult,
    OperatorDeps,
    PendingApproval,
    TelegramCallbackQuery,
    TelegramMessage,
    TelegramUpdate,
)
from highfleet_warden.telemetry import MetricsRegistry, log_json


class TelegramClient:
    """Wraps Telegram Bot API calls and manages interactive inline-button approvals."""

    def __init__(self, settings: Settings, metrics: MetricsRegistry) -> None:
        self._settings = settings
        self._metrics = metrics
        self._pending_approvals: dict[str, PendingApproval] = {}
        self._chat_history: dict[str, list[dict[str, str]]] = {}
        self._background_tasks: set[asyncio.Task[None]] = set()

    @property
    def _base_url(self) -> str:
        return f"https://api.telegram.org/bot{self._settings.telegram_bot_token}"

    async def send_message(
        self, message_html: str, chat_id: str | None = None
    ) -> tuple[bool, str | None]:
        target_chat = (chat_id or self._settings.telegram_chat_id).strip()
        if not self._settings.telegram_bot_token or not target_chat:
            return False, "telegram not configured"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    f"{self._base_url}/sendMessage",
                    json={
                        "chat_id": target_chat,
                        "text": message_html,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    },
                )
                resp.raise_for_status()
                self._metrics.inc("telegram_sent_total")
                return True, None
        except httpx.HTTPError as exc:
            self._metrics.inc("telegram_errors_total")
            return False, str(exc)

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

    async def send_approval_prompt(
        self, chat_id: str, prompt_html: str, approval_id: str
    ) -> ApprovalPromptResult:
        if not self._settings.telegram_bot_token or not chat_id:
            return ApprovalPromptResult(False, None, "telegram not configured")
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
                return ApprovalPromptResult(True, int(msg_id) if msg_id is not None else None, None)
        except (httpx.HTTPError, ValueError) as exc:
            self._metrics.inc("telegram_errors_total")
            return ApprovalPromptResult(False, None, str(exc))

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

    async def report_tool(self, deps: OperatorDeps, summary: str) -> None:
        """Show live tool calls in a single editable Telegram status message."""
        if not self._settings.telegram_bot_token or not deps.chat_id:
            return
        deps.tool_steps.append(summary[:140])
        recent = deps.tool_steps[-12:]
        lines = [f"• <code>{html.escape(step)}</code>" for step in recent]
        text_html = "<b>Working...</b>\n" + "\n".join(lines)
        if deps.progress_msg_id is None:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.post(
                        f"{self._base_url}/sendMessage",
                        json={
                            "chat_id": deps.chat_id,
                            "text": text_html[:3900],
                            "parse_mode": "HTML",
                            "disable_web_page_preview": True,
                        },
                    )
                    resp.raise_for_status()
                    msg_id = resp.json().get("result", {}).get("message_id")
                    if msg_id is not None:
                        deps.progress_msg_id = int(msg_id)
                    self._metrics.inc("telegram_sent_total")
            except (httpx.HTTPError, ValueError) as exc:
                log_json("telegram_progress_error", chat_id=deps.chat_id, error=str(exc))
        else:
            await self.edit_message(deps.chat_id, deps.progress_msg_id, text_html)
        await self.send_typing(deps.chat_id)

    async def finalize_progress(self, deps: OperatorDeps) -> None:
        if deps.progress_msg_id is None or not deps.tool_steps:
            return
        recent = deps.tool_steps[-12:]
        lines = [f"• <code>{html.escape(step)}</code>" for step in recent]
        count = len(deps.tool_steps)
        label = "1 tool call" if count == 1 else f"{count} tool calls"
        await self.edit_message(
            deps.chat_id,
            deps.progress_msg_id,
            f"<b>Tools run ({label})</b>\n" + "\n".join(lines),
        )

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

    async def request_approval(
        self,
        deps: OperatorDeps,
        title: str,
        target: str,
        body: str,
    ) -> ApprovalOutcome:
        """Send an Approve/Deny prompt and await the requester's button click."""
        approval_id = secrets.token_hex(6)
        prompt_html = (
            f"<b>{html.escape(title)}</b> ({html.escape(target)})\n\n"
            f"<pre>{html.escape(body[:3000])}</pre>"
        )
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()
        prompt_res = await self.send_approval_prompt(deps.chat_id, prompt_html, approval_id)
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
            await self.edit_message(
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
        await self.send_typing(deps.chat_id)
        return ApprovalOutcome(True, prompt_res.message_id, prompt_html, "")

    async def handle_callback_query(self, cb: TelegramCallbackQuery) -> None:
        cb_id = cb.id
        user_id = str(cb.from_user.id) if cb.from_user.id else ""
        data = cb.data

        if user_id not in self._settings.telegram_allowed_user_ids:
            await self.answer_callback(cb_id, "Unauthorized.")
            log_json("telegram_callback_unauthorized", user_id=user_id, data=data[:64])
            return

        if ":" not in data:
            await self.answer_callback(cb_id, "Unknown action.")
            return

        action, approval_id = data.split(":", 1)
        if action not in ("approve", "deny"):
            await self.answer_callback(cb_id, "Unknown action.")
            return

        pending = self._pending_approvals.get(approval_id)
        if pending is None or pending.future.done():
            await self.answer_callback(cb_id, "Expired or already handled.")
            if cb.message and cb.message.chat.id and cb.message.message_id:
                text = cb.message.text or "Approval prompt"
                await self.edit_message(
                    str(cb.message.chat.id),
                    cb.message.message_id,
                    f"{html.escape(text)}\n\n<b>Status:</b> Expired",
                )
            return

        if pending.user_id != user_id:
            await self.answer_callback(cb_id, "Only the requester can approve this.")
            return

        approved = action == "approve"
        pending.future.set_result(approved)
        await self.answer_callback(cb_id, "Approved, running..." if approved else "Denied.")
        status_text = "Approved, running..." if approved else "❌ Denied by user"
        await self.edit_message(
            pending.chat_id,
            pending.message_id,
            f"{pending.prompt_html}\n\n<b>Status:</b> {status_text}",
        )

    async def handle_message(
        self,
        msg: TelegramMessage,
        run_operator: Callable[[str, OperatorDeps], Awaitable[tuple[str, str]]],
    ) -> None:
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
            return

        self._metrics.inc("telegram_commands_total")
        await self.send_typing(chat_id)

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
            headline, reply_html = await run_operator(prompt, deps)
            await self.finalize_progress(deps)
            history.append({"role": "user", "content": text[:500]})
            history.append({"role": "assistant", "content": headline[:500]})
            del history[:-10]
            await self.send_message(reply_html, chat_id=chat_id)
            log_json("telegram_command_handled", user_id=user_id, text=text[:200], headline=headline)
        except Exception as exc:  # noqa: BLE001 - isolate operator agent failures per Telegram message
            await self.finalize_progress(deps)
            log_json("telegram_command_error", user_id=user_id, error=str(exc))
            await self.send_message(
                f"<b>Error</b>\n{html.escape(str(exc)[:300])}", chat_id=chat_id
            )

    async def polling_loop(
        self,
        run_operator: Callable[[str, OperatorDeps], Awaitable[tuple[str, str]]],
    ) -> None:
        if not self._settings.telegram_bot_token:
            return
        offset = 0
        url = f"{self._base_url}/getUpdates"
        async with httpx.AsyncClient(timeout=35.0) as client:
            while True:
                try:
                    resp = await client.get(
                        url,
                        params={
                            "offset": offset,
                            "timeout": 25,
                            "allowed_updates": '["message","callback_query"]',
                        },
                    )
                    resp.raise_for_status()
                    for raw in resp.json().get("result", []):
                        try:
                            update = TelegramUpdate.model_validate(raw)
                        except ValidationError as exc:
                            log_json("telegram_update_parse_error", error=str(exc))
                            continue
                        offset = max(offset, update.update_id + 1)
                        if update.message is not None:
                            self._spawn(self.handle_message(update.message, run_operator))
                        if update.callback_query is not None:
                            self._spawn(self.handle_callback_query(update.callback_query))
                except asyncio.CancelledError:
                    raise
                except (httpx.HTTPError, ValueError) as exc:
                    log_json("telegram_poll_error", error=str(exc))
                    await asyncio.sleep(5.0)

    def _spawn(self, coro: Coroutine[object, object, None]) -> None:
        task = asyncio.create_task(coro)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
