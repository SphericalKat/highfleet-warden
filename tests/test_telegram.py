"""Behavioral tests for the Telegram outbound seam and chat runtime."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field

import pytest
from pydantic_ai.messages import ModelMessage, ModelRequest, UserPromptPart

import highfleet_warden.telegram_bot as telegram_bot_module
from highfleet_warden.config import Settings
from highfleet_warden.operator.models import (
    ApprovalDecision,
    ApproveCallback,
    OperatorReply,
    OperatorRunResult,
    ToolCallback,
)
from highfleet_warden.telegram_bot import TelegramRuntime
from highfleet_warden.telemetry import MetricsRegistry
from highfleet_warden.triage.models import AlertSummary

_DAY_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class SentMessage:
    chat_id: int | str
    text: str
    buttons: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class EditedMessage:
    chat_id: int | str
    message_id: int
    text: str


class FakeChatOutbox:
    """In-memory ChatOutbox recording what the runtime sends."""

    def __init__(self) -> None:
        self.sent: list[SentMessage] = []
        self.edits: list[EditedMessage] = []
        self.typings: list[int | str] = []
        self.error: Exception | None = None
        self._next_id = 1

    async def send(
        self, chat_id: int | str, text_html: str, buttons: Sequence[tuple[str, str]] = ()
    ) -> int:
        if self.error is not None:
            raise self.error
        message_id = self._next_id
        self._next_id += 1
        self.sent.append(SentMessage(chat_id, text_html, tuple(buttons)))
        return message_id

    async def edit(self, chat_id: int | str, message_id: int, text_html: str) -> None:
        self.edits.append(EditedMessage(chat_id, message_id, text_html))

    async def typing(self, chat_id: int | str) -> None:
        self.typings.append(chat_id)


@dataclass
class FakeOperator:
    """Operator runner that can request one approval and records its inputs."""

    approval: bool = False
    prompts: list[str] = field(default_factory=list)
    histories: list[tuple[ModelMessage, ...]] = field(default_factory=list)
    messages: list[ModelMessage] = field(default_factory=list)
    decisions: list[ApprovalDecision] = field(default_factory=list)
    active: int = 0
    max_active: int = 0

    async def __call__(
        self,
        prompt: str,
        *,
        message_history: Sequence[ModelMessage] = (),
        on_tool: ToolCallback | None = None,
        approve: ApproveCallback | None = None,
    ) -> OperatorRunResult:
        self.prompts.append(prompt)
        self.histories.append(tuple(message_history))
        if self.approval and approve is not None:
            self.decisions.append(await approve("Write file", "/etc/x", "content"))
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        await asyncio.sleep(0.01)
        self.active -= 1
        return OperatorRunResult(
            reply=OperatorReply(headline="ok"), new_messages=list(self.messages)
        )


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


def _make_settings(
    *, approval_timeout_seconds: float = 300.0, allowed: frozenset[str] | None = None
) -> Settings:
    return Settings(
        telegram_chat_id="777",
        telegram_allowed_user_ids=allowed or frozenset({"12345"}),
        approval_timeout_seconds=approval_timeout_seconds,
        ssh_key_path="/tmp/id_ed25519",
        ssh_known_hosts="/tmp/known_hosts",
        pve_nodes={"node1": "192.0.2.10"},
    )


def _make_summary() -> AlertSummary:
    return AlertSummary(
        alertname="SystemdUnitFailed",
        severity="warning",
        node="node1",
        target="caddy",
        headline="Service <caddy> failed on node1.",
        findings=("Port 443 busy",),
        next_step="Restart caddy.",
        investigation_error="",
        outcome="executed",
        outcome_detail="restart_systemd_unit on node1/caddy",
        decision_note="restart_systemd_unit, 95%",
        manual_command="",
    )


def _runtime(
    *,
    outbox: FakeChatOutbox,
    operator: FakeOperator | None = None,
    settings: Settings | None = None,
    metrics: MetricsRegistry | None = None,
) -> TelegramRuntime:
    return TelegramRuntime(
        settings=settings or _make_settings(),
        metrics=metrics or MetricsRegistry(),
        run_operator=operator,
        outbox=outbox,
    )


async def _wait_for_approval_prompt(outbox: FakeChatOutbox) -> str:
    for _ in range(200):
        for message in outbox.sent:
            if message.buttons:
                return message.buttons[0][1]
        await asyncio.sleep(0)
    raise AssertionError("approval prompt was not sent")


async def test_whoami_reports_user_and_authorization() -> None:
    outbox = FakeChatOutbox()
    runtime = _runtime(outbox=outbox)

    await runtime.handle_message(1, "12345", "/whoami")
    await runtime.handle_message(1, "999", "/whoami")
    await runtime.handle_message(1, "12345", "/whoami@warden_bot")

    assert "12345" in outbox.sent[0].text
    assert "<b>Authorized:</b> yes" in outbox.sent[0].text
    assert "<b>Authorized:</b> no" in outbox.sent[1].text
    assert "12345" in outbox.sent[2].text


async def test_non_command_slash_text_reaches_operator() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator()
    runtime = _runtime(outbox=outbox, operator=operator)

    await runtime.handle_message(1, "12345", "/etc/hosts is broken")

    assert operator.prompts == ["/etc/hosts is broken"]


async def test_unauthorized_user_gets_no_operator_turn() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator()
    runtime = _runtime(outbox=outbox, operator=operator)

    await runtime.handle_message(1, "999", "restart caddy")

    assert operator.prompts == []
    assert outbox.sent == []


async def test_clear_drops_history() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator()
    operator.messages.append(ModelRequest(parts=[UserPromptPart(content="prior")]))
    runtime = _runtime(outbox=outbox, operator=operator)

    await runtime.handle_message(1, "12345", "first")
    await runtime.handle_message(1, "12345", "second")
    await runtime.handle_message(1, "12345", "/clear")
    await runtime.handle_message(1, "12345", "third")

    assert [len(history) for history in operator.histories] == [0, 1, 0]


async def test_concurrent_messages_in_one_chat_are_serialized() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator()
    runtime = _runtime(outbox=outbox, operator=operator)

    await asyncio.gather(
        runtime.handle_message(1, "12345", "first"),
        runtime.handle_message(1, "12345", "second"),
    )

    assert operator.max_active == 1


async def test_idle_chats_are_evicted(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = FakeClock()
    monkeypatch.setattr(telegram_bot_module, "time", clock)
    outbox = FakeChatOutbox()
    operator = FakeOperator()
    operator.messages.append(ModelRequest(parts=[UserPromptPart(content="prior")]))
    runtime = _runtime(outbox=outbox, operator=operator)

    await runtime.handle_message(1, "12345", "first")
    clock.now += _DAY_SECONDS + 1
    await runtime.handle_message(1, "12345", "second")

    assert [len(history) for history in operator.histories] == [0, 0]


async def test_approve_callback_grants_approval() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator(approval=True)
    runtime = _runtime(outbox=outbox, operator=operator)

    turn = asyncio.create_task(runtime.handle_message(1, "12345", "write it"))
    approve_data = await _wait_for_approval_prompt(outbox)

    toast = await runtime.handle_callback("12345", approve_data)
    await turn

    assert toast == "Approved, running..."
    assert operator.decisions[0].approved is True
    assert any("Approved" in message.text for message in outbox.edits)


async def test_deny_callback_rejects_approval() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator(approval=True)
    runtime = _runtime(outbox=outbox, operator=operator)

    turn = asyncio.create_task(runtime.handle_message(1, "12345", "write it"))
    approve_data = await _wait_for_approval_prompt(outbox)

    toast = await runtime.handle_callback("12345", approve_data.replace("approve:", "deny:", 1))
    await turn

    assert toast == "Denied."
    assert operator.decisions[0].approved is False
    assert operator.decisions[0].reason == "denied by user"
    assert any("Denied" in message.text for message in outbox.edits)


async def test_approval_timeout_denies_and_marks_prompt() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator(approval=True)
    runtime = _runtime(
        outbox=outbox,
        operator=operator,
        settings=_make_settings(approval_timeout_seconds=0.05),
    )

    await runtime.handle_message(1, "12345", "write it")

    assert operator.decisions[0].approved is False
    assert "timed out" in operator.decisions[0].reason
    assert any("Timed out" in message.text for message in outbox.edits)


async def test_callback_from_another_user_is_refused() -> None:
    outbox = FakeChatOutbox()
    operator = FakeOperator(approval=True)
    runtime = _runtime(
        outbox=outbox,
        operator=operator,
        settings=_make_settings(allowed=frozenset({"12345", "67890"})),
    )

    turn = asyncio.create_task(runtime.handle_message(1, "12345", "write it"))
    approve_data = await _wait_for_approval_prompt(outbox)

    assert await runtime.handle_callback("67890", approve_data) == (
        "Only the requester can approve this."
    )
    assert await runtime.handle_callback("12345", approve_data) == "Approved, running..."
    await turn


async def test_send_alert_renders_escaped_html() -> None:
    outbox = FakeChatOutbox()
    runtime = _runtime(outbox=outbox)

    error = await runtime.send_alert(_make_summary())

    assert error is None
    text = outbox.sent[0].text
    assert "&lt;caddy&gt;" in text
    assert "<caddy>" not in text
    assert "Auto-fixed" in text
    assert "Port 443 busy" in text


async def test_send_alert_returns_error_text_on_failure() -> None:
    outbox = FakeChatOutbox()
    outbox.error = RuntimeError("boom")
    metrics = MetricsRegistry()
    runtime = _runtime(outbox=outbox, metrics=metrics)

    assert await runtime.send_alert(_make_summary()) == "boom"
    assert metrics.get("telegram_errors_total") == 1
    assert metrics.get("telegram_sent_total") == 0


async def test_chat_reply_counts_one_sent_message() -> None:
    outbox = FakeChatOutbox()
    metrics = MetricsRegistry()
    runtime = _runtime(outbox=outbox, operator=FakeOperator(), metrics=metrics)

    await runtime.handle_message(1, "12345", "status")

    assert metrics.get("telegram_sent_total") == 1
    assert metrics.get("telegram_errors_total") == 0
