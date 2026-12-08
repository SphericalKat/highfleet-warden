"""Behavioral tests for the operator agent and its approval-gated tools."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from highfleet_warden.infra.proxmox import ProxmoxCluster, RemoteResult
from highfleet_warden.operator import Operator
from highfleet_warden.operator.models import ApprovalDecision
from highfleet_warden.telemetry import MetricsRegistry
from tests.fakes import FakeShell, make_settings


@pytest.fixture
async def http_client() -> AsyncIterator[httpx.AsyncClient]:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected HTTP request: {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        yield client


def _model(script: str) -> FunctionModel:
    """Model that runs one Monty script, then answers with a fixed reply."""

    def handler(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(
                parts=[ToolCallPart("run_operator_code", {"code": script})]
            )
        return ModelResponse(
            parts=[ToolCallPart("final_result", {"headline": "done", "details": []})]
        )

    return FunctionModel(handler)


def _operator(script: str, shell: FakeShell, http_client: httpx.AsyncClient) -> Operator:
    settings = make_settings()
    return Operator(
        settings=settings,
        metrics=MetricsRegistry(),
        cluster=ProxmoxCluster(settings, shell),
        model=_model(script),
        http_client=http_client,
    )


async def test_read_only_tool_runs_without_approval_and_reports_progress(
    http_client: httpx.AsyncClient,
) -> None:
    shell = FakeShell()
    shell.reply("pct list", RemoteResult(0, "105 caddy", ""))
    operator = _operator("print(await list_guests('node1'))", shell, http_client)
    announced: list[str] = []

    async def on_tool(text: str) -> None:
        announced.append(text)

    result = await operator.run("list the guests", on_tool=on_tool)

    assert result.reply.headline == "done"
    assert announced == ["list_guests(node1)"]
    assert [call.node for call in shell.calls] == ["node1"]


async def test_write_file_asks_for_approval_and_writes_nothing_when_denied(
    http_client: httpx.AsyncClient,
) -> None:
    shell = FakeShell()
    operator = _operator("print(await write_file('node1', '/etc/motd', 'hi'))", shell, http_client)
    prompts: list[tuple[str, str]] = []

    async def deny(title: str, target: str, preview: str) -> ApprovalDecision:
        prompts.append((title, target))
        return ApprovalDecision(approved=False, reason="denied by operator")

    await operator.run("write the motd", approve=deny)

    assert prompts == [("Approve write_file?", "node1")]
    assert all(call.stdin is None for call in shell.calls)


async def test_approved_edit_file_writes_updated_content(
    http_client: httpx.AsyncClient,
) -> None:
    shell = FakeShell()
    shell.reply("cat /etc/motd", RemoteResult(0, "hello\nworld\n", ""))
    operator = _operator(
        "print(await edit_file('node1', '/etc/motd', target='world', replacement='there'))",
        shell,
        http_client,
    )

    async def approve(title: str, target: str, preview: str) -> ApprovalDecision:
        return ApprovalDecision(approved=True)

    await operator.run("edit the motd", approve=approve)

    assert shell.calls[-1].stdin == b"hello\nthere\n"


async def test_approved_run_bash_executes_on_the_requested_node(
    http_client: httpx.AsyncClient,
) -> None:
    shell = FakeShell()
    shell.reply("uptime", RemoteResult(0, "load average: 0.1", ""))
    operator = _operator("print(await run_bash('node2', 'uptime'))", shell, http_client)
    prompts: list[tuple[str, str]] = []

    async def approve(title: str, target: str, preview: str) -> ApprovalDecision:
        prompts.append((title, target))
        return ApprovalDecision(approved=True)

    await operator.run("check uptime on node2", approve=approve)

    assert prompts == [("Approve bash command?", "node2")]
    assert shell.calls[-1].node == "node2"
    assert "uptime" in shell.calls[-1].command


async def test_missing_approval_callback_denies_every_mutation(
    http_client: httpx.AsyncClient,
) -> None:
    shell = FakeShell()
    operator = _operator("print(await run_bash('node1', 'uptime'))", shell, http_client)

    await operator.run("check uptime")

    assert shell.calls == []
