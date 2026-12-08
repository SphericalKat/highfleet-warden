"""Transport-agnostic SRE operator agent runner and its sandbox tools."""

from __future__ import annotations

import difflib
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any

import httpx
from pydantic_ai import Agent, RunContext
from pydantic_ai.messages import ModelMessage
from pydantic_ai.models import Model
from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import query_logs, query_metrics
from highfleet_warden.infra.proxmox import ActionOutcome, ProxmoxCluster
from highfleet_warden.infra.sandbox import run_monty_script
from highfleet_warden.infra.web import fetch_url, search_web
from highfleet_warden.operator.models import (
    ApprovalDecision,
    ApproveCallback,
    OperatorReply,
    OperatorRunResult,
    ToolCallback,
)
from highfleet_warden.telemetry import MetricsRegistry, log_json


@dataclass
class _OperatorDeps:
    """Per-run callbacks injected into the operator sandbox tools."""

    on_tool: ToolCallback | None = None
    approve: ApproveCallback | None = None


class Operator:
    """Runs the interactive PydanticAI + Monty SRE operator independent of any chat transport."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        cluster: ProxmoxCluster,
        model: Model,
        http_client: httpx.AsyncClient,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._cluster = cluster
        self._http_client = http_client
        self._model = model
        self._build_agent()

    async def run(
        self,
        prompt: str,
        *,
        message_history: Sequence[ModelMessage] = (),
        on_tool: ToolCallback | None = None,
        approve: ApproveCallback | None = None,
    ) -> OperatorRunResult:
        """Run one operator turn, threading native PydanticAI message history through the agent."""
        res = await self._agent.run(
            prompt,
            deps=_OperatorDeps(on_tool=on_tool, approve=approve),
            message_history=list(message_history),
            usage_limits=UsageLimits(request_limit=self._settings.request_limit),
        )
        return OperatorRunResult(reply=res.output, new_messages=list(res.new_messages()))

    def _build_agent(self) -> None:
        """Wire the operator agent, its system prompt, and its sandbox tool entrypoint."""
        nodes_desc = (
            ", ".join(sorted(self._settings.allowed_nodes)) or "configured Proxmox nodes"
        )
        agent: Agent[_OperatorDeps, OperatorReply] = Agent(
            model=self._model,
            deps_type=_OperatorDeps,
            output_type=OperatorReply,
            system_prompt=(
                f"You are highfleet-warden, the interactive SRE assistant for the Proxmox VE cluster ({nodes_desc}). "
                "Use `run_operator_code` (Pydantic Monty sandbox) to inspect or execute operations requested "
                "by the cluster owner.\n"
                "Available async external functions inside `run_operator_code`:\n"
                "- Cluster & observability (read-only): inspect_proxmox_node(node, vmid='', unit=''), "
                "list_guests(node), query_victorialogs(query, limit=20), query_victoriametrics(promql).\n"
                "- Files & search (read-only, no approval needed): read_file(node, path, vmid='', start_line=1, end_line=200), "
                "list_dir(node, path, vmid='', depth=2), find_files(node, path, pattern='*', vmid='', max_results=50), "
                "grep_search(node, pattern, path, vmid='', max_results=50).\n"
                "- Web research (read-only, no approval needed): search_web(query, max_results=5), fetch_url(url, max_chars=8000).\n"
                "- Structured Proxmox actions: restart_systemd_unit(node, unit), restart_lxc_service(node, vmid, unit), "
                "restart_lxc_docker_container(node, vmid, container), start_guest(node, vmid), stop_guest(node, vmid), "
                "restart_guest(node, vmid), reload_caddy(), clear_journal_vacuum(node).\n"
                "- Approval-gated tools (pause and request operator approval before running): "
                "run_bash(node, command, vmid='', timeout_seconds=30), "
                "write_file(node, path, content, vmid='', overwrite=False), "
                "edit_file(node, path, target, replacement, vmid='').\n"
                "Use read-only tools first to gather context without interrupting the user. "
                "Combine related shell steps into one clear `run_bash` call instead of sending multiple prompts. "
                "If the user denies an approval prompt, respect the denial and do not retry it. "
                "Write short, clear, human-friendly replies with up to 5 crisp bullets and no em dashes."
            ),
        )

        tool_lookup = self._tool_lookup

        @agent.tool
        async def run_operator_code(ctx: RunContext[_OperatorDeps], code: str) -> str:
            """Run a Python script in the Pydantic Monty sandbox with Proxmox, file, search, web, and approval-gated tools."""
            self._metrics.inc("agent_tool_calls_total")
            return await run_monty_script(code, external_lookup=tool_lookup(ctx.deps))

        self._agent = agent

    def _tool_lookup(self, deps: _OperatorDeps) -> dict[str, Callable[..., Any]]:
        """Bind every sandbox tool for one run to its cluster, HTTP client, and callbacks."""
        settings, cluster = self._settings, self._cluster

        async def _run_action(
            action: Callable[..., Awaitable[ActionOutcome]], *args: object, **kwargs: object
        ) -> str:
            outcome = await action(*args, **kwargs)
            if outcome.status == "executed":
                return outcome.stdout or "ok"
            return _outcome_line(outcome)

        actions: dict[str, Callable[..., Awaitable[ActionOutcome]]] = {
            "restart_systemd_unit": cluster.restart_systemd_unit,
            "restart_lxc_service": cluster.restart_lxc_service,
            "restart_lxc_docker_container": cluster.restart_lxc_docker_container,
            "start_guest": partial(cluster.power_guest, verb="start"),
            "stop_guest": partial(cluster.power_guest, verb="stop"),
            "restart_guest": partial(cluster.power_guest, verb="reboot"),
            "reload_caddy": cluster.reload_caddy,
            "clear_journal_vacuum": cluster.vacuum_journal,
        }
        raw: dict[str, Callable[..., Awaitable[str]]] = {
            "inspect_proxmox_node": cluster.inspect_node,
            "list_guests": cluster.list_guests,
            "query_victorialogs": partial(query_logs, self._http_client, settings.vl_url),
            "query_victoriametrics": partial(query_metrics, self._http_client, settings.vm_url),
            "read_file": cluster.read_file,
            "list_dir": cluster.list_dir,
            "find_files": cluster.find_files,
            "grep_search": cluster.grep_search,
            "search_web": partial(search_web, self._http_client, settings.exa_mcp_url),
            "fetch_url": partial(fetch_url, self._http_client),
            "write_file": partial(self._write_file, deps),
            "edit_file": partial(self._edit_file, deps),
            "run_bash": partial(self._run_bash, deps),
            **{name: partial(_run_action, action) for name, action in actions.items()},
        }
        return {name: _announce(deps, name, fn) for name, fn in raw.items()}

    async def _write_file(
        self,
        deps: _OperatorDeps,
        node: str,
        path: str,
        content: str,
        vmid: str = "",
        overwrite: bool = False,
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        p = str(path).strip()
        if not p:
            return "blocked: empty path"
        if not overwrite and await self._cluster.path_exists(node_s, p, vmid_s):
            return f"error: {p} already exists (pass overwrite=True to replace)"

        data = str(content)
        preview = f"Path: {p} ({len(data)} bytes, {len(data.splitlines())} lines)\n\n{data[:2400]}"
        decision = await self._approve(
            deps, "Approve write_file?", node_s, vmid_s, preview
        )
        if not decision.approved:
            return decision.reason

        outcome = await self._cluster.write_file(node_s, p, data, vmid_s)
        if outcome.status == "executed":
            return f"ok: wrote {len(data)} bytes to {p}"
        return _outcome_line(outcome)

    async def _edit_file(
        self,
        deps: _OperatorDeps,
        node: str,
        path: str,
        target_text: str,
        replacement: str,
        vmid: str = "",
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        p = str(path).strip()
        if not p or not target_text:
            return "blocked: path and target text are required"

        read = await self._cluster.read_text(node_s, p, vmid_s)
        if read.status != "executed":
            return (
                f"blocked: {read.reason}"
                if read.status == "blocked"
                else f"error reading {p} (rc={read.returncode}): {read.stderr.strip()}"
            )
        if target_text not in read.stdout:
            return f"error: target text not found in {p}"

        updated = read.stdout.replace(target_text, replacement)
        diff_lines = list(
            difflib.unified_diff(
                read.stdout.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{p}",
                tofile=f"b/{p}",
                n=2,
            )
        )
        diff_preview = "".join(diff_lines)[:2600] or f"Update {p}"
        decision = await self._approve(
            deps, "Approve edit_file?", node_s, vmid_s, diff_preview
        )
        if not decision.approved:
            return decision.reason

        write = await self._cluster.write_file(node_s, p, updated, vmid_s)
        if write.status == "executed":
            return f"ok: updated {p}"
        return _outcome_line(write)

    async def _run_bash(
        self,
        deps: _OperatorDeps,
        node: str,
        command: str,
        vmid: str = "",
        timeout_seconds: int = 30,
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        cmd_str = str(command).strip()
        if not cmd_str:
            return "blocked: empty command"

        decision = await self._approve(deps, "Approve bash command?", node_s, vmid_s, cmd_str)
        if not decision.approved:
            return decision.reason

        outcome = await self._cluster.run_shell(
            node_s, cmd_str, vmid=vmid_s, timeout_seconds=float(timeout_seconds)
        )
        log_json("operator_bash_executed", target=_target_label(node_s, vmid_s), rc=outcome.returncode)
        parts = [f"rc={outcome.returncode}"]
        if outcome.stdout:
            parts.append(f"stdout:\n{outcome.stdout[:3500]}")
        if outcome.stderr:
            parts.append(f"stderr:\n{outcome.stderr[:1500]}")
        return "\n".join(parts)

    async def _approve(
        self,
        deps: _OperatorDeps,
        title: str,
        node: str,
        vmid: str,
        preview: str,
    ) -> ApprovalDecision:
        """Gate one mutation: validate the target, then ask the operator to approve it."""
        if reason := self._cluster.target_error(node, vmid):
            return ApprovalDecision(approved=False, reason=f"blocked: {reason}")
        if deps.approve is None:
            return ApprovalDecision(approved=False, reason="denied: no approval handler configured")
        return await deps.approve(title, _target_label(node, vmid), preview)


def _announce(
    deps: _OperatorDeps, name: str, fn: Callable[..., Awaitable[str]]
) -> Callable[..., Awaitable[str]]:
    """Wrap one sandbox tool so it reports its call through `on_tool` before running."""

    async def _wrapper(*args: object, **kwargs: object) -> str:
        if deps.on_tool is not None:
            arg_parts = [str(a)[:60] for a in args if str(a)]
            kw_parts = [f"{k}={str(v)[:50]}" for k, v in kwargs.items() if str(v)]
            args_str = ", ".join((arg_parts + kw_parts)[:3])
            await deps.on_tool(f"{name}({args_str})")
        return await fn(*args, **kwargs)

    return _wrapper


def _target_label(node: str, vmid: str) -> str:
    """Describe an approval target for one node or one LXC container."""
    return f"{node} / lxc/{vmid}" if vmid else node


def _outcome_line(outcome: ActionOutcome) -> str:
    """Render a blocked or failed cluster outcome as an operator-facing line."""
    if outcome.status == "blocked":
        return f"blocked: {outcome.reason}"
    return f"failed (rc={outcome.returncode}): {outcome.stderr or outcome.stdout}"
