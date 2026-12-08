"""Transport-agnostic SRE operator agent runner."""

from __future__ import annotations

from collections.abc import Sequence

from pydantic_ai import Agent, RunContext
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider
from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.sandbox import run_monty_script
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.operator.models import (
    ApproveCallback,
    ChatTurn,
    OperatorDeps,
    OperatorReply,
    ToolCallback,
)
from highfleet_warden.operator.toolbox import OperatorToolbox
from highfleet_warden.telemetry import MetricsRegistry


class Operator:
    """Runs the interactive PydanticAI + Monty SRE operator independent of any chat transport."""

    def __init__(
        self,
        *,
        settings: Settings,
        ssh: SSHClient,
        inspector: ProxmoxInspector,
        metrics: MetricsRegistry,
    ) -> None:
        self._settings = settings
        toolbox = OperatorToolbox(settings, ssh, inspector)
        provider = OpenAIProvider(
            base_url=settings.litellm_url,
            api_key=settings.litellm_api_key or "not-set",
        )
        model = OpenAIChatModel(settings.warden_model, provider=provider)
        nodes_desc = ", ".join(sorted(settings.allowed_nodes)) or "configured Proxmox nodes"

        agent: Agent[OperatorDeps, OperatorReply] = Agent(
            model=model,
            deps_type=OperatorDeps,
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

        @agent.tool
        async def run_operator_code(ctx: RunContext[OperatorDeps], code: str) -> str:
            """Run a Python script in the Pydantic Monty sandbox with Proxmox, file, search, web, and approval-gated tools."""
            metrics.inc("agent_tool_calls_total")
            return await run_monty_script(code, external_lookup=toolbox.build_lookup(ctx.deps))

        self._agent = agent

    async def run(
        self,
        prompt: str,
        *,
        history: Sequence[ChatTurn] = (),
        on_tool: ToolCallback | None = None,
        approve: ApproveCallback | None = None,
    ) -> OperatorReply:
        history_text = ""
        if history:
            recent = history[-6:]
            history_text = (
                "Recent conversation:\n"
                + "\n".join(f"{turn.role}: {turn.content}" for turn in recent)
                + "\n\n"
            )
        full_prompt = f"{history_text}User request: {prompt}"
        res = await self._agent.run(
            full_prompt,
            deps=OperatorDeps(on_tool=on_tool, approve=approve),
            usage_limits=UsageLimits(request_limit=self._settings.request_limit),
        )
        return res.output
