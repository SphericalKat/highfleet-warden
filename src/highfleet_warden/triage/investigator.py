"""Read-only PydanticAI + Monty alert investigation agent."""

from __future__ import annotations

from pydantic_ai import Agent, RunContext
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import ProxmoxInspector, query_logs, query_metrics
from highfleet_warden.infra.sandbox import run_monty_script
from highfleet_warden.telemetry import MetricsRegistry
from highfleet_warden.triage.models import InvestigationDeps, InvestigationReport


def build_investigation_agent(
    settings: Settings,
    inspector: ProxmoxInspector,
    metrics: MetricsRegistry,
) -> Agent[InvestigationDeps, InvestigationReport]:
    provider = OpenAIProvider(
        base_url=settings.litellm_url,
        api_key=settings.litellm_api_key or "not-set",
    )
    model = OpenAIChatModel(settings.warden_model, provider=provider)
    nodes_desc = ", ".join(sorted(settings.allowed_nodes)) or "configured Proxmox nodes"
    agent: Agent[InvestigationDeps, InvestigationReport] = Agent(
        model=model,
        deps_type=InvestigationDeps,
        output_type=InvestigationReport,
        system_prompt=(
            f"You are highfleet-warden, an SRE investigation assistant for a Proxmox VE cluster ({nodes_desc}). "
            "Use your single `run_code` tool (Monty Python sandbox) to run all needed read-only checks in ONE script "
            "using the async external functions: "
            "`await inspect_proxmox_node(node, vmid='', unit='')`, "
            "`await query_victorialogs(query, limit=20)`, and "
            "`await query_victoriametrics(promql)` (you can run them concurrently with `await asyncio.gather(...)`). "
            "Return the final expression from your script, then write an InvestigationReport meant for a human "
            "glancing at Telegram on their phone: "
            "be calm, clear, and concise; use 2 to 4 short bullet points in key_findings; "
            "never dump raw tool queries, long timestamps, or walls of text; never use em dashes. "
            "Do NOT claim you fixed anything; a separate decision model decides whether any action runs."
        ),
    )

    @agent.tool
    async def run_code(ctx: RunContext[InvestigationDeps], code: str) -> str:
        """Execute a read-only Python investigation script inside the Pydantic Monty Rust sandbox.

        Available async external functions (no imports needed for these):
        - await inspect_proxmox_node(node: str, vmid: str = "", unit: str = "") -> str
        - await query_victorialogs(query: str, limit: int = 20) -> str
        - await query_victoriametrics(promql: str) -> str

        Use `import asyncio` and `await asyncio.gather(...)` to run multiple checks in one turn.
        The last expression in `code` is returned as the tool result.
        """
        metrics.inc("agent_tool_calls_total")

        async def _ext_logs(query: str, limit: int = 20) -> str:
            res = await query_logs(settings.vl_url, query, limit=limit)
            ctx.deps.collected_evidence.append(f"VictoriaLogs({query}):\n{res[:1200]}")
            return res

        async def _ext_metrics(promql: str) -> str:
            res = await query_metrics(settings.vm_url, promql)
            ctx.deps.collected_evidence.append(f"VictoriaMetrics({promql}):\n{res[:800]}")
            return res

        async def _ext_inspect(node: str, vmid: str = "", unit: str = "") -> str:
            res = await inspector.inspect_node(node=node, vmid=vmid, unit=unit)
            ctx.deps.collected_evidence.append(f"SSH({node}):\n{res[:1200]}")
            return res

        return await run_monty_script(
            code,
            inputs={"alert": ctx.deps.alert.model_dump()},
            external_lookup={
                "query_victorialogs": _ext_logs,
                "query_victoriametrics": _ext_metrics,
                "inspect_proxmox_node": _ext_inspect,
            },
        )

    return agent
