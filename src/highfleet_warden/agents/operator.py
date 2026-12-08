"""Interactive Telegram SRE operator agent with Proxmox, file, search, web, and approval-gated tools."""

from __future__ import annotations

import difflib
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from pydantic_ai import Agent, RunContext
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from highfleet_warden.config import BLOCKED_SYSTEMD_UNITS, Settings
from highfleet_warden.models import OperatorDeps, OperatorReply, SSHExecOptions
from highfleet_warden.observability import ProxmoxInspector, query_logs, query_metrics
from highfleet_warden.sandbox import run_monty_script
from highfleet_warden.ssh import SSHClient
from highfleet_warden.telegram import TelegramClient
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.web import fetch_url, search_web


def build_operator_agent(
    settings: Settings,
    ssh: SSHClient,
    inspector: ProxmoxInspector,
    telegram: TelegramClient,
    metrics: MetricsRegistry,
) -> Agent[OperatorDeps, OperatorReply]:
    provider = OpenAIProvider(
        base_url=settings.litellm_url,
        api_key=settings.litellm_api_key or "not-set",
    )
    model = OpenAIChatModel(settings.warden_model, provider=provider)
    nodes_desc = ", ".join(sorted(settings.allowed_nodes)) or "configured Proxmox nodes"
    toolbox = OperatorToolbox(settings, ssh, inspector, telegram)

    agent: Agent[OperatorDeps, OperatorReply] = Agent(
        model=model,
        deps_type=OperatorDeps,
        output_type=OperatorReply,
        system_prompt=(
            f"You are highfleet-warden, the interactive SRE assistant for the Proxmox VE cluster ({nodes_desc}). "
            "Use `run_operator_code` (Pydantic Monty sandbox) to inspect or execute operations requested "
            "by the cluster owner via Telegram.\n"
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
            "- Approval-gated tools (pause and send Approve/Deny buttons on Telegram before running): "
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

    return agent


@dataclass(frozen=True)
class _TargetCheck:
    node: str
    vmid: str
    error: str = ""


class OperatorToolbox:
    """Cohesive set of Proxmox, file, search, and approval-gated tools for the operator sandbox."""

    def __init__(
        self,
        settings: Settings,
        ssh: SSHClient,
        inspector: ProxmoxInspector,
        telegram: TelegramClient,
    ) -> None:
        self._settings = settings
        self._ssh = ssh
        self._inspector = inspector
        self._telegram = telegram

    def build_lookup(self, deps: OperatorDeps) -> dict[str, Callable[..., Any]]:
        raw: dict[str, Callable[..., Awaitable[str]]] = {
            "inspect_proxmox_node": self._inspector.inspect_node,
            "list_guests": self._inspector.list_guests,
            "query_victorialogs": partial(query_logs, self._settings.vl_url),
            "query_victoriametrics": partial(query_metrics, self._settings.vm_url),
            "read_file": self.read_file,
            "list_dir": self.list_dir,
            "find_files": self.find_files,
            "grep_search": self.grep_search,
            "write_file": partial(self.write_file, deps),
            "edit_file": partial(self.edit_file, deps),
            "search_web": partial(search_web, self._settings.exa_mcp_url),
            "fetch_url": fetch_url,
            "restart_systemd_unit": self.restart_systemd_unit,
            "restart_lxc_service": self.restart_lxc_service,
            "restart_lxc_docker_container": self.restart_lxc_docker_container,
            "start_guest": partial(self.guest_power, verb="start"),
            "stop_guest": partial(self.guest_power, verb="stop"),
            "restart_guest": partial(self.guest_power, verb="reboot"),
            "reload_caddy": self.reload_caddy,
            "clear_journal_vacuum": self.vacuum_journal,
            "run_bash": partial(self.run_bash, deps),
        }
        return {name: self._tracked(deps, name, fn) for name, fn in raw.items()}

    async def read_file(
        self, node: str, path: str, vmid: str = "", start_line: int = 1, end_line: int = 200
    ) -> str:
        p = str(path).strip()
        if not p:
            return "error: empty path"
        start = max(1, int(start_line))
        end = max(start, min(int(end_line), start + 399))
        cmd = f"awk 'NR>={start} && NR<={end} {{printf \"%d: %s\\n\", NR, $0}}' {shlex.quote(p)}"
        res = await self._ssh.run_target(node, cmd, vmid=vmid)
        if res.returncode != 0:
            return f"error (rc={res.returncode}): {res.stderr or res.stdout}"
        return (res.stdout or "(empty file or line range)")[:5000]

    async def list_dir(self, node: str, path: str, vmid: str = "", depth: int = 2) -> str:
        p = str(path).strip()
        if not p:
            return "error: empty path"
        d = max(1, min(int(depth), 4))
        cmd = (
            f"ls -la {shlex.quote(p)} | head -n 100"
            if d == 1
            else f"find {shlex.quote(p)} -maxdepth {d} 2>/dev/null | head -n 120"
        )
        res = await self._ssh.run_target(node, cmd, vmid=vmid)
        if res.returncode != 0 and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr}"
        return (res.stdout or "(empty directory)")[:4500]

    async def find_files(
        self, node: str, path: str, pattern: str = "*", vmid: str = "", max_results: int = 50
    ) -> str:
        p = str(path).strip()
        pat = str(pattern).strip() or "*"
        if not p:
            return "error: empty path"
        lim = max(1, min(int(max_results), 100))
        cmd = f"find {shlex.quote(p)} -name {shlex.quote(pat)} 2>/dev/null | head -n {lim}"
        res = await self._ssh.run_target(node, cmd, vmid=vmid)
        if res.returncode != 0 and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr}"
        return (res.stdout or "(no matching files)")[:4500]

    async def grep_search(
        self, node: str, pattern: str, path: str, vmid: str = "", max_results: int = 50
    ) -> str:
        p = str(path).strip()
        pat = str(pattern).strip()
        if not p or not pat:
            return "error: path and pattern are required"
        lim = max(1, min(int(max_results), 100))
        cmd = (
            f"if command -v rg >/dev/null 2>&1; then "
            f"rg -n --no-heading -e {shlex.quote(pat)} {shlex.quote(p)} 2>/dev/null; "
            f"else grep -rnE -e {shlex.quote(pat)} {shlex.quote(p)} 2>/dev/null; fi "
            f"| head -n {lim}"
        )
        res = await self._ssh.run_target(node, cmd, vmid=vmid, options=SSHExecOptions(timeout_seconds=20.0))
        if res.returncode not in (0, 1) and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr}"
        return (res.stdout or "(no matches)")[:5000]

    async def write_file(
        self,
        deps: OperatorDeps,
        node: str,
        path: str,
        content: str,
        vmid: str = "",
        overwrite: bool = False,
    ) -> str:
        target_check = self._validate_target(node, vmid)
        p = str(path).strip()
        if target_check.error or not p:
            return target_check.error or "blocked: empty path"
        node_s, vmid_s = target_check.node, target_check.vmid

        if not overwrite:
            chk = await self._ssh.run_target(
                node_s, f"test -e {shlex.quote(p)} && echo EXISTS || echo MISSING", vmid=vmid_s
            )
            if chk.returncode == 0 and "EXISTS" in chk.stdout:
                return f"error: {p} already exists (pass overwrite=True to replace)"

        target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
        data = str(content)
        preview = f"Path: {p} ({len(data)} bytes, {len(data.splitlines())} lines)\n\n{data[:2400]}"
        outcome = await self._telegram.request_approval(deps, "Approve write_file?", target, preview)
        if not outcome.approved:
            return outcome.reason

        cmd = f'mkdir -p "$(dirname {shlex.quote(p)})" && cat > {shlex.quote(p)}'
        res = await self._ssh.run_target(
            node_s,
            cmd,
            vmid=vmid_s,
            options=SSHExecOptions(timeout_seconds=20.0, stdin_bytes=data.encode("utf-8")),
        )
        badge = "✅ Approved" if res.returncode == 0 else "⚠️ Approved"
        await self._telegram.edit_message(
            deps.chat_id,
            outcome.message_id,
            f"{outcome.prompt_html}\n\n<b>Status:</b> {badge} (write exit {res.returncode})",
        )
        return (
            f"ok: wrote {len(data)} bytes to {p}"
            if res.returncode == 0
            else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"
        )

    async def edit_file(
        self,
        deps: OperatorDeps,
        node: str,
        path: str,
        target_text: str,
        replacement: str,
        vmid: str = "",
    ) -> str:
        target_check = self._validate_target(node, vmid)
        p = str(path).strip()
        if target_check.error or not p or not target_text:
            return target_check.error or "blocked: path and target text are required"
        node_s, vmid_s = target_check.node, target_check.vmid

        read_res = await self._ssh.run_target(
            node_s,
            f"cat {shlex.quote(p)}",
            vmid=vmid_s,
            options=SSHExecOptions(timeout_seconds=15.0, strip_output=False),
        )
        if read_res.returncode != 0:
            return f"error reading {p} (rc={read_res.returncode}): {read_res.stderr.strip()}"
        if target_text not in read_res.stdout:
            return f"error: target text not found in {p}"

        updated = read_res.stdout.replace(target_text, replacement)
        diff_lines = list(
            difflib.unified_diff(
                read_res.stdout.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{p}",
                tofile=f"b/{p}",
                n=2,
            )
        )
        diff_preview = "".join(diff_lines)[:2600] or f"Update {p}"
        target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
        outcome = await self._telegram.request_approval(deps, "Approve edit_file?", target, diff_preview)
        if not outcome.approved:
            return outcome.reason

        write_res = await self._ssh.run_target(
            node_s,
            f"cat > {shlex.quote(p)}",
            vmid=vmid_s,
            options=SSHExecOptions(timeout_seconds=20.0, stdin_bytes=updated.encode("utf-8")),
        )
        badge = "✅ Approved" if write_res.returncode == 0 else "⚠️ Approved"
        await self._telegram.edit_message(
            deps.chat_id,
            outcome.message_id,
            f"{outcome.prompt_html}\n\n<b>Status:</b> {badge} (edit exit {write_res.returncode})",
        )
        return (
            f"ok: updated {p}"
            if write_res.returncode == 0
            else f"failed (rc={write_res.returncode}): {write_res.stderr or write_res.stdout}"
        )

    async def restart_systemd_unit(self, node: str, unit: str) -> str:
        clean_unit = unit[:-8] if unit.endswith(".service") else unit
        if (
            node not in self._settings.allowed_nodes
            or not re.fullmatch(r"[A-Za-z0-9@._-]+", clean_unit)
            or clean_unit in BLOCKED_SYSTEMD_UNITS
        ):
            return f"blocked: {node}/{clean_unit}"
        res = await self._ssh.run(
            node, f"systemctl restart {clean_unit}", SSHExecOptions(timeout_seconds=15.0)
        )
        return "ok" if res.returncode == 0 else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"

    async def restart_lxc_service(self, node: str, vmid: str, unit: str) -> str:
        clean_unit = unit[:-8] if unit.endswith(".service") else unit
        if (
            node not in self._settings.allowed_nodes
            or not str(vmid).isdigit()
            or not re.fullmatch(r"[A-Za-z0-9@._-]+", clean_unit)
            or clean_unit in BLOCKED_SYSTEMD_UNITS
        ):
            return f"blocked: {node}/lxc/{vmid}/{clean_unit}"
        res = await self._ssh.run(
            node,
            f"pct exec {vmid} -- sh -c 'if command -v systemctl >/dev/null 2>&1; then systemctl restart {clean_unit}; else rc-service {clean_unit} restart; fi'",
            SSHExecOptions(timeout_seconds=20.0),
        )
        return "ok" if res.returncode == 0 else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"

    async def restart_lxc_docker_container(self, node: str, vmid: str, container: str) -> str:
        if (
            node not in self._settings.allowed_nodes
            or not str(vmid).isdigit()
            or not re.fullmatch(r"[A-Za-z0-9_.-]+", container)
        ):
            return f"blocked: {node}/lxc/{vmid}/{container}"
        res = await self._ssh.run(
            node,
            f"pct exec {vmid} -- docker restart {container}",
            SSHExecOptions(timeout_seconds=30.0),
        )
        return "ok" if res.returncode == 0 else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"

    async def guest_power(self, node: str, vmid: str, verb: str) -> str:
        vmid_s = str(vmid)
        if (
            node not in self._settings.allowed_nodes
            or not vmid_s.isdigit()
            or verb not in ("start", "stop", "reboot")
        ):
            return f"blocked: {node}/{vmid_s}/{verb}"
        res = await self._ssh.run(
            node,
            f"pct {verb} {vmid_s} 2>/dev/null || qm {verb} {vmid_s}",
            SSHExecOptions(timeout_seconds=30.0),
        )
        return "ok" if res.returncode == 0 else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"

    async def reload_caddy(self) -> str:
        if (
            not self._settings.caddy_node
            or not self._settings.caddy_vmid.isdigit()
            or self._settings.caddy_node not in self._settings.allowed_nodes
        ):
            return "blocked: CADDY_NODE and CADDY_VMID are not configured"
        res = await self._ssh.run(
            self._settings.caddy_node,
            f"pct exec {self._settings.caddy_vmid} -- systemctl reload caddy",
            SSHExecOptions(timeout_seconds=15.0),
        )
        return "ok" if res.returncode == 0 else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"

    async def vacuum_journal(self, node: str) -> str:
        if node not in self._settings.allowed_nodes:
            return f"blocked: {node}"
        res = await self._ssh.run(
            node, "journalctl --vacuum-size=200M", SSHExecOptions(timeout_seconds=20.0)
        )
        return (
            res.stdout or "ok"
            if res.returncode == 0
            else f"failed (rc={res.returncode}): {res.stderr or res.stdout}"
        )

    async def run_bash(
        self,
        deps: OperatorDeps,
        node: str,
        command: str,
        vmid: str = "",
        timeout_seconds: int = 30,
    ) -> str:
        target_check = self._validate_target(node, vmid)
        cmd_str = str(command).strip()
        if target_check.error or not cmd_str:
            return target_check.error or "blocked: empty command"
        node_s, vmid_s = target_check.node, target_check.vmid
        clamped_timeout = max(5.0, min(float(timeout_seconds), 120.0))

        target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
        outcome = await self._telegram.request_approval(
            deps, "Approve bash command?", target, cmd_str
        )
        if not outcome.approved:
            return outcome.reason

        res = await self._ssh.run_target(
            node_s,
            cmd_str,
            vmid=vmid_s,
            options=SSHExecOptions(timeout_seconds=clamped_timeout, use_bash=True),
        )
        badge = "✅ Approved" if res.returncode == 0 else "⚠️ Approved"
        await self._telegram.edit_message(
            deps.chat_id,
            outcome.message_id,
            f"{outcome.prompt_html}\n\n<b>Status:</b> {badge} (exit {res.returncode})",
        )
        log_json("telegram_bash_executed", target=target, rc=res.returncode)
        parts = [f"rc={res.returncode}"]
        if res.stdout:
            parts.append(f"stdout:\n{res.stdout[:3500]}")
        if res.stderr:
            parts.append(f"stderr:\n{res.stderr[:1500]}")
        return "\n".join(parts)

    def _validate_target(self, node: str, vmid: str) -> _TargetCheck:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if node_s not in self._settings.allowed_nodes:
            return _TargetCheck(node_s, vmid_s, f"blocked: invalid node '{node_s}'")
        if vmid_s and not vmid_s.isdigit():
            return _TargetCheck(node_s, vmid_s, f"blocked: invalid vmid '{vmid_s}'")
        return _TargetCheck(node_s, vmid_s)

    def _tracked(
        self,
        deps: OperatorDeps,
        name: str,
        fn: Callable[..., Awaitable[str]],
    ) -> Callable[..., Awaitable[str]]:
        async def _wrapper(*args: object, **kwargs: object) -> str:
            arg_parts = [str(a)[:60] for a in args if str(a)]
            kw_parts = [f"{k}={str(v)[:50]}" for k, v in kwargs.items() if str(v)]
            args_str = ", ".join((arg_parts + kw_parts)[:3])
            await self._telegram.report_tool(deps, f"{name}({args_str})")
            return await fn(*args, **kwargs)

        return _wrapper
