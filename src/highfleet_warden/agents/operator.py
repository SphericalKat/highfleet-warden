"""Interactive Telegram SRE operator agent with Proxmox, file, search, web, and approval-gated tools."""

from __future__ import annotations

import difflib
import re
import shlex
from collections.abc import Awaitable, Callable
from typing import Any

from pydantic_ai import Agent, RunContext
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from highfleet_warden.config import BLOCKED_SYSTEMD_UNITS, Settings
from highfleet_warden.models import OperatorDeps, OperatorReply
from highfleet_warden.observability import ObservabilityClient
from highfleet_warden.sandbox import run_monty_script
from highfleet_warden.ssh import SSHClient
from highfleet_warden.telegram import TelegramClient
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.web import WebClient


def build_operator_agent(
    settings: Settings,
    ssh: SSHClient,
    obs: ObservabilityClient,
    web: WebClient,
    telegram: TelegramClient,
    metrics: MetricsRegistry,
) -> Agent[OperatorDeps, OperatorReply]:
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
            "run_bash(node, command, vmid='', timeout=30), "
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

        async def _read_file(
            node: str, path: str, vmid: str = "", start_line: int = 1, end_line: int = 200
        ) -> str:
            p = str(path).strip()
            if not p:
                return "error: empty path"
            s = max(1, int(start_line))
            e = max(s, min(int(end_line), s + 399))
            cmd = f"awk 'NR>={s} && NR<={e} {{printf \"%d: %s\\n\", NR, $0}}' {shlex.quote(p)}"
            rc, out, err = await ssh.run_target(node, cmd, vmid=vmid, timeout=15.0)
            if rc != 0:
                return f"error (rc={rc}): {err or out}"
            return (out or "(empty file or line range)")[:5000]

        async def _list_dir(node: str, path: str, vmid: str = "", depth: int = 2) -> str:
            p = str(path).strip()
            if not p:
                return "error: empty path"
            d = max(1, min(int(depth), 4))
            if d == 1:
                cmd = f"ls -la {shlex.quote(p)} | head -n 100"
            else:
                cmd = f"find {shlex.quote(p)} -maxdepth {d} 2>/dev/null | head -n 120"
            rc, out, err = await ssh.run_target(node, cmd, vmid=vmid, timeout=15.0)
            if rc != 0 and not out:
                return f"error (rc={rc}): {err}"
            return (out or "(empty directory)")[:4500]

        async def _find_files(
            node: str, path: str, pattern: str = "*", vmid: str = "", max_results: int = 50
        ) -> str:
            p = str(path).strip()
            pat = str(pattern).strip() or "*"
            if not p:
                return "error: empty path"
            lim = max(1, min(int(max_results), 100))
            cmd = f"find {shlex.quote(p)} -name {shlex.quote(pat)} 2>/dev/null | head -n {lim}"
            rc, out, err = await ssh.run_target(node, cmd, vmid=vmid, timeout=15.0)
            if rc != 0 and not out:
                return f"error (rc={rc}): {err}"
            return (out or "(no matching files)")[:4500]

        async def _grep_search(
            node: str, pattern: str, path: str, vmid: str = "", max_results: int = 50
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
            rc, out, err = await ssh.run_target(node, cmd, vmid=vmid, timeout=20.0)
            if rc not in (0, 1) and not out:
                return f"error (rc={rc}): {err}"
            return (out or "(no matches)")[:5000]

        async def _write_file(
            node: str, path: str, content: str, vmid: str = "", overwrite: bool = False
        ) -> str:
            node_s = str(node).strip()
            vmid_s = str(vmid).strip()
            p = str(path).strip()
            if node_s not in settings.allowed_nodes:
                return f"blocked: invalid node '{node_s}'"
            if vmid_s and not vmid_s.isdigit():
                return f"blocked: invalid vmid '{vmid_s}'"
            if not p:
                return "blocked: empty path"

            if not overwrite:
                rc_chk, chk_out, _ = await ssh.run_target(
                    node_s, f"test -e {shlex.quote(p)} && echo EXISTS || echo MISSING", vmid=vmid_s
                )
                if rc_chk == 0 and "EXISTS" in chk_out:
                    return f"error: {p} already exists (pass overwrite=True to replace)"

            target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
            data = str(content)
            preview = f"Path: {p} ({len(data)} bytes, {len(data.splitlines())} lines)\n\n{data[:2400]}"
            approved, msg_id, prompt_html, reason = await telegram.request_approval(
                ctx.deps, "Approve write_file?", target, preview
            )
            if not approved:
                return reason

            cmd = f"mkdir -p \"$(dirname {shlex.quote(p)})\" && cat > {shlex.quote(p)}"
            rc, out, stderr = await ssh.run_target(
                node_s, cmd, vmid=vmid_s, timeout=20.0, stdin_bytes=data.encode("utf-8")
            )
            badge = "✅ Approved" if rc == 0 else "⚠️ Approved"
            await telegram.edit_message(
                ctx.deps.chat_id,
                msg_id,
                f"{prompt_html}\n\n<b>Status:</b> {badge} (write exit {rc})",
            )
            return f"ok: wrote {len(data)} bytes to {p}" if rc == 0 else f"failed (rc={rc}): {stderr or out}"

        async def _edit_file(
            node: str, path: str, target_text: str, replacement: str, vmid: str = ""
        ) -> str:
            node_s = str(node).strip()
            vmid_s = str(vmid).strip()
            p = str(path).strip()
            if node_s not in settings.allowed_nodes:
                return f"blocked: invalid node '{node_s}'"
            if vmid_s and not vmid_s.isdigit():
                return f"blocked: invalid vmid '{vmid_s}'"
            if not p or not target_text:
                return "blocked: path and target text are required"

            rc_r, current, err_r = await ssh.run_target(
                node_s, f"cat {shlex.quote(p)}", vmid=vmid_s, timeout=15.0, strip_output=False
            )
            if rc_r != 0:
                return f"error reading {p} (rc={rc_r}): {err_r.strip()}"
            if target_text not in current:
                return f"error: target text not found in {p}"

            updated = current.replace(target_text, replacement)
            diff_lines = list(
                difflib.unified_diff(
                    current.splitlines(keepends=True),
                    updated.splitlines(keepends=True),
                    fromfile=f"a/{p}",
                    tofile=f"b/{p}",
                    n=2,
                )
            )
            diff_preview = "".join(diff_lines)[:2600] or f"Update {p}"
            target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
            approved, msg_id, prompt_html, reason = await telegram.request_approval(
                ctx.deps, "Approve edit_file?", target, diff_preview
            )
            if not approved:
                return reason

            rc_w, out_w, err_w = await ssh.run_target(
                node_s,
                f"cat > {shlex.quote(p)}",
                vmid=vmid_s,
                timeout=20.0,
                stdin_bytes=updated.encode("utf-8"),
            )
            badge = "✅ Approved" if rc_w == 0 else "⚠️ Approved"
            await telegram.edit_message(
                ctx.deps.chat_id,
                msg_id,
                f"{prompt_html}\n\n<b>Status:</b> {badge} (edit exit {rc_w})",
            )
            return f"ok: updated {p}" if rc_w == 0 else f"failed (rc={rc_w}): {err_w or out_w}"

        async def _restart_systemd_unit(node: str, unit: str) -> str:
            unit = unit[:-8] if unit.endswith(".service") else unit
            if (
                node not in settings.allowed_nodes
                or not re.fullmatch(r"[A-Za-z0-9@._-]+", unit)
                or unit in BLOCKED_SYSTEMD_UNITS
            ):
                return f"blocked: {node}/{unit}"
            rc, out, err = await ssh.run(node, f"systemctl restart {unit}", timeout=15.0)
            return "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _restart_lxc_service(node: str, vmid: str, unit: str) -> str:
            unit = unit[:-8] if unit.endswith(".service") else unit
            if (
                node not in settings.allowed_nodes
                or not str(vmid).isdigit()
                or not re.fullmatch(r"[A-Za-z0-9@._-]+", unit)
                or unit in BLOCKED_SYSTEMD_UNITS
            ):
                return f"blocked: {node}/lxc/{vmid}/{unit}"
            rc, out, err = await ssh.run(
                node,
                f"pct exec {vmid} -- sh -c 'if command -v systemctl >/dev/null 2>&1; then systemctl restart {unit}; else rc-service {unit} restart; fi'",
                timeout=20.0,
            )
            return "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _restart_lxc_docker_container(node: str, vmid: str, container: str) -> str:
            if (
                node not in settings.allowed_nodes
                or not str(vmid).isdigit()
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", container)
            ):
                return f"blocked: {node}/lxc/{vmid}/{container}"
            rc, out, err = await ssh.run(
                node, f"pct exec {vmid} -- docker restart {container}", timeout=30.0
            )
            return "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _guest_power(node: str, vmid: str, verb: str) -> str:
            if (
                node not in settings.allowed_nodes
                or not str(vmid).isdigit()
                or verb not in ("start", "stop", "reboot")
            ):
                return f"blocked: {node}/{vmid}/{verb}"
            rc, out, err = await ssh.run(
                node, f"pct {verb} {vmid} 2>/dev/null || qm {verb} {vmid}", timeout=30.0
            )
            return "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _reload_caddy() -> str:
            if (
                not settings.caddy_node
                or not settings.caddy_vmid.isdigit()
                or settings.caddy_node not in settings.allowed_nodes
            ):
                return "blocked: CADDY_NODE and CADDY_VMID are not configured"
            rc, out, err = await ssh.run(
                settings.caddy_node,
                f"pct exec {settings.caddy_vmid} -- systemctl reload caddy",
                timeout=15.0,
            )
            return "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _vacuum_journal(node: str) -> str:
            if node not in settings.allowed_nodes:
                return f"blocked: {node}"
            rc, out, err = await ssh.run(node, "journalctl --vacuum-size=200M", timeout=20.0)
            return out or "ok" if rc == 0 else f"failed (rc={rc}): {err or out}"

        async def _run_bash(node: str, command: str, vmid: str = "", timeout: int = 30) -> str:
            node_s = str(node).strip()
            vmid_s = str(vmid).strip()
            cmd_str = str(command).strip()
            if node_s not in settings.allowed_nodes:
                return f"blocked: invalid node '{node_s}'"
            if vmid_s and not vmid_s.isdigit():
                return f"blocked: invalid vmid '{vmid_s}'"
            if not cmd_str:
                return "blocked: empty command"
            clamped_timeout = max(5.0, min(float(timeout), 120.0))

            target = f"{node_s} / lxc/{vmid_s}" if vmid_s else node_s
            approved, msg_id, prompt_html, reason = await telegram.request_approval(
                ctx.deps, "Approve bash command?", target, cmd_str
            )
            if not approved:
                return reason

            rc, out, stderr = await ssh.run_target(
                node_s, cmd_str, vmid=vmid_s, timeout=clamped_timeout, use_bash=True
            )
            badge = "✅ Approved" if rc == 0 else "⚠️ Approved"
            await telegram.edit_message(
                ctx.deps.chat_id,
                msg_id,
                f"{prompt_html}\n\n<b>Status:</b> {badge} (exit {rc})",
            )
            log_json("telegram_bash_executed", target=target, rc=rc)
            parts = [f"rc={rc}"]
            if out:
                parts.append(f"stdout:\n{out[:3500]}")
            if stderr:
                parts.append(f"stderr:\n{stderr[:1500]}")
            return "\n".join(parts)

        def _tracked(
            name: str, fn: Callable[..., Awaitable[str]]
        ) -> Callable[..., Awaitable[str]]:
            async def _wrapper(*args: Any, **kwargs: Any) -> str:
                arg_parts = [str(a)[:60] for a in args if str(a)]
                kw_parts = [f"{k}={str(v)[:50]}" for k, v in kwargs.items() if str(v)]
                args_str = ", ".join((arg_parts + kw_parts)[:3])
                await telegram.report_tool(ctx.deps, f"{name}({args_str})")
                return await fn(*args, **kwargs)

            return _wrapper

        return await run_monty_script(
            code,
            external_lookup={
                "inspect_proxmox_node": _tracked("inspect_proxmox_node", obs.inspect_node),
                "list_guests": _tracked("list_guests", obs.list_guests),
                "query_victorialogs": _tracked("query_victorialogs", obs.query_logs),
                "query_victoriametrics": _tracked("query_victoriametrics", obs.query_metrics),
                "read_file": _tracked("read_file", _read_file),
                "list_dir": _tracked("list_dir", _list_dir),
                "find_files": _tracked("find_files", _find_files),
                "grep_search": _tracked("grep_search", _grep_search),
                "write_file": _tracked("write_file", _write_file),
                "edit_file": _tracked("edit_file", _edit_file),
                "search_web": _tracked("search_web", web.search_web),
                "fetch_url": _tracked("fetch_url", web.fetch_url),
                "restart_systemd_unit": _tracked("restart_systemd_unit", _restart_systemd_unit),
                "restart_lxc_service": _tracked("restart_lxc_service", _restart_lxc_service),
                "restart_lxc_docker_container": _tracked(
                    "restart_lxc_docker_container", _restart_lxc_docker_container
                ),
                "start_guest": _tracked(
                    "start_guest", lambda node, vmid: _guest_power(node, str(vmid), "start")
                ),
                "stop_guest": _tracked(
                    "stop_guest", lambda node, vmid: _guest_power(node, str(vmid), "stop")
                ),
                "restart_guest": _tracked(
                    "restart_guest", lambda node, vmid: _guest_power(node, str(vmid), "reboot")
                ),
                "reload_caddy": _tracked("reload_caddy", _reload_caddy),
                "clear_journal_vacuum": _tracked("clear_journal_vacuum", _vacuum_journal),
                "run_bash": _tracked("run_bash", _run_bash),
            },
        )

    return agent
