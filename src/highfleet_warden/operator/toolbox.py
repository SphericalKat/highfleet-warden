"""Operator Monty sandbox toolbox: Proxmox, file, search, web research, and approval-gated tools."""

from __future__ import annotations

import contextlib
import difflib
import html
import json
import re
from collections.abc import Awaitable, Callable
from functools import partial
from typing import Any

import httpx
from pydantic import BaseModel, Field

from highfleet_warden.config import Settings
from highfleet_warden.infra.observability import query_logs, query_metrics
from highfleet_warden.infra.proxmox import ActionOutcome, ProxmoxCluster
from highfleet_warden.operator.models import ApprovalDecision, OperatorDeps
from highfleet_warden.telemetry import log_json


class _ExaContentItem(BaseModel):
    """One content block in an Exa MCP tool result."""

    type: str = ""
    text: str = ""


class _ExaResult(BaseModel):
    """Result object returned by the Exa MCP `web_search_exa` tool."""

    content: list[_ExaContentItem] = Field(default_factory=list)


class _ExaEnvelope(BaseModel):
    """JSON-RPC payload carrying an Exa MCP tool result."""

    result: _ExaResult | None = None


class OperatorToolbox:
    """Cohesive set of Proxmox, file, search, web, and approval-gated tools for the operator sandbox."""

    def __init__(
        self,
        settings: Settings,
        cluster: ProxmoxCluster,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._cluster = cluster
        self._http_client = http_client

    def build_lookup(self, deps: OperatorDeps) -> dict[str, Callable[..., Any]]:
        raw: dict[str, Callable[..., Awaitable[str]]] = {
            "inspect_proxmox_node": self._cluster.inspect_node,
            "list_guests": self._cluster.list_guests,
            "query_victorialogs": partial(query_logs, self._settings.vl_url, client=self._http_client),
            "query_victoriametrics": partial(
                query_metrics, self._settings.vm_url, client=self._http_client
            ),
            "read_file": self.read_file,
            "list_dir": self.list_dir,
            "find_files": self.find_files,
            "grep_search": self.grep_search,
            "write_file": partial(self.write_file, deps),
            "edit_file": partial(self.edit_file, deps),
            "search_web": partial(
                search_web, self._settings.exa_mcp_url, client=self._http_client
            ),
            "fetch_url": partial(fetch_url, client=self._http_client),
            "restart_systemd_unit": self._action_tool(self._cluster.restart_systemd_unit),
            "restart_lxc_service": self._action_tool(self._cluster.restart_lxc_service),
            "restart_lxc_docker_container": self._action_tool(
                self._cluster.restart_lxc_docker_container
            ),
            "start_guest": self._action_tool(partial(self._cluster.power_guest, verb="start")),
            "stop_guest": self._action_tool(partial(self._cluster.power_guest, verb="stop")),
            "restart_guest": self._action_tool(partial(self._cluster.power_guest, verb="reboot")),
            "reload_caddy": self._action_tool(self._cluster.reload_caddy),
            "clear_journal_vacuum": self._action_tool(self._cluster.vacuum_journal),
            "run_bash": partial(self.run_bash, deps),
        }
        return {name: self._tracked(deps, name, fn) for name, fn in raw.items()}

    async def read_file(
        self, node: str, path: str, vmid: str = "", start_line: int = 1, end_line: int = 200
    ) -> str:
        return await self._cluster.read_file(
            node, path, vmid=vmid, start_line=start_line, end_line=end_line
        )

    async def list_dir(self, node: str, path: str, vmid: str = "", depth: int = 2) -> str:
        return await self._cluster.list_dir(node, path, vmid=vmid, depth=depth)

    async def find_files(
        self, node: str, path: str, pattern: str = "*", vmid: str = "", max_results: int = 50
    ) -> str:
        return await self._cluster.find_files(
            node, path, pattern=pattern, vmid=vmid, max_results=max_results
        )

    async def grep_search(
        self, node: str, pattern: str, path: str, vmid: str = "", max_results: int = 50
    ) -> str:
        return await self._cluster.grep_search(
            node, pattern, path, vmid=vmid, max_results=max_results
        )

    async def write_file(
        self,
        deps: OperatorDeps,
        node: str,
        path: str,
        content: str,
        vmid: str = "",
        overwrite: bool = False,
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        p = str(path).strip()
        if reason := self._cluster.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
        if not p:
            return "blocked: empty path"

        if not overwrite and await self._cluster.path_exists(node_s, p, vmid_s):
            return f"error: {p} already exists (pass overwrite=True to replace)"

        data = str(content)
        preview = f"Path: {p} ({len(data)} bytes, {len(data.splitlines())} lines)\n\n{data[:2400]}"
        decision = await self._request_approval(
            deps, "Approve write_file?", _target_label(node_s, vmid_s), preview
        )
        if not decision.approved:
            return decision.reason

        outcome = await self._cluster.write_file(node_s, p, data, vmid_s)
        if outcome.status == "executed":
            return f"ok: wrote {len(data)} bytes to {p}"
        return _outcome_line(outcome)

    async def edit_file(
        self,
        deps: OperatorDeps,
        node: str,
        path: str,
        target_text: str,
        replacement: str,
        vmid: str = "",
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        p = str(path).strip()
        reason = self._cluster.target_error(node_s, vmid_s)
        if reason or not p or not target_text:
            return f"blocked: {reason or 'path and target text are required'}"

        read = await self._cluster.read_text(node_s, p, vmid_s)
        if read.status != "executed":
            return f"error reading {p} (rc={read.returncode}): {read.stderr.strip()}"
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
        decision = await self._request_approval(
            deps, "Approve edit_file?", _target_label(node_s, vmid_s), diff_preview
        )
        if not decision.approved:
            return decision.reason

        write = await self._cluster.write_file(node_s, p, updated, vmid_s)
        if write.status == "executed":
            return f"ok: updated {p}"
        return _outcome_line(write)

    async def run_bash(
        self,
        deps: OperatorDeps,
        node: str,
        command: str,
        vmid: str = "",
        timeout_seconds: int = 30,
    ) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        cmd_str = str(command).strip()
        if reason := self._cluster.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
        if not cmd_str:
            return "blocked: empty command"

        target = _target_label(node_s, vmid_s)
        decision = await self._request_approval(deps, "Approve bash command?", target, cmd_str)
        if not decision.approved:
            return decision.reason

        outcome = await self._cluster.run_shell(
            node_s, cmd_str, vmid=vmid_s, timeout_seconds=float(timeout_seconds)
        )
        log_json("operator_bash_executed", target=target, rc=outcome.returncode)
        parts = [f"rc={outcome.returncode}"]
        if outcome.stdout:
            parts.append(f"stdout:\n{outcome.stdout[:3500]}")
        if outcome.stderr:
            parts.append(f"stderr:\n{outcome.stderr[:1500]}")
        return "\n".join(parts)

    async def _request_approval(
        self, deps: OperatorDeps, title: str, target: str, preview: str
    ) -> ApprovalDecision:
        if deps.approve is None:
            return ApprovalDecision(approved=False, reason="denied: no approval handler configured")
        return await deps.approve(title, target, preview)

    def _action_tool(
        self, action: Callable[..., Awaitable[ActionOutcome]]
    ) -> Callable[..., Awaitable[str]]:
        async def _run(*args: object, **kwargs: object) -> str:
            outcome = await action(*args, **kwargs)
            if outcome.status == "executed":
                return outcome.stdout or "ok"
            return _outcome_line(outcome)

        return _run

    def _tracked(
        self,
        deps: OperatorDeps,
        name: str,
        fn: Callable[..., Awaitable[str]],
    ) -> Callable[..., Awaitable[str]]:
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


async def fetch_url(
    url: str, max_chars: int = 8000, *, client: httpx.AsyncClient | None = None
) -> str:
    target = str(url).strip()
    if not target.startswith(("http://", "https://")):
        return "error: url must start with http:// or https://"
    limit = max(500, min(int(max_chars), 12000))
    try:
        if client is not None:
            return _page_text(await client.get(target), limit)
        async with httpx.AsyncClient(
            timeout=12.0,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; highfleet-warden/0.1)"},
        ) as owned:
            return _page_text(await owned.get(target), limit)
    except (httpx.HTTPError, ValueError) as exc:
        return f"(fetch_url failed: {exc})"


async def search_web(
    exa_mcp_url: str,
    query: str,
    max_results: int = 5,
    *,
    client: httpx.AsyncClient | None = None,
) -> str:
    q = str(query).strip()
    if not q:
        return "error: empty search query"
    limit = max(1, min(int(max_results), 8))
    try:
        if client is not None:
            resp = await _post_exa_search(client, exa_mcp_url, q, limit)
        else:
            async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as owned:
                resp = await _post_exa_search(owned, exa_mcp_url, q, limit)

        body = resp.text
        ctype = resp.headers.get("content-type", "").lower()
        payloads: list[object] = []
        if "text/event-stream" in ctype or body.lstrip().startswith("event:"):
            for line in body.splitlines():
                if line.startswith("data: "):
                    with contextlib.suppress(json.JSONDecodeError):
                        payloads.append(json.loads(line[6:]))
        else:
            with contextlib.suppress(json.JSONDecodeError):
                payloads.append(json.loads(body))

        texts: list[str] = []
        for payload in payloads:
            with contextlib.suppress(ValueError):
                envelope = _ExaEnvelope.model_validate(payload)
                if envelope.result is None:
                    continue
                texts.extend(
                    item.text
                    for item in envelope.result.content
                    if item.type == "text" and item.text
                )
        return ("\n\n".join(texts).strip() or "(no search results)")[:6000]
    except (httpx.HTTPError, ValueError) as exc:
        return f"(search_web failed: {exc})"


async def _post_exa_search(
    client: httpx.AsyncClient, exa_mcp_url: str, query: str, limit: int
) -> httpx.Response:
    resp = await client.post(
        exa_mcp_url,
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "web_search_exa",
                "arguments": {"query": query, "numResults": limit},
            },
        },
    )
    resp.raise_for_status()
    return resp


def _page_text(resp: httpx.Response, limit: int) -> str:
    resp.raise_for_status()
    ctype = resp.headers.get("content-type", "").lower()
    text = resp.text
    if "html" in ctype:
        text = re.sub(r"(?is)<(script|style|noscript).*?>.*?</\1>", " ", text)
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        text = html.unescape(text)
        text = text.replace("\r", "\n")
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()[:limit] or "(empty response)"
