"""Read-only VictoriaMetrics, VictoriaLogs, and Proxmox node inspection adapters."""

from __future__ import annotations

import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx
from pydantic import BaseModel, ConfigDict, Field

from highfleet_warden.config import Settings
from highfleet_warden.infra.ssh import SSHClient, SSHExecOptions


async def query_logs(
    vl_url: str,
    logsql: str,
    limit: int = 20,
    *,
    client: httpx.AsyncClient | None = None,
) -> str:
    try:
        async with _http_client(client) as http:
            resp = await http.post(
                f"{vl_url}/select/logsql/query",
                data={"query": logsql, "limit": str(min(max(int(limit), 1), 50))},
            )
            resp.raise_for_status()
        lines: list[str] = []
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = _LogEntry.model_validate_json(line)
            except ValueError:
                lines.append(line)
                continue
            unit = entry.unit or entry.job
            lines.append(f"{entry.time} [{unit}] {entry.message or line}")
        return "\n".join(lines[-limit:]) if lines else "(no matching logs)"
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaLogs query failed: {exc})"


async def query_metrics(
    vm_url: str,
    promql: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> str:
    try:
        async with _http_client(client) as http:
            resp = await http.get(
                f"{vm_url}/api/v1/query",
                params={"query": promql},
            )
            resp.raise_for_status()
        series = _MetricsResponse.model_validate(resp.json()).data.result
        if not series:
            return "(no series returned)"
        return "\n".join(f"{item.metric} = {item.value[1]}" for item in series[:15])
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaMetrics query failed: {exc})"


@asynccontextmanager
async def _http_client(client: httpx.AsyncClient | None) -> AsyncGenerator[httpx.AsyncClient]:
    if client is not None:
        yield client
        return
    async with httpx.AsyncClient(timeout=8.0) as owned:
        yield owned


class _LogEntry(BaseModel):
    """One JSON line from a VictoriaLogs query response."""

    model_config = ConfigDict(extra="ignore", validate_by_name=True)

    time: str = Field(default="", validation_alias="_time")
    message: str = Field(default="", validation_alias="_msg")
    unit: str = ""
    job: str = ""


class _MetricSeries(BaseModel):
    """One time series from a VictoriaMetrics instant query response."""

    metric: dict[str, str] = Field(default_factory=dict)
    value: tuple[float, str]


class _MetricsData(BaseModel):
    """The `data` object of a VictoriaMetrics query response."""

    result: list[_MetricSeries] = Field(default_factory=list)


class _MetricsResponse(BaseModel):
    """A VictoriaMetrics instant query response."""

    data: _MetricsData = Field(default_factory=_MetricsData)


class ProxmoxInspector:
    """Runs read-only SSH diagnostics against allowlisted Proxmox nodes."""

    def __init__(self, settings: Settings, ssh: SSHClient) -> None:
        self._settings = settings
        self._ssh = ssh

    async def inspect_node(self, node: str, vmid: str = "", unit: str = "") -> str:
        if node not in self._settings.allowed_nodes:
            return (
                f"(node '{node}' is not in allowed cluster nodes "
                f"{sorted(self._settings.allowed_nodes)})"
            )
        parts = [
            "echo '--- uptime ---'; uptime",
            "echo '--- df / ---'; df -h /",
            "echo '--- failed units ---'; systemctl --failed --no-pager --plain",
        ]
        if unit and re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
            parts.append(
                f"echo '--- unit {unit} ---'; systemctl status {unit} --no-pager -n 10 || true"
            )
        vmid_s = str(vmid).strip()
        if vmid_s and vmid_s.isdigit():
            parts.append(
                f"echo '--- guest {vmid_s} ---'; pct status {vmid_s} 2>/dev/null || qm status {vmid_s} 2>/dev/null || true"
            )
            parts.append(
                f"pct config {vmid_s} 2>/dev/null | grep -E '^(hostname|onboot|memory|cores|rootfs):' || true"
            )
            parts.append(
                f"echo '--- inside lxc {vmid_s} failed units ---'; pct exec {vmid_s} -- systemctl --failed --no-pager --plain 2>/dev/null || true"
            )
            if unit and re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
                parts.append(
                    f"echo '--- inside lxc {vmid_s} unit {unit} ---'; pct exec {vmid_s} -- systemctl status {unit} --no-pager -n 10 2>/dev/null || true"
                )
            parts.append(
                f"echo '--- inside lxc {vmid_s} docker ---'; pct exec {vmid_s} -- docker ps -a --format '{{{{.Names}}}}|{{{{.State}}}}|{{{{.Status}}}}' 2>/dev/null || true"
            )
        res = await self._ssh.run(node, "; ".join(parts), SSHExecOptions(timeout_seconds=10.0))
        if res.returncode != 0 and not res.stdout:
            return f"(SSH failed rc={res.returncode}: {res.stderr})"
        return res.stdout[:2500]

    async def list_guests(self, node: str) -> str:
        if node not in self._settings.allowed_nodes:
            return f"invalid node: {node}"
        res = await self._ssh.run(
            node,
            "echo '--- LXCs ---'; pct list; echo '--- VMs ---'; qm list",
            SSHExecOptions(timeout_seconds=10.0),
        )
        return res.stdout if res.returncode == 0 else f"error (rc={res.returncode}): {res.stderr}"
