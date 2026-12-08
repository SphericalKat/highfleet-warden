"""Read-only VictoriaMetrics, VictoriaLogs, and Proxmox node inspection clients."""

from __future__ import annotations

import json
import re

import httpx

from highfleet_warden.config import Settings
from highfleet_warden.models import SSHExecOptions
from highfleet_warden.ssh import SSHClient


async def query_logs(vl_url: str, logsql: str, limit: int = 20) -> str:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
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
                    obj = json.loads(line)
                    ts = obj.get("_time", "")
                    msg = obj.get("_msg", line)
                    unit = obj.get("unit", obj.get("job", ""))
                    lines.append(f"{ts} [{unit}] {msg}")
                except json.JSONDecodeError:
                    lines.append(line)
            return "\n".join(lines[-limit:]) if lines else "(no matching logs)"
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaLogs query failed: {exc})"


async def query_metrics(vm_url: str, promql: str) -> str:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                f"{vm_url}/api/v1/query",
                params={"query": promql},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {}).get("result", [])
            if not data:
                return "(no series returned)"
            out = []
            for item in data[:15]:
                metric = item.get("metric", {})
                val = item.get("value", [None, ""])[1]
                out.append(f"{metric} = {val}")
            return "\n".join(out)
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaMetrics query failed: {exc})"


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
