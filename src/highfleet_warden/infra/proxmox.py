"""Proxmox VE SSH inspection and allowlisted remediation actions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from highfleet_warden.config import BLOCKED_SYSTEMD_UNITS, Settings
from highfleet_warden.infra.ssh import SSHClient, SSHExecOptions

ActionStatus = Literal["executed", "blocked", "failed"]


@dataclass(frozen=True)
class ActionOutcome:
    """Typed result of one guarded Proxmox action."""

    status: ActionStatus
    reason: str = ""
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""


class ProxmoxActions:
    """Runs the seven non-destructive Proxmox actions behind allowlist and input guards."""

    def __init__(self, settings: Settings, ssh: SSHClient) -> None:
        self._settings = settings
        self._ssh = ssh

    async def restart_systemd_unit(self, node: str, unit: str) -> ActionOutcome:
        clean_unit = normalize_unit_name(unit)
        if reason := self._unit_block_reason(node, clean_unit):
            return ActionOutcome(status="blocked", reason=reason)
        return await self._run(node, f"systemctl restart {clean_unit}", 15.0)

    async def restart_lxc_service(self, node: str, vmid: str, unit: str) -> ActionOutcome:
        clean_unit = normalize_unit_name(unit)
        if reason := self._unit_block_reason(node, clean_unit, vmid):
            return ActionOutcome(status="blocked", reason=reason)
        command = (
            f"pct exec {vmid} -- sh -c 'if command -v systemctl >/dev/null 2>&1; "
            f"then systemctl restart {clean_unit}; else rc-service {clean_unit} restart; fi'"
        )
        return await self._run(node, command, 20.0)

    async def restart_lxc_docker_container(
        self, node: str, vmid: str, container: str
    ) -> ActionOutcome:
        if node not in self._settings.allowed_nodes:
            return ActionOutcome(status="blocked", reason=f"node '{node}' is not in allowlist")
        if not _is_vmid(vmid) or not re.fullmatch(r"[A-Za-z0-9_.-]+", container):
            return ActionOutcome(
                status="blocked", reason=f"invalid vmid '{vmid}' or container '{container}'"
            )
        return await self._run(node, f"pct exec {vmid} -- docker restart {container}", 30.0)

    async def power_guest(self, node: str, vmid: str, verb: str) -> ActionOutcome:
        if node not in self._settings.allowed_nodes:
            return ActionOutcome(status="blocked", reason=f"node '{node}' is not in allowlist")
        if verb not in ("start", "stop", "reboot"):
            return ActionOutcome(status="blocked", reason=f"invalid verb '{verb}'")
        if not _is_vmid(vmid):
            return ActionOutcome(status="blocked", reason=f"invalid vmid '{vmid}'")
        return await self._run(node, f"pct {verb} {vmid} 2>/dev/null || qm {verb} {vmid}", 30.0)

    async def reload_caddy(self) -> ActionOutcome:
        node = self._settings.caddy_node
        vmid = self._settings.caddy_vmid
        if not node or not _is_vmid(vmid) or node not in self._settings.allowed_nodes:
            return ActionOutcome(
                status="blocked", reason="CADDY_NODE and CADDY_VMID are not configured"
            )
        return await self._run(node, f"pct exec {vmid} -- systemctl reload caddy", 15.0)

    async def vacuum_journal(self, node: str) -> ActionOutcome:
        if node not in self._settings.allowed_nodes:
            return ActionOutcome(status="blocked", reason=f"node '{node}' is not in allowlist")
        return await self._run(node, "journalctl --vacuum-size=200M", 20.0)

    async def _run(self, node: str, command: str, timeout_seconds: float) -> ActionOutcome:
        res = await self._ssh.run(node, command, SSHExecOptions(timeout_seconds=timeout_seconds))
        if res.returncode == 0:
            return ActionOutcome(status="executed", returncode=0, stdout=res.stdout)
        return ActionOutcome(
            status="failed",
            returncode=res.returncode,
            stdout=res.stdout,
            stderr=res.stderr,
        )

    def _unit_block_reason(self, node: str, unit: str, vmid: str | None = None) -> str:
        if node not in self._settings.allowed_nodes:
            return f"node '{node}' is not in allowlist"
        if vmid is not None and not _is_vmid(vmid):
            return f"invalid vmid '{vmid}'"
        if not re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
            return f"invalid unit name '{unit}'"
        if unit in BLOCKED_SYSTEMD_UNITS:
            return f"unit '{unit}' is protected from auto-restart"
        return ""


def normalize_unit_name(unit: str) -> str:
    """Return a systemd unit name without the optional `.service` suffix."""
    return unit[:-8] if unit.endswith(".service") else unit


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


def _is_vmid(vmid: str) -> bool:
    return str(vmid).isdigit()
