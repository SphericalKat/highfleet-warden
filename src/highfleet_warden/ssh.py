"""Async SSH command runner and Proxmox alert label resolvers."""

from __future__ import annotations

import asyncio
import re
import shlex
from typing import Any

from highfleet_warden.config import Settings


def resolve_node(labels: dict[str, Any], settings: Settings) -> str:
    for key in ("node", "host"):
        val = str(labels.get(key, "")).strip()
        if val in settings.pve_nodes:
            return val
    instance = str(labels.get("instance", "")).strip()
    if instance:
        host_part = instance.split(":")[0]
        if host_part in settings.pve_nodes:
            return host_part
        if host_part in settings.ip_to_node:
            return settings.ip_to_node[host_part]
    return ""


def resolve_vmid(labels: dict[str, Any]) -> str:
    for key in ("vmid", "id"):
        val = str(labels.get(key, "")).strip()
        if val.isdigit():
            return val
        match = re.match(r"^(?:lxc|qemu)/(\d+)$", val)
        if match:
            return match.group(1)
    return ""


def resolve_unit(labels: dict[str, Any]) -> str:
    for key in ("unit", "name", "service"):
        val = str(labels.get(key, "")).strip()
        if val.endswith(".service"):
            return val[:-8]
        if key == "unit" and val:
            return val
    return ""


class SSHClient:
    """Executes non-interactive SSH commands against allowlisted Proxmox nodes and LXCs."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def run(
        self,
        node: str,
        remote_cmd: str,
        timeout: float = 10.0,
        stdin_bytes: bytes | None = None,
        strip_output: bool = True,
    ) -> tuple[int, str, str]:
        ip = self._settings.pve_nodes.get(node)
        if not ip:
            return 1, "", f"unknown node: {node}"
        cmd = [
            "ssh",
            "-T",
            "-i",
            self._settings.ssh_key_path,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self._settings.ssh_known_hosts}",
            "-o",
            "ConnectTimeout=5",
            f"root@{ip}",
            remote_cmd,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes), timeout=timeout
            )
            stdout_s = stdout_b.decode("utf-8", errors="replace")
            stderr_s = stderr_b.decode("utf-8", errors="replace")
            if strip_output:
                stdout_s = stdout_s.strip()
                stderr_s = stderr_s.strip()
            return proc.returncode or 0, stdout_s, stderr_s
        except TimeoutError:
            return 124, "", "ssh command timed out"
        except Exception as exc:
            return 1, "", str(exc)

    async def run_target(
        self,
        node: str,
        cmd: str,
        vmid: str = "",
        timeout: float = 15.0,
        use_bash: bool = False,
        stdin_bytes: bytes | None = None,
        strip_output: bool = True,
    ) -> tuple[int, str, str]:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if node_s not in self._settings.allowed_nodes:
            return 1, "", f"invalid node '{node_s}'"
        if vmid_s and not vmid_s.isdigit():
            return 1, "", f"invalid vmid '{vmid_s}'"

        quoted = shlex.quote(cmd)
        if vmid_s:
            if use_bash:
                inner = (
                    f"if command -v bash >/dev/null 2>&1; then bash -lc {quoted}; "
                    f"else sh -c {quoted}; fi"
                )
                remote_cmd = f"pct exec {vmid_s} -- sh -c {shlex.quote(inner)}"
            else:
                remote_cmd = f"pct exec {vmid_s} -- sh -c {quoted}"
        else:
            remote_cmd = f"bash -lc {quoted}" if use_bash else f"sh -c {quoted}"
        return await self.run(
            node_s,
            remote_cmd,
            timeout=timeout,
            stdin_bytes=stdin_bytes,
            strip_output=strip_output,
        )
