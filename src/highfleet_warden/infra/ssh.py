"""Async SSH adapter for allowlisted Proxmox nodes and LXC containers."""

from __future__ import annotations

import asyncio
import contextlib

from highfleet_warden.config import Settings
from highfleet_warden.infra.proxmox import RemoteResult


class SSHShell:
    """Runs non-interactive SSH commands against allowlisted Proxmox nodes."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def run(
        self,
        node: str,
        command: str,
        *,
        timeout_seconds: float,
        stdin: bytes | None = None,
    ) -> RemoteResult:
        ip = self._settings.pve_nodes.get(node)
        if not ip:
            return RemoteResult(1, "", f"unknown node: {node}")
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
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=2",
            f"root@{ip}",
            command,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=(
                    asyncio.subprocess.PIPE
                    if stdin is not None
                    else asyncio.subprocess.DEVNULL
                ),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            return RemoteResult(1, "", str(exc))
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin),
                timeout=timeout_seconds,
            )
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
                await proc.wait()
            return RemoteResult(124, "", "ssh command timed out")
        except OSError as exc:
            return RemoteResult(1, "", str(exc))
        return RemoteResult(
            proc.returncode or 0,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )
