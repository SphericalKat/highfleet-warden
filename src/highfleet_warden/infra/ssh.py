"""Async SSH command runner for allowlisted Proxmox nodes and LXC containers."""

from __future__ import annotations

import asyncio
import contextlib
import shlex
from dataclasses import dataclass

from highfleet_warden.config import Settings


@dataclass(frozen=True)
class SSHExecOptions:
    """Execution options for SSHClient commands."""

    timeout_seconds: float = 15.0
    use_bash: bool = False
    stdin_bytes: bytes | None = None
    strip_output: bool = True


@dataclass(frozen=True)
class SSHResult:
    """Typed result of an SSH command execution."""

    returncode: int
    stdout: str
    stderr: str


class SSHClient:
    """Executes non-interactive SSH commands against allowlisted Proxmox nodes and LXCs."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def run(
        self,
        node: str,
        remote_cmd: str,
        options: SSHExecOptions | None = None,
    ) -> SSHResult:
        opts = options or SSHExecOptions(timeout_seconds=10.0)
        ip = self._settings.pve_nodes.get(node)
        if not ip:
            return SSHResult(1, "", f"unknown node: {node}")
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
            remote_cmd,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=(
                    asyncio.subprocess.PIPE
                    if opts.stdin_bytes is not None
                    else asyncio.subprocess.DEVNULL
                ),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            return SSHResult(1, "", str(exc))
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=opts.stdin_bytes),
                timeout=opts.timeout_seconds,
            )
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
                await proc.wait()
            return SSHResult(124, "", "ssh command timed out")
        except OSError as exc:
            return SSHResult(1, "", str(exc))
        stdout_s = stdout_b.decode("utf-8", errors="replace")
        stderr_s = stderr_b.decode("utf-8", errors="replace")
        if opts.strip_output:
            stdout_s = stdout_s.strip()
            stderr_s = stderr_s.strip()
        return SSHResult(proc.returncode or 0, stdout_s, stderr_s)

    async def run_target(
        self,
        node: str,
        cmd: str,
        vmid: str = "",
        options: SSHExecOptions | None = None,
    ) -> SSHResult:
        opts = options or SSHExecOptions()
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if node_s not in self._settings.allowed_nodes:
            return SSHResult(1, "", f"invalid node '{node_s}'")
        if vmid_s and not vmid_s.isdigit():
            return SSHResult(1, "", f"invalid vmid '{vmid_s}'")

        quoted = shlex.quote(cmd)
        if vmid_s:
            if opts.use_bash:
                inner = (
                    f"if command -v bash >/dev/null 2>&1; then bash -lc {quoted}; "
                    f"else sh -c {quoted}; fi"
                )
                remote_cmd = f"pct exec {vmid_s} -- sh -c {shlex.quote(inner)}"
            else:
                remote_cmd = f"pct exec {vmid_s} -- sh -c {quoted}"
        else:
            remote_cmd = f"bash -lc {quoted}" if opts.use_bash else f"sh -c {quoted}"
        return await self.run(node_s, remote_cmd, options=opts)
