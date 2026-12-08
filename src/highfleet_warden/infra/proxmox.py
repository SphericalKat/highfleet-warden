"""Proxmox VE cluster access: guards, diagnostics, allowlisted actions, and remote primitives."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Literal, Protocol

from highfleet_warden.config import Settings

BLOCKED_SYSTEMD_UNITS: frozenset[str] = frozenset(
    {
        "ssh",
        "sshd",
        "networking",
        "ifupdown2",
        "corosync",
        "pve-cluster",
        "systemd-journald",
    }
)

ActionStatus = Literal["executed", "blocked", "failed"]


@dataclass(frozen=True)
class RemoteResult:
    """Raw result of one command run on a cluster node."""

    returncode: int
    stdout: str
    stderr: str


class RemoteShell(Protocol):
    """Runs one shell command on a named cluster node."""

    async def run(
        self, node: str, command: str, *, timeout_seconds: float, stdin: bytes | None = None
    ) -> RemoteResult: ...


@dataclass(frozen=True)
class ActionOutcome:
    """Typed result of one guarded Proxmox action."""

    status: ActionStatus
    reason: str = ""
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""


def normalize_unit_name(unit: str) -> str:
    """Return a systemd unit name without the optional `.service` suffix."""
    return unit[:-8] if unit.endswith(".service") else unit


class ProxmoxCluster:
    """Owns every Proxmox interaction behind one guard path, one remote seam, and allowlists."""

    def __init__(self, settings: Settings, shell: RemoteShell) -> None:
        self._settings = settings
        self._shell = shell

    def target_error(self, node: str, vmid: str = "") -> str:
        """Return a block reason for an invalid node or VMID, else an empty string."""
        return self._target_error(node, vmid)

    async def inspect_node(self, node: str, vmid: str = "", unit: str = "") -> str:
        """Return read-only node diagnostics as text, never raising."""
        node_s = str(node).strip()
        if node_s not in self._settings.allowed_nodes:
            return (
                f"(node '{node_s}' is not in allowed cluster nodes "
                f"{sorted(self._settings.allowed_nodes)})"
            )
        parts = [
            "echo '--- uptime ---'; uptime",
            "echo '--- df / ---'; df -h /",
            "echo '--- failed units ---'; systemctl --failed --no-pager --plain",
        ]
        valid_unit = bool(unit) and bool(re.fullmatch(r"[A-Za-z0-9@._-]+", unit))
        if valid_unit:
            parts.append(
                f"echo '--- unit {unit} ---'; systemctl status {unit} --no-pager -n 10 || true"
            )
        vmid_s = str(vmid).strip()
        if _is_vmid(vmid_s):
            parts.append(
                f"echo '--- guest {vmid_s} ---'; pct status {vmid_s} 2>/dev/null || qm status {vmid_s} 2>/dev/null || true"
            )
            parts.append(
                f"pct config {vmid_s} 2>/dev/null | grep -E '^(hostname|onboot|memory|cores|rootfs):' || true"
            )
            parts.append(
                f"echo '--- inside lxc {vmid_s} failed units ---'; pct exec {vmid_s} -- systemctl --failed --no-pager --plain 2>/dev/null || true"
            )
            if valid_unit:
                parts.append(
                    f"echo '--- inside lxc {vmid_s} unit {unit} ---'; pct exec {vmid_s} -- systemctl status {unit} --no-pager -n 10 2>/dev/null || true"
                )
            parts.append(
                f"echo '--- inside lxc {vmid_s} docker ---'; pct exec {vmid_s} -- docker ps -a --format '{{{{.Names}}}}|{{{{.State}}}}|{{{{.Status}}}}' 2>/dev/null || true"
            )
        res = await self._shell.run(node_s, _wrap("", "; ".join(parts)), timeout_seconds=10.0)
        if res.returncode != 0 and not res.stdout:
            return f"(SSH failed rc={res.returncode}: {res.stderr.strip()})"
        return res.stdout.strip()[:2500]

    async def list_guests(self, node: str) -> str:
        """Return the LXC and VM list for one node as text, never raising."""
        node_s = str(node).strip()
        if node_s not in self._settings.allowed_nodes:
            return f"invalid node: {node_s}"
        res = await self._shell.run(
            node_s,
            _wrap("", "echo '--- LXCs ---'; pct list; echo '--- VMs ---'; qm list"),
            timeout_seconds=10.0,
        )
        if res.returncode != 0:
            return f"error (rc={res.returncode}): {res.stderr.strip()}"
        return res.stdout.strip()

    async def read_file(
        self, node: str, path: str, vmid: str = "", start_line: int = 1, end_line: int = 200
    ) -> str:
        """Return a file with line numbers for one line range as text, never raising."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
        p = str(path).strip()
        if not p:
            return "error: empty path"
        start = max(1, int(start_line))
        end = max(start, min(int(end_line), start + 399))
        cmd = f"awk 'NR>={start} && NR<={end} {{printf \"%d: %s\\n\", NR, $0}}' {shlex.quote(p)}"
        res = await self._shell.run(node_s, _wrap(vmid_s, cmd), timeout_seconds=15.0)
        if res.returncode != 0:
            return f"error (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        return (res.stdout.strip() or "(empty file or line range)")[:5000]

    async def list_dir(self, node: str, path: str, vmid: str = "", depth: int = 2) -> str:
        """Return a directory listing as text, never raising."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
        p = str(path).strip()
        if not p:
            return "error: empty path"
        d = max(1, min(int(depth), 4))
        cmd = (
            f"ls -la {shlex.quote(p)} | head -n 100"
            if d == 1
            else f"find {shlex.quote(p)} -maxdepth {d} 2>/dev/null | head -n 120"
        )
        res = await self._shell.run(node_s, _wrap(vmid_s, cmd), timeout_seconds=15.0)
        if res.returncode != 0 and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr.strip()}"
        return (res.stdout.strip() or "(empty directory)")[:4500]

    async def find_files(
        self, node: str, path: str, pattern: str = "*", vmid: str = "", max_results: int = 50
    ) -> str:
        """Return paths matching a glob as text, never raising."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
        p = str(path).strip()
        if not p:
            return "error: empty path"
        pat = str(pattern).strip() or "*"
        lim = max(1, min(int(max_results), 100))
        cmd = f"find {shlex.quote(p)} -name {shlex.quote(pat)} 2>/dev/null | head -n {lim}"
        res = await self._shell.run(node_s, _wrap(vmid_s, cmd), timeout_seconds=15.0)
        if res.returncode != 0 and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr.strip()}"
        return (res.stdout.strip() or "(no matching files)")[:4500]

    async def grep_search(
        self, node: str, pattern: str, path: str, vmid: str = "", max_results: int = 50
    ) -> str:
        """Return grep or ripgrep matches as text, never raising."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return f"blocked: {reason}"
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
        res = await self._shell.run(node_s, _wrap(vmid_s, cmd), timeout_seconds=20.0)
        if res.returncode not in (0, 1) and not res.stdout:
            return f"error (rc={res.returncode}): {res.stderr.strip()}"
        return (res.stdout.strip() or "(no matches)")[:5000]

    async def restart_systemd_unit(self, node: str, unit: str) -> ActionOutcome:
        """Restart one host systemd unit unless it is protected or the target is invalid."""
        node_s = str(node).strip()
        clean_unit = normalize_unit_name(str(unit).strip())
        if reason := self._unit_error(node_s, clean_unit):
            return ActionOutcome(status="blocked", reason=reason)
        return await self._run(node_s, "", f"systemctl restart {clean_unit}", 15.0)

    async def restart_lxc_service(self, node: str, vmid: str, unit: str) -> ActionOutcome:
        """Restart one systemd or OpenRC service inside an LXC container."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        clean_unit = normalize_unit_name(str(unit).strip())
        if reason := self._unit_error(node_s, clean_unit, vmid_s, require_guest=True):
            return ActionOutcome(status="blocked", reason=reason)
        command = (
            f"pct exec {vmid_s} -- sh -c 'if command -v systemctl >/dev/null 2>&1; "
            f"then systemctl restart {clean_unit}; else rc-service {clean_unit} restart; fi'"
        )
        return await self._run(node_s, "", command, 20.0)

    async def restart_lxc_docker_container(
        self, node: str, vmid: str, container: str
    ) -> ActionOutcome:
        """Restart one Docker container inside an LXC container."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self._target_error(node_s, vmid_s, require_guest=True):
            return ActionOutcome(status="blocked", reason=reason)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", container):
            return ActionOutcome(status="blocked", reason=f"invalid container '{container}'")
        return await self._run(
            node_s, "", f"pct exec {vmid_s} -- docker restart {container}", 30.0
        )

    async def power_guest(
        self, node: str, vmid: str, verb: Literal["start", "stop", "reboot"]
    ) -> ActionOutcome:
        """Start, stop, or reboot one LXC or QEMU guest."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self._target_error(node_s, vmid_s, require_guest=True):
            return ActionOutcome(status="blocked", reason=reason)
        if verb not in ("start", "stop", "reboot"):
            return ActionOutcome(status="blocked", reason=f"invalid verb '{verb}'")
        return await self._run(
            node_s, "", f"pct {verb} {vmid_s} 2>/dev/null || qm {verb} {vmid_s}", 30.0
        )

    async def start_onboot_guest(self, node: str, vmid: str) -> ActionOutcome:
        """Start a guest only when its config sets `onboot: 1` and it is stopped."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self._target_error(node_s, vmid_s, require_guest=True):
            return ActionOutcome(status="blocked", reason=reason)
        config = await self._shell.run(
            node_s,
            _wrap("", f"pct config {vmid_s} 2>/dev/null || qm config {vmid_s} 2>/dev/null"),
            timeout_seconds=10.0,
        )
        if config.returncode != 0 or not re.search(
            r"^onboot:\s*1\b", config.stdout, re.MULTILINE
        ):
            return ActionOutcome(
                status="blocked", reason=f"guest {vmid_s} does not have onboot: 1"
            )
        status = await self._shell.run(
            node_s,
            _wrap("", f"pct status {vmid_s} 2>/dev/null || qm status {vmid_s} 2>/dev/null"),
            timeout_seconds=10.0,
        )
        if status.returncode != 0 or "stopped" not in status.stdout:
            return ActionOutcome(
                status="blocked",
                reason=f"guest {vmid_s} is not stopped ({status.stdout.strip()})",
            )
        return await self._run(
            node_s, "", f"pct start {vmid_s} 2>/dev/null || qm start {vmid_s}", 30.0
        )

    async def reload_caddy(self) -> ActionOutcome:
        """Reload Caddy inside its configured LXC container."""
        node = self._settings.caddy_node
        vmid = self._settings.caddy_vmid
        if not node or not _is_vmid(vmid) or node not in self._settings.allowed_nodes:
            return ActionOutcome(
                status="blocked", reason="CADDY_NODE and CADDY_VMID are not configured"
            )
        return await self._run(node, "", f"pct exec {vmid} -- systemctl reload caddy", 15.0)

    async def vacuum_journal(self, node: str) -> ActionOutcome:
        """Trim the systemd journal on one node to 200M."""
        node_s = str(node).strip()
        if reason := self.target_error(node_s):
            return ActionOutcome(status="blocked", reason=reason)
        return await self._run(node_s, "", "journalctl --vacuum-size=200M", 20.0)

    async def read_text(self, node: str, path: str, vmid: str = "") -> ActionOutcome:
        """Read a remote file, returning its raw full content in `stdout`."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return ActionOutcome(status="blocked", reason=reason)
        p = str(path).strip()
        if not p:
            return ActionOutcome(status="blocked", reason="empty path")
        res = await self._shell.run(
            node_s, _wrap(vmid_s, f"cat {shlex.quote(p)}"), timeout_seconds=15.0
        )
        if res.returncode != 0:
            return ActionOutcome(
                status="failed",
                returncode=res.returncode,
                stdout=res.stdout,
                stderr=res.stderr.strip(),
            )
        return ActionOutcome(status="executed", returncode=0, stdout=res.stdout)

    async def path_exists(self, node: str, path: str, vmid: str = "") -> bool:
        """Return whether a remote path exists, and False for an invalid target."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if self.target_error(node_s, vmid_s):
            return False
        p = str(path).strip()
        if not p:
            return False
        outcome = await self._run(
            node_s,
            vmid_s,
            f"test -e {shlex.quote(p)} && echo EXISTS || echo MISSING",
            10.0,
        )
        return outcome.status == "executed" and "EXISTS" in outcome.stdout

    async def write_file(
        self, node: str, path: str, content: str, vmid: str = ""
    ) -> ActionOutcome:
        """Write a remote file atomically from `content` passed on stdin."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return ActionOutcome(status="blocked", reason=reason)
        p = str(path).strip()
        if not p:
            return ActionOutcome(status="blocked", reason="empty path")
        return await self._run(
            node_s,
            vmid_s,
            _atomic_write_command(p),
            20.0,
            stdin=str(content).encode("utf-8"),
        )

    async def run_shell(
        self, node: str, command: str, vmid: str = "", timeout_seconds: float = 30.0
    ) -> ActionOutcome:
        """Run an arbitrary shell command on a node or inside an LXC container."""
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if reason := self.target_error(node_s, vmid_s):
            return ActionOutcome(status="blocked", reason=reason)
        cmd_str = str(command).strip()
        if not cmd_str:
            return ActionOutcome(status="blocked", reason="empty command")
        clamped = max(5.0, min(float(timeout_seconds), 120.0))
        return await self._run(node_s, vmid_s, cmd_str, clamped, use_bash=True)

    def _unit_error(
        self, node: str, unit: str, vmid: str = "", *, require_guest: bool = False
    ) -> str:
        if reason := self._target_error(node, vmid, require_guest=require_guest):
            return reason
        if not re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
            return f"invalid unit name '{unit}'"
        if unit in BLOCKED_SYSTEMD_UNITS:
            return f"unit '{unit}' is protected from auto-restart"
        return ""

    def _target_error(self, node: str, vmid: str = "", *, require_guest: bool = False) -> str:
        node_s = str(node).strip()
        vmid_s = str(vmid).strip()
        if node_s not in self._settings.allowed_nodes:
            return f"invalid node '{node_s}'"
        if require_guest and not vmid_s:
            return "invalid vmid ''"
        if vmid_s and not _is_vmid(vmid_s):
            return f"invalid vmid '{vmid_s}'"
        return ""

    async def _run(
        self,
        node: str,
        vmid: str,
        command: str,
        timeout_seconds: float,
        *,
        stdin: bytes | None = None,
        use_bash: bool = False,
    ) -> ActionOutcome:
        res = await self._shell.run(
            node,
            _wrap(vmid, command, use_bash=use_bash),
            timeout_seconds=timeout_seconds,
            stdin=stdin,
        )
        stdout = res.stdout.strip()
        stderr = res.stderr.strip()
        if res.returncode == 0:
            return ActionOutcome(status="executed", returncode=0, stdout=stdout)
        return ActionOutcome(
            status="failed", returncode=res.returncode, stdout=stdout, stderr=stderr
        )


def _is_vmid(vmid: str) -> bool:
    return str(vmid).isdigit()


def _wrap(vmid: str, command: str, *, use_bash: bool = False) -> str:
    """Wrap a command for a node shell or an LXC container shell."""
    quoted = shlex.quote(command)
    if vmid:
        if use_bash:
            inner = (
                f"if command -v bash >/dev/null 2>&1; then bash -lc {quoted}; "
                f"else sh -c {quoted}; fi"
            )
            return f"pct exec {vmid} -- sh -c {shlex.quote(inner)}"
        return f"pct exec {vmid} -- sh -c {quoted}"
    return f"bash -lc {quoted}" if use_bash else f"sh -c {quoted}"


def _atomic_write_command(path: str) -> str:
    """Build a shell command that writes stdin to a temp file and renames it into place."""
    quoted = shlex.quote(path)
    directory = f'"$(dirname {quoted})"'
    return " && ".join(
        [
            f"mkdir -p {directory}",
            f'tmp="$(mktemp {directory}/.warden.XXXXXX)"',
            """trap 'rm -f "$tmp"' EXIT""",
            'cat > "$tmp"',
            f'mv -f "$tmp" {quoted}',
        ]
    )
