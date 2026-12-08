"""Rate-limited, allowlisted auto-remediation executor for Proxmox VE."""

from __future__ import annotations

import re
import time
from collections import deque

from highfleet_warden.config import ALLOWED_ACTIONS, BLOCKED_SYSTEMD_UNITS, Settings
from highfleet_warden.infra.ssh import SSHClient, SSHExecOptions
from highfleet_warden.telemetry import MetricsRegistry
from highfleet_warden.triage.models import (
    DecisionResult,
    FiringAlert,
    InvestigationReport,
    RemediationResult,
)


class ActionRateLimiter:
    """Enforces per-target cooldowns and a global hourly action cap."""

    def __init__(self, cooldown_seconds: int, max_actions_per_hour: int) -> None:
        self._cooldown_seconds = cooldown_seconds
        self._max_actions_per_hour = max_actions_per_hour
        self._last_action_ts: dict[tuple[str, str, str], float] = {}
        self._recent_timestamps: deque[float] = deque()

    def check(self, node: str, action: str, target_key: str) -> str | None:
        now = time.monotonic()
        cutoff = now - 3600.0
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()
        if len(self._recent_timestamps) >= self._max_actions_per_hour:
            return f"hourly cap reached ({self._max_actions_per_hour} actions/hour)"
        last = self._last_action_ts.get((node, action, target_key))
        if last is not None and (now - last) < self._cooldown_seconds:
            remaining = int(self._cooldown_seconds - (now - last))
            return f"cooldown active ({remaining}s remaining)"
        return None

    def record(self, node: str, action: str, target_key: str) -> None:
        now = time.monotonic()
        self._last_action_ts[(node, action, target_key)] = now
        self._recent_timestamps.append(now)


class RemediationExecutor:
    """Executes non-destructive Proxmox actions gated by decision thresholds and guardrails."""

    def __init__(self, settings: Settings, ssh: SSHClient, metrics: MetricsRegistry) -> None:
        self._settings = settings
        self._ssh = ssh
        self._metrics = metrics
        self.limiter = ActionRateLimiter(
            cooldown_seconds=settings.cooldown_seconds,
            max_actions_per_hour=settings.max_actions_per_hour,
        )

    async def execute(
        self,
        alert: FiringAlert,
        report: InvestigationReport | None,
        decision: DecisionResult | None,
    ) -> RemediationResult:
        if decision is None:
            return RemediationResult(status="skipped", reason="no decision model result")
        if gate_failure := self._check_decision_gates(decision):
            return gate_failure
        if decision.action == "reload_caddy":
            return await self._reload_caddy()

        node = (report.target_node if report and report.target_node else alert.node).strip()
        if node not in self._settings.allowed_nodes:
            return self._block(f"node '{node}' is not in allowlist")

        return await self._dispatch_node_action(decision.action, node, alert, report)

    def _check_decision_gates(self, decision: DecisionResult) -> RemediationResult | None:
        if decision.action == "none":
            return RemediationResult(
                status="manual_required", reason="decision model selected none"
            )
        if decision.action not in ALLOWED_ACTIONS:
            return self._block(f"action '{decision.action}' is not in allowlist")
        if decision.is_safe_probability < self._settings.decision_safe_threshold:
            return self._block(
                f"is_safe_to_automate={decision.is_safe_probability:.2f} "
                f"below threshold {self._settings.decision_safe_threshold:.2f}"
            )
        if decision.action_probability < self._settings.decision_action_threshold:
            return self._block(
                f"action probability={decision.action_probability:.2f} "
                f"below threshold {self._settings.decision_action_threshold:.2f}"
            )
        return None

    async def _dispatch_node_action(
        self,
        action: str,
        node: str,
        alert: FiringAlert,
        report: InvestigationReport | None,
    ) -> RemediationResult:
        unit = (report.target_unit if report and report.target_unit else alert.unit).strip()
        vmid = (report.target_vmid if report and report.target_vmid else alert.vmid).strip()
        container = (
            report.target_container if report and report.target_container else alert.container
        ).strip()

        result = RemediationResult(status="skipped", reason="unhandled action")
        if action == "restart_systemd_unit":
            result = await self._restart_systemd_unit(node, unit)
        elif action == "restart_lxc_service":
            result = await self._restart_lxc_service(node, vmid, unit)
        elif action == "restart_lxc_docker_container":
            if not vmid.isdigit() or not container or not re.fullmatch(r"[A-Za-z0-9_.-]+", container):
                result = self._block(f"invalid vmid '{vmid}' or container '{container}'")
            else:
                result = await self._run_limited_command(
                    node=node,
                    action="restart_lxc_docker_container",
                    target_key=f"{vmid}:{container}",
                    target_label=f"lxc/{vmid}:{container}",
                    remote_cmd=f"pct exec {vmid} -- docker restart {container}",
                    timeout_seconds=30.0,
                )
        elif action == "start_guest":
            result = await self._start_guest(node, vmid)
        elif action == "restart_guest":
            if not vmid.isdigit():
                result = self._block(f"invalid vmid '{vmid}'")
            else:
                result = await self._run_limited_command(
                    node=node,
                    action="restart_guest",
                    target_key=vmid,
                    target_label=vmid,
                    remote_cmd=f"pct reboot {vmid} 2>/dev/null || qm reboot {vmid}",
                    timeout_seconds=30.0,
                )
        elif action == "clear_journal_vacuum":
            result = await self._run_limited_command(
                node=node,
                action="clear_journal_vacuum",
                target_key="journald",
                target_label="journald",
                remote_cmd="journalctl --vacuum-size=200M",
                timeout_seconds=20.0,
            )
        return result

    async def _restart_systemd_unit(self, node: str, unit: str) -> RemediationResult:
        clean_unit = unit[:-8] if unit.endswith(".service") else unit
        if not clean_unit or not re.fullmatch(r"[A-Za-z0-9@._-]+", clean_unit):
            return self._block(f"invalid unit name '{clean_unit}'")
        if clean_unit in BLOCKED_SYSTEMD_UNITS:
            return self._block(f"unit '{clean_unit}' is protected from auto-restart")
        return await self._run_limited_command(
            node=node,
            action="restart_systemd_unit",
            target_key=clean_unit,
            target_label=clean_unit,
            remote_cmd=f"systemctl restart {clean_unit}",
            timeout_seconds=15.0,
        )

    async def _restart_lxc_service(self, node: str, vmid: str, unit: str) -> RemediationResult:
        clean_unit = unit[:-8] if unit.endswith(".service") else unit
        if not vmid.isdigit() or not clean_unit or not re.fullmatch(r"[A-Za-z0-9@._-]+", clean_unit):
            return self._block(f"invalid vmid '{vmid}' or unit '{clean_unit}'")
        if clean_unit in BLOCKED_SYSTEMD_UNITS:
            return self._block(f"unit '{clean_unit}' is protected from auto-restart")
        cmd = (
            f"pct exec {vmid} -- sh -c 'if command -v systemctl >/dev/null 2>&1; "
            f"then systemctl restart {clean_unit}; else rc-service {clean_unit} restart; fi'"
        )
        return await self._run_limited_command(
            node=node,
            action="restart_lxc_service",
            target_key=f"{vmid}:{clean_unit}",
            target_label=f"lxc/{vmid}:{clean_unit}",
            remote_cmd=cmd,
            timeout_seconds=20.0,
        )

    async def _start_guest(self, node: str, vmid: str) -> RemediationResult:
        if not vmid.isdigit():
            return self._block(f"invalid vmid '{vmid}'")
        if reason := self.limiter.check(node, "start_guest", vmid):
            return self._block(reason)
        cfg_res = await self._ssh.run(
            node,
            f"pct config {vmid} 2>/dev/null || qm config {vmid} 2>/dev/null",
            SSHExecOptions(timeout_seconds=10.0),
        )
        if cfg_res.returncode != 0 or not re.search(r"^onboot:\s*1\b", cfg_res.stdout, re.MULTILINE):
            return self._block(f"guest {vmid} does not have onboot: 1")
        st_res = await self._ssh.run(
            node,
            f"pct status {vmid} 2>/dev/null || qm status {vmid} 2>/dev/null",
            SSHExecOptions(timeout_seconds=10.0),
        )
        if st_res.returncode != 0 or "stopped" not in st_res.stdout:
            return self._block(f"guest {vmid} is not stopped ({st_res.stdout})")
        return await self._run_limited_command(
            node=node,
            action="start_guest",
            target_key=vmid,
            target_label=vmid,
            remote_cmd=f"pct start {vmid} 2>/dev/null || qm start {vmid}",
            timeout_seconds=30.0,
        )

    async def _reload_caddy(self) -> RemediationResult:
        node = self._settings.caddy_node
        vmid = self._settings.caddy_vmid
        if not node or not vmid.isdigit() or node not in self._settings.allowed_nodes:
            return self._block("CADDY_NODE and CADDY_VMID are not configured")
        target = f"{vmid}-caddy"
        return await self._run_limited_command(
            node=node,
            action="reload_caddy",
            target_key=target,
            target_label=target,
            remote_cmd=f"pct exec {vmid} -- systemctl reload caddy",
            timeout_seconds=15.0,
        )

    async def _run_limited_command(
        self,
        *,
        node: str,
        action: str,
        target_key: str,
        target_label: str,
        remote_cmd: str,
        timeout_seconds: float,
    ) -> RemediationResult:
        if reason := self.limiter.check(node, action, target_key):
            return self._block(reason)
        res = await self._ssh.run(node, remote_cmd, SSHExecOptions(timeout_seconds=timeout_seconds))
        self.limiter.record(node, action, target_key)
        if res.returncode == 0:
            self._metrics.inc("auto_actions_executed_total")
            return RemediationResult(
                status="executed",
                action=action,
                node=node,
                target=target_label,
                returncode=0,
                stdout=res.stdout,
            )
        return RemediationResult(
            status="failed",
            action=action,
            node=node,
            target=target_label,
            returncode=res.returncode,
            error=res.stderr or res.stdout,
        )

    def _block(self, reason: str) -> RemediationResult:
        self._metrics.inc("auto_actions_blocked_total")
        return RemediationResult(status="blocked", reason=reason)
