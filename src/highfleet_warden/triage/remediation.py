"""Rate-limited, allowlisted auto-remediation executor for Proxmox VE."""

from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable
from functools import partial

from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.infra.proxmox import ActionOutcome, ProxmoxActions, normalize_unit_name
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
        self._lock = asyncio.Lock()

    async def reserve(
        self, node: str, action: str, target_key: str
    ) -> tuple[str | None, float | None]:
        """Atomically reserve an action slot before any awaited work runs.

        Returns `(block_reason, previous_timestamp)`. A non-`None` reason means the
        slot was refused. Otherwise the caller owns the slot and must call `release`
        with `previous_timestamp` to roll it back if the action never executes.
        """
        async with self._lock:
            now = time.monotonic()
            cooldown_cutoff = now - self._cooldown_seconds
            for key, ts in list(self._last_action_ts.items()):
                if ts <= cooldown_cutoff:
                    del self._last_action_ts[key]
            hourly_cutoff = now - 3600.0
            while self._recent_timestamps and self._recent_timestamps[0] < hourly_cutoff:
                self._recent_timestamps.popleft()
            if len(self._recent_timestamps) >= self._max_actions_per_hour:
                return f"hourly cap reached ({self._max_actions_per_hour} actions/hour)", None
            key = (node, action, target_key)
            previous_ts = self._last_action_ts.get(key)
            if previous_ts is not None and (now - previous_ts) < self._cooldown_seconds:
                remaining = int(self._cooldown_seconds - (now - previous_ts))
                return f"cooldown active ({remaining}s remaining)", None
            self._last_action_ts[key] = now
            self._recent_timestamps.append(now)
            return None, previous_ts

    async def release(
        self, node: str, action: str, target_key: str, previous_ts: float | None
    ) -> None:
        """Roll back a reservation that never produced an executed action."""
        async with self._lock:
            key = (node, action, target_key)
            reserved_ts = self._last_action_ts.get(key)
            if reserved_ts is not None and reserved_ts in self._recent_timestamps:
                self._recent_timestamps.remove(reserved_ts)
            if previous_ts is None:
                self._last_action_ts.pop(key, None)
            else:
                self._last_action_ts[key] = previous_ts


class RemediationExecutor:
    """Executes non-destructive Proxmox actions gated by decision thresholds and guardrails."""

    def __init__(self, settings: Settings, ssh: SSHClient, metrics: MetricsRegistry) -> None:
        self._settings = settings
        self._ssh = ssh
        self._metrics = metrics
        self._actions = ProxmoxActions(settings, ssh)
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
        unit = normalize_unit_name(
            (report.target_unit if report and report.target_unit else alert.unit).strip()
        )
        vmid = (report.target_vmid if report and report.target_vmid else alert.vmid).strip()
        container = (
            report.target_container if report and report.target_container else alert.container
        ).strip()

        result = RemediationResult(status="skipped", reason="unhandled action")
        match action:
            case "restart_systemd_unit":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=unit,
                    target_label=unit,
                    call=partial(self._actions.restart_systemd_unit, node, unit),
                )
            case "restart_lxc_service":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=f"{vmid}:{unit}",
                    target_label=f"lxc/{vmid}:{unit}",
                    call=partial(self._actions.restart_lxc_service, node, vmid, unit),
                )
            case "restart_lxc_docker_container":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=f"{vmid}:{container}",
                    target_label=f"lxc/{vmid}:{container}",
                    call=partial(self._actions.restart_lxc_docker_container, node, vmid, container),
                )
            case "start_guest":
                result = await self._start_guest(node, vmid)
            case "restart_guest":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=vmid,
                    target_label=vmid,
                    call=partial(self._actions.power_guest, node, vmid, "reboot"),
                )
            case "clear_journal_vacuum":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key="journald",
                    target_label="journald",
                    call=partial(self._actions.vacuum_journal, node),
                )
        return result

    async def _start_guest(self, node: str, vmid: str) -> RemediationResult:
        if not vmid.isdigit():
            return self._block(f"invalid vmid '{vmid}'")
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
        return await self._execute_limited(
            node=node,
            action="start_guest",
            target_key=vmid,
            target_label=vmid,
            call=partial(self._actions.power_guest, node, vmid, "start"),
        )

    async def _reload_caddy(self) -> RemediationResult:
        node = self._settings.caddy_node
        vmid = self._settings.caddy_vmid
        if not node or not vmid.isdigit() or node not in self._settings.allowed_nodes:
            return self._block("CADDY_NODE and CADDY_VMID are not configured")
        target = f"{vmid}-caddy"
        return await self._execute_limited(
            node=node,
            action="reload_caddy",
            target_key=target,
            target_label=target,
            call=self._actions.reload_caddy,
        )

    async def _execute_limited(
        self,
        *,
        node: str,
        action: str,
        target_key: str,
        target_label: str,
        call: Callable[[], Awaitable[ActionOutcome]],
    ) -> RemediationResult:
        block_reason, previous_ts = await self.limiter.reserve(node, action, target_key)
        if block_reason is not None:
            return self._block(block_reason)
        outcome = await call()
        if outcome.status == "blocked":
            await self.limiter.release(node, action, target_key, previous_ts)
            return self._block(outcome.reason)
        if outcome.status == "executed":
            self._metrics.inc("auto_actions_executed_total")
            return RemediationResult(
                status="executed",
                action=action,
                node=node,
                target=target_label,
                returncode=outcome.returncode,
                stdout=outcome.stdout,
            )
        return RemediationResult(
            status="failed",
            action=action,
            node=node,
            target=target_label,
            returncode=outcome.returncode,
            error=outcome.stderr or outcome.stdout,
        )

    def _block(self, reason: str) -> RemediationResult:
        self._metrics.inc("auto_actions_blocked_total")
        return RemediationResult(status="blocked", reason=reason)
