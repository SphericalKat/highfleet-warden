"""Rate-limited, allowlisted auto-remediation executor for Proxmox VE."""

from __future__ import annotations

import re
import time
from collections import deque
from typing import Any

from highfleet_warden.config import ALLOWED_ACTIONS, BLOCKED_SYSTEMD_UNITS, Settings
from highfleet_warden.models import InvestigationReport
from highfleet_warden.ssh import SSHClient
from highfleet_warden.telemetry import MetricsRegistry


class ActionRateLimiter:
    """Enforces per-target cooldowns and a global hourly action cap."""

    def __init__(self, cooldown_seconds: int, max_actions_per_hour: int) -> None:
        self._cooldown_seconds = cooldown_seconds
        self._max_actions_per_hour = max_actions_per_hour
        self._last_action_ts: dict[tuple[str, str, str], float] = {}
        self._recent_timestamps: deque[float] = deque()

    def _prune(self, now: float) -> None:
        cutoff = now - 3600.0
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()

    def check(self, node: str, action: str, target_key: str) -> str | None:
        now = time.monotonic()
        self._prune(now)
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

    def _block(self, reason: str) -> dict[str, Any]:
        self._metrics.inc("auto_actions_blocked_total")
        return {"status": "blocked", "reason": reason}

    async def execute(
        self,
        alert_info: dict[str, str],
        report: InvestigationReport | None,
        decision: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not decision:
            return {"status": "skipped", "reason": "no decision model result"}

        action = str(decision.get("action", "none"))
        safe_prob = float(decision.get("is_safe_probability", 0.0))
        action_prob = float(decision.get("action_probability", 0.0))

        if action == "none":
            return {"status": "manual_required", "reason": "decision model selected none"}
        if action not in ALLOWED_ACTIONS:
            return self._block(f"action '{action}' is not in allowlist")
        if safe_prob < self._settings.decision_safe_threshold:
            return self._block(
                f"is_safe_to_automate={safe_prob:.2f} below threshold {self._settings.decision_safe_threshold:.2f}"
            )
        if action_prob < self._settings.decision_action_threshold:
            return self._block(
                f"action probability={action_prob:.2f} below threshold {self._settings.decision_action_threshold:.2f}"
            )

        if action == "reload_caddy":
            return await self._reload_caddy()

        node = (
            report.target_node if report and report.target_node else alert_info.get("node", "")
        ).strip()
        if node not in self._settings.allowed_nodes:
            return self._block(f"node '{node}' is not in allowlist")

        if action == "restart_systemd_unit":
            unit = (
                report.target_unit if report and report.target_unit else alert_info.get("unit", "")
            ).strip()
            return await self._restart_systemd_unit(node, unit)
        if action == "restart_lxc_service":
            vmid = (
                report.target_vmid if report and report.target_vmid else alert_info.get("vmid", "")
            ).strip()
            unit = (
                report.target_unit if report and report.target_unit else alert_info.get("unit", "")
            ).strip()
            return await self._restart_lxc_service(node, vmid, unit)
        if action == "restart_lxc_docker_container":
            vmid = (
                report.target_vmid if report and report.target_vmid else alert_info.get("vmid", "")
            ).strip()
            container = (
                report.target_container
                if report and report.target_container
                else alert_info.get("container", "")
            ).strip()
            return await self._restart_lxc_docker_container(node, vmid, container)
        if action == "start_guest":
            vmid = (
                report.target_vmid if report and report.target_vmid else alert_info.get("vmid", "")
            ).strip()
            return await self._start_guest(node, vmid)
        if action == "restart_guest":
            vmid = (
                report.target_vmid if report and report.target_vmid else alert_info.get("vmid", "")
            ).strip()
            return await self._restart_guest(node, vmid)
        if action == "clear_journal_vacuum":
            return await self._clear_journal_vacuum(node)

        return {"status": "skipped", "reason": "unhandled action"}

    async def _restart_systemd_unit(self, node: str, unit: str) -> dict[str, Any]:
        unit = unit[:-8] if unit.endswith(".service") else unit
        if not unit or not re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
            return self._block(f"invalid unit name '{unit}'")
        if unit in BLOCKED_SYSTEMD_UNITS:
            return self._block(f"unit '{unit}' is protected from auto-restart")
        if reason := self.limiter.check(node, "restart_systemd_unit", unit):
            return self._block(reason)
        rc, out, err = await self._ssh.run(node, f"systemctl restart {unit}", timeout=15.0)
        self.limiter.record(node, "restart_systemd_unit", unit)
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "restart_systemd_unit", "node": node, "target": unit, "output": out}
        return {"status": "failed", "action": "restart_systemd_unit", "node": node, "target": unit, "error": err or out}

    async def _restart_lxc_service(self, node: str, vmid: str, unit: str) -> dict[str, Any]:
        unit = unit[:-8] if unit.endswith(".service") else unit
        if not vmid.isdigit() or not unit or not re.fullmatch(r"[A-Za-z0-9@._-]+", unit):
            return self._block(f"invalid vmid '{vmid}' or unit '{unit}'")
        if unit in BLOCKED_SYSTEMD_UNITS:
            return self._block(f"unit '{unit}' is protected from auto-restart")
        if reason := self.limiter.check(node, "restart_lxc_service", f"{vmid}:{unit}"):
            return self._block(reason)
        rc, out, err = await self._ssh.run(
            node,
            f"pct exec {vmid} -- sh -c 'if command -v systemctl >/dev/null 2>&1; then systemctl restart {unit}; else rc-service {unit} restart; fi'",
            timeout=20.0,
        )
        self.limiter.record(node, "restart_lxc_service", f"{vmid}:{unit}")
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "restart_lxc_service", "node": node, "target": f"lxc/{vmid}:{unit}", "output": out}
        return {"status": "failed", "action": "restart_lxc_service", "node": node, "target": f"lxc/{vmid}:{unit}", "error": err or out}

    async def _restart_lxc_docker_container(self, node: str, vmid: str, container: str) -> dict[str, Any]:
        if not vmid.isdigit() or not container or not re.fullmatch(r"[A-Za-z0-9_.-]+", container):
            return self._block(f"invalid vmid '{vmid}' or container '{container}'")
        if reason := self.limiter.check(node, "restart_lxc_docker_container", f"{vmid}:{container}"):
            return self._block(reason)
        rc, out, err = await self._ssh.run(node, f"pct exec {vmid} -- docker restart {container}", timeout=30.0)
        self.limiter.record(node, "restart_lxc_docker_container", f"{vmid}:{container}")
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "restart_lxc_docker_container", "node": node, "target": f"lxc/{vmid}:{container}", "output": out}
        return {"status": "failed", "action": "restart_lxc_docker_container", "node": node, "target": f"lxc/{vmid}:{container}", "error": err or out}

    async def _start_guest(self, node: str, vmid: str) -> dict[str, Any]:
        if not vmid.isdigit():
            return self._block(f"invalid vmid '{vmid}'")
        if reason := self.limiter.check(node, "start_guest", vmid):
            return self._block(reason)
        rc_cfg, cfg_out, _ = await self._ssh.run(
            node, f"pct config {vmid} 2>/dev/null || qm config {vmid} 2>/dev/null", timeout=10.0
        )
        if rc_cfg != 0 or not re.search(r"^onboot:\s*1\b", cfg_out, re.MULTILINE):
            return self._block(f"guest {vmid} does not have onboot: 1")
        rc_st, st_out, _ = await self._ssh.run(
            node, f"pct status {vmid} 2>/dev/null || qm status {vmid} 2>/dev/null", timeout=10.0
        )
        if rc_st != 0 or "stopped" not in st_out:
            return self._block(f"guest {vmid} is not stopped ({st_out})")
        rc, out, err = await self._ssh.run(
            node, f"pct start {vmid} 2>/dev/null || qm start {vmid}", timeout=30.0
        )
        self.limiter.record(node, "start_guest", vmid)
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "start_guest", "node": node, "target": vmid, "output": out}
        return {"status": "failed", "action": "start_guest", "node": node, "target": vmid, "error": err or out}

    async def _restart_guest(self, node: str, vmid: str) -> dict[str, Any]:
        if not vmid.isdigit():
            return self._block(f"invalid vmid '{vmid}'")
        if reason := self.limiter.check(node, "restart_guest", vmid):
            return self._block(reason)
        rc, out, err = await self._ssh.run(
            node, f"pct reboot {vmid} 2>/dev/null || qm reboot {vmid}", timeout=30.0
        )
        self.limiter.record(node, "restart_guest", vmid)
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "restart_guest", "node": node, "target": vmid, "output": out}
        return {"status": "failed", "action": "restart_guest", "node": node, "target": vmid, "error": err or out}

    async def _reload_caddy(self) -> dict[str, Any]:
        node = self._settings.caddy_node
        vmid = self._settings.caddy_vmid
        if not node or not vmid.isdigit() or node not in self._settings.allowed_nodes:
            return self._block("CADDY_NODE and CADDY_VMID are not configured")
        target = f"{vmid}-caddy"
        if reason := self.limiter.check(node, "reload_caddy", target):
            return self._block(reason)
        rc, out, err = await self._ssh.run(node, f"pct exec {vmid} -- systemctl reload caddy", timeout=15.0)
        self.limiter.record(node, "reload_caddy", target)
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "reload_caddy", "node": node, "target": target, "output": out}
        return {"status": "failed", "action": "reload_caddy", "node": node, "target": target, "error": err or out}

    async def _clear_journal_vacuum(self, node: str) -> dict[str, Any]:
        if reason := self.limiter.check(node, "clear_journal_vacuum", "journald"):
            return self._block(reason)
        rc, out, err = await self._ssh.run(node, "journalctl --vacuum-size=200M", timeout=20.0)
        self.limiter.record(node, "clear_journal_vacuum", "journald")
        if rc == 0:
            self._metrics.inc("auto_actions_executed_total")
            return {"status": "executed", "action": "clear_journal_vacuum", "node": node, "target": "journald", "output": out}
        return {"status": "failed", "action": "clear_journal_vacuum", "node": node, "target": "journald", "error": err or out}
