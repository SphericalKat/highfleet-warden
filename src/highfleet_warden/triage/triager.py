"""Deep alert triage workflow: webhook intake, deduplication, investigation, remediation, and alerting."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable, Mapping

import httpx
from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import Settings
from highfleet_warden.infra.messaging import SendResult
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.proxmox import normalize_unit_name
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.schemas import WebhookAlert, WebhookPayload, WebhookResponse
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.triage.decisions import DecisionClient
from highfleet_warden.triage.investigator import build_investigation_agent
from highfleet_warden.triage.models import (
    AlertFingerprint,
    AlertTriageRecord,
    FiringAlert,
    InvestigationDeps,
    InvestigationReport,
)
from highfleet_warden.triage.remediation import RemediationExecutor

NotifyAlert = Callable[[AlertTriageRecord], Awaitable[SendResult]]


class AlertTriager:
    """Owns the complete Alertmanager webhook triage, remediation, and notification lifecycle."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        ssh: SSHClient,
        inspector: ProxmoxInspector,
        notify_alert: NotifyAlert,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._notify_alert = notify_alert
        self._decisions = DecisionClient(settings, metrics, http_client=http_client)
        self._remediation = RemediationExecutor(settings, ssh, metrics)
        self._investigator = build_investigation_agent(
            settings, inspector, metrics, http_client=http_client
        )
        self._last_alert_ts: dict[AlertFingerprint, float] = {}
        self._tasks: set[asyncio.Task[AlertTriageRecord]] = set()
        self._semaphore = asyncio.Semaphore(8)

    def handle_webhook(self, payload: WebhookPayload) -> WebhookResponse:
        self._metrics.inc("webhooks_received_total")
        accepted = 0
        deduplicated = 0
        now = time.monotonic()
        for fingerprint, last_ts in list(self._last_alert_ts.items()):
            if (now - last_ts) >= self._settings.alert_dedup_seconds:
                del self._last_alert_ts[fingerprint]
        for raw_alert in payload.alerts:
            if raw_alert.status != "firing":
                continue
            alert = parse_firing_alert(raw_alert, self._settings)
            fingerprint = alert.fingerprint
            last_ts = self._last_alert_ts.get(fingerprint)
            if last_ts is not None and (now - last_ts) < self._settings.alert_dedup_seconds:
                log_json("alert_deduplicated", fingerprint=fingerprint)
                deduplicated += 1
                continue
            self._last_alert_ts[fingerprint] = now
            task = asyncio.create_task(self.triage_alert(alert))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            accepted += 1
        return WebhookResponse(accepted=accepted, deduplicated=deduplicated)

    async def triage_alert(self, alert: FiringAlert) -> AlertTriageRecord:
        async with self._semaphore:
            self._metrics.inc("alerts_triaged_total")
            deps = InvestigationDeps(alert=alert, collected_evidence=[])
            report: InvestigationReport | None = None
            agent_error: str | None = None

            prompt = (
                f"Investigate this firing Proxmox alert:\n"
                f"{alert.model_dump_json(indent=2)}\n\n"
                f"Call `run_code` once to gather live diagnostics (inspect_proxmox_node, query_victorialogs, query_victoriametrics), "
                f"then return InvestigationReport."
            )

            try:
                run_res = await self._investigator.run(
                    prompt,
                    deps=deps,
                    usage_limits=UsageLimits(request_limit=self._settings.request_limit),
                )
                report = run_res.output
            except Exception as exc:  # noqa: BLE001 - isolate investigation agent failures so decision/alerting still run
                self._metrics.inc("triage_errors_total")
                agent_error = str(exc)

            decision, decision_error = await self._decisions.evaluate(
                alert, report, deps.collected_evidence
            )
            action_result = await self._remediation.execute(alert, report, decision)

            record = AlertTriageRecord(
                alert=alert,
                investigation=report,
                agent_error=agent_error,
                decision=decision,
                decision_error=decision_error,
                action=action_result,
                notified=False,
                notify_error=None,
            )
            send_res = await self._notify_alert(record)
            record = record.model_copy(
                update={"notified": send_res.ok, "notify_error": send_res.error}
            )

        log_json("alert_triaged", **record.model_dump())
        return record

    async def shutdown(self) -> None:
        """Cancel all in-flight triage tasks and wait for them to finish."""
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


def parse_firing_alert(raw: WebhookAlert, settings: Settings) -> FiringAlert:
    """Normalize one Alertmanager webhook alert into a typed firing alert."""
    labels = raw.labels
    annotations = raw.annotations
    return FiringAlert(
        alertname=labels.get("alertname", "UnknownAlert"),
        severity=labels.get("severity", "warning"),
        instance=labels.get("instance", ""),
        node=resolve_node(labels, settings),
        vmid=resolve_vmid(labels),
        unit=resolve_unit(labels),
        container=labels.get("container", "").strip(),
        summary=annotations.get("summary", ""),
        description=annotations.get("description", ""),
    )


def resolve_node(labels: Mapping[str, str], settings: Settings) -> str:
    """Resolve the Proxmox node for an alert from its labels or instance address."""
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


def resolve_vmid(labels: Mapping[str, str]) -> str:
    """Resolve a numeric Proxmox VMID from alert labels."""
    for key in ("vmid", "id"):
        val = str(labels.get(key, "")).strip()
        if val.isdigit():
            return val
        match = re.match(r"^(?:lxc|qemu)/(\d+)$", val)
        if match:
            return match.group(1)
    return ""


def resolve_unit(labels: Mapping[str, str]) -> str:
    """Resolve a systemd unit name without its `.service` suffix from alert labels."""
    for key in ("unit", "name", "service"):
        val = str(labels.get(key, "")).strip()
        if val.endswith(".service"):
            return normalize_unit_name(val)
        if key == "unit" and val:
            return val
    return ""
