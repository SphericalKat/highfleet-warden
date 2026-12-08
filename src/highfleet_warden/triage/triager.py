"""Deep alert triage workflow: webhook intake, deduplication, investigation, remediation, and alerting."""

from __future__ import annotations

import asyncio
import html
import time

from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import Settings
from highfleet_warden.infra.messaging import AlertSender
from highfleet_warden.infra.observability import ProxmoxInspector
from highfleet_warden.infra.ssh import SSHClient
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.triage.decisions import DecisionClient
from highfleet_warden.triage.investigator import build_investigation_agent
from highfleet_warden.triage.models import (
    AlertFingerprint,
    AlertTriageRecord,
    DecisionResult,
    FiringAlert,
    InvestigationDeps,
    InvestigationReport,
    RemediationResult,
    WebhookPayload,
    WebhookResponse,
)
from highfleet_warden.triage.remediation import RemediationExecutor


class AlertTriager:
    """Owns the complete Alertmanager webhook triage, remediation, and notification lifecycle."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        ssh: SSHClient,
        inspector: ProxmoxInspector,
        send_alert: AlertSender,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._send_alert = send_alert
        self._decisions = DecisionClient(settings, metrics)
        self._remediation = RemediationExecutor(settings, ssh, metrics)
        self._investigator = build_investigation_agent(settings, inspector, metrics)
        self._last_alert_ts: dict[AlertFingerprint, float] = {}
        self._tasks: set[asyncio.Task[AlertTriageRecord]] = set()

    def handle_webhook(self, payload: WebhookPayload) -> WebhookResponse:
        self._metrics.inc("webhooks_received_total")
        accepted = 0
        deduplicated = 0
        for raw_alert in payload.alerts:
            if raw_alert.status != "firing":
                continue
            alert = FiringAlert.from_webhook(raw_alert, self._settings)
            now = time.monotonic()
            fp = alert.fingerprint
            last = self._last_alert_ts.get(fp)
            if last is not None and (now - last) < self._settings.alert_dedup_seconds:
                log_json("alert_deduplicated", fingerprint=fp)
                deduplicated += 1
                continue
            self._last_alert_ts[fp] = now
            task = asyncio.create_task(self.triage_alert(alert))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            accepted += 1
        return WebhookResponse(accepted=accepted, deduplicated=deduplicated)

    async def triage_alert(self, alert: FiringAlert) -> AlertTriageRecord:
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
        except Exception as exc:  # noqa: BLE001 - isolate investigation agent failures so decision/Telegram still run
            self._metrics.inc("triage_errors_total")
            agent_error = str(exc)

        decision, decision_error = await self._decisions.evaluate(
            alert, report, deps.collected_evidence
        )
        action_result = await self._remediation.execute(alert, report, decision)

        msg_html = format_alert_message(
            alert, report, agent_error, decision, decision_error, action_result
        )
        send_res = await self._send_alert(msg_html)

        record = AlertTriageRecord(
            alert=alert,
            investigation=report,
            agent_error=agent_error,
            decision=decision,
            decision_error=decision_error,
            action=action_result,
            telegram_sent=send_res.ok,
            telegram_error=send_res.error,
        )
        log_json("alert_triaged", **record.model_dump())
        return record


def format_alert_message(
    alert: FiringAlert,
    report: InvestigationReport | None,
    agent_error: str | None,
    decision: DecisionResult | None,
    decision_error: str | None,
    action_result: RemediationResult,
) -> str:
    esc = html.escape
    badge = {"critical": "🔴", "warning": "🟡", "info": "🟢"}.get(alert.severity.lower(), "⚪")
    target = alert.vmid or alert.unit or alert.node or alert.instance
    header = f"{badge} <b>{esc(alert.alertname)}</b>"
    if alert.node:
        suffix = f" / {esc(target)}" if target and target != alert.node else ""
        header += f"  ({esc(alert.node)}{suffix})"

    blocks: list[str] = [header]
    blocks.extend(_format_investigation_blocks(alert, report, agent_error))
    blocks.append(_format_status_block(decision, decision_error, action_result))

    if action_result.status != "executed" and report and report.manual_command:
        blocks.append(f"<b>Command</b>\n<pre>{esc(report.manual_command)}</pre>")

    return "\n\n".join(blocks)


def _format_investigation_blocks(
    alert: FiringAlert,
    report: InvestigationReport | None,
    agent_error: str | None,
) -> list[str]:
    esc = html.escape
    if report:
        blocks = [esc(report.headline)]
        bullets = [f"• {esc(b.strip())}" for b in report.key_findings[:4] if b.strip()]
        if bullets:
            blocks.append("<b>Findings</b>\n" + "\n".join(bullets))
        if report.next_step:
            blocks.append(f"<b>Next step</b>\n{esc(report.next_step)}")
        return blocks
    if agent_error:
        return [f"<b>Investigation failed</b>\n{esc(agent_error[:240])}"]
    if alert.summary:
        return [esc(alert.summary)]
    return []


def _format_status_block(
    decision: DecisionResult | None,
    decision_error: str | None,
    action_result: RemediationResult,
) -> str:
    esc = html.escape
    decision_note = ""
    if decision:
        pct = round(decision.action_probability * 100)
        decision_note = f" (<code>{esc(decision.action)}</code>, {pct}%)"
    elif decision_error:
        decision_note = f" (decision error: {esc(decision_error[:120])})"

    if action_result.status == "executed":
        return (
            f"<b>Auto-fixed</b>\nRan <code>{esc(action_result.action)}</code> "
            f"on <code>{esc(action_result.node)}/{esc(action_result.target)}</code>"
        )
    if action_result.status == "manual_required":
        return f"<b>Status</b>\nNo automated action taken{decision_note}"
    reason = action_result.reason or action_result.error or action_result.status
    return f"<b>Status</b>\n{esc(action_result.status)}: {esc(reason)}{decision_note}"
