"""Telegram HTML message formatters for alert reports and interactive replies."""

from __future__ import annotations

import html

from highfleet_warden.models import (
    DecisionResult,
    FiringAlert,
    InvestigationReport,
    OperatorReply,
    RemediationResult,
)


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

    return "\n\n".join(blocks)[:3900]


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return "\n\n".join(blocks)[:3900]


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
