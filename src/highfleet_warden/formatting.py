"""Telegram HTML message formatters for alert reports and interactive replies."""

from __future__ import annotations

import html
from typing import Any

from highfleet_warden.models import InvestigationReport, OperatorReply


def format_alert_message(
    alert_info: dict[str, str],
    report: InvestigationReport | None,
    agent_error: str | None,
    decision: dict[str, Any] | None,
    decision_error: str | None,
    action_result: dict[str, Any],
) -> str:
    esc = html.escape
    sev = alert_info.get("severity", "warning").lower()
    badge = {"critical": "🔴", "warning": "🟡", "info": "🟢"}.get(sev, "⚪")
    target = (
        alert_info.get("vmid")
        or alert_info.get("unit")
        or alert_info.get("node")
        or alert_info.get("instance")
        or ""
    )
    header = f"{badge} <b>{esc(alert_info.get('alertname', 'Alert'))}</b>"
    node = alert_info.get("node", "")
    if node:
        header += f"  ({esc(node)}"
        if target and target != node:
            header += f" / {esc(target)}"
        header += ")"

    blocks: list[str] = [header]

    if report:
        blocks.append(esc(report.headline))
        bullets = [f"• {esc(b.strip())}" for b in report.key_findings[:4] if b.strip()]
        if bullets:
            blocks.append("<b>Findings</b>\n" + "\n".join(bullets))
        if report.next_step:
            blocks.append(f"<b>Next step</b>\n{esc(report.next_step)}")
    elif agent_error:
        blocks.append(f"<b>Investigation failed</b>\n{esc(agent_error[:240])}")
    elif alert_info.get("summary"):
        blocks.append(esc(alert_info["summary"]))

    status = action_result.get("status", "unknown")
    decision_note = ""
    if decision:
        pct = round(float(decision.get("action_probability", 0)) * 100)
        decision_note = f" (<code>{esc(str(decision.get('action')))}</code>, {pct}%)"
    elif decision_error:
        decision_note = f" (decision error: {esc(decision_error[:120])})"

    if status == "executed":
        blocks.append(
            f"<b>Auto-fixed</b>\nRan <code>{esc(str(action_result.get('action')))}</code> "
            f"on <code>{esc(str(action_result.get('node')))}/{esc(str(action_result.get('target')))}</code>"
        )
    elif status == "manual_required":
        blocks.append(f"<b>Status</b>\nNo automated action taken{decision_note}")
    else:
        reason = action_result.get("reason") or action_result.get("error") or status
        blocks.append(f"<b>Status</b>\n{esc(status)}: {esc(str(reason))}{decision_note}")

    if status != "executed" and report and report.manual_command:
        blocks.append(f"<b>Command</b>\n<pre>{esc(report.manual_command)}</pre>")

    return "\n\n".join(blocks)[:3900]


def format_operator_reply(reply: OperatorReply) -> str:
    blocks = [f"<b>{html.escape(reply.headline)}</b>"]
    bullets = [f"• {html.escape(b.strip())}" for b in reply.details[:5] if b.strip()]
    if bullets:
        blocks.append("\n".join(bullets))
    return "\n\n".join(blocks)[:3900]
