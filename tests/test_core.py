"""Unit tests for highfleet-warden core modules."""

from __future__ import annotations

from fastapi.testclient import TestClient

from highfleet_warden.app import app
from highfleet_warden.config import Settings
from highfleet_warden.operator import OperatorReply
from highfleet_warden.telegram_bot import format_alert_message, format_operator_reply
from highfleet_warden.triage import (
    ActionRateLimiter,
    AlertTriageRecord,
    DecisionResult,
    FiringAlert,
    InvestigationReport,
    RemediationResult,
)
from highfleet_warden.triage.triager import resolve_node, resolve_unit, resolve_vmid


def _make_settings() -> Settings:
    return Settings(
        vm_url="http://127.0.0.1:8428",
        vl_url="http://127.0.0.1:9428",
        litellm_url="http://127.0.0.1:4000/v1",
        litellm_api_key="test-key",
        warden_model="test-model",
        decision_api_url="https://ai-gateway.vercel.sh/v1",
        ai_gateway_api_key="",
        decision_model="microsoft/decision-1.1",
        decision_safe_threshold=0.70,
        decision_action_threshold=0.75,
        telegram_bot_token="",
        telegram_chat_id="",
        telegram_allowed_user_ids=frozenset({"12345"}),
        ssh_key_path="/tmp/id_ed25519",
        ssh_known_hosts="/tmp/known_hosts",
        pve_nodes={"node1": "192.0.2.10", "node2": "192.0.2.11"},
        caddy_node="node1",
        caddy_vmid="105",
        exa_api_key="",
    )


def test_label_resolvers() -> None:
    cfg = _make_settings()
    assert resolve_node({"instance": "192.0.2.10:9100"}, cfg) == "node1"
    assert resolve_node({"node": "node2"}, cfg) == "node2"
    assert resolve_node({"instance": "198.51.100.1:9100"}, cfg) == ""
    assert resolve_vmid({"id": "lxc/105"}) == "105"
    assert resolve_vmid({"vmid": "200"}) == "200"
    assert resolve_unit({"unit": "caddy.service"}) == "caddy"


async def test_rate_limiter_cooldown_and_hourly_cap() -> None:
    limiter = ActionRateLimiter(cooldown_seconds=600, max_actions_per_hour=2)
    reason, _ = await limiter.reserve("node1", "restart_systemd_unit", "caddy")
    assert reason is None
    reason, _ = await limiter.reserve("node1", "restart_systemd_unit", "caddy")
    assert "cooldown" in (reason or "")
    reason, _ = await limiter.reserve("node2", "restart_systemd_unit", "alloy")
    assert reason is None
    reason, _ = await limiter.reserve("node1", "clear_journal_vacuum", "journald")
    assert "hourly cap" in (reason or "")


def test_formatters_escape_html() -> None:
    report = InvestigationReport(
        headline="Service <caddy> failed on node1.",
        key_findings=["Port 443 busy"],
        next_step="Restart caddy.",
    )
    record = AlertTriageRecord(
        alert=FiringAlert(
            alertname="SystemdUnitFailed",
            severity="warning",
            node="node1",
            unit="caddy",
        ),
        investigation=report,
        agent_error=None,
        decision=DecisionResult(action="restart_systemd_unit", action_probability=0.95),
        decision_error=None,
        action=RemediationResult(
            status="executed",
            action="restart_systemd_unit",
            node="node1",
            target="caddy",
        ),
        notified=False,
        notify_error=None,
    )
    msg = format_alert_message(record)
    assert "&lt;caddy&gt;" in msg
    assert "Auto-fixed" in msg

    reply_html = format_operator_reply(OperatorReply(headline="All <good>", details=["Item 1"]))
    assert "<b>All &lt;good&gt;</b>" in reply_html
    assert "• Item 1" in reply_html


def test_health_and_metrics_endpoints() -> None:
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["telegram_bash_approval"] is True

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "warden_webhooks_received_total" in metrics_resp.text
