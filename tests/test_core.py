"""Unit tests for highfleet-warden core modules."""

from __future__ import annotations

from fastapi.testclient import TestClient

from highfleet_warden.app import app
from highfleet_warden.triage import ActionRateLimiter
from highfleet_warden.triage.triager import resolve_node, resolve_unit, resolve_vmid
from tests.fakes import make_settings


def test_label_resolvers() -> None:
    cfg = make_settings()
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
