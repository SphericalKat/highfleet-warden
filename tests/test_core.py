"""Unit tests for highfleet-warden core modules."""

from __future__ import annotations

from fastapi.testclient import TestClient

from highfleet_warden.app import app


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


def test_webhook_served_across_consecutive_lifespans() -> None:
    payload = {"alerts": [{"status": "resolved", "labels": {"alertname": "NodeDown"}}]}
    for _ in range(2):
        with TestClient(app) as client:
            resp = client.post("/webhook", json=payload)
            assert resp.status_code == 200
            assert resp.json() == {"accepted": 0, "deduplicated": 0}
