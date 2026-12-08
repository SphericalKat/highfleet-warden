"""Behavioral tests for the alert triage workflow through AlertTriager."""

from __future__ import annotations

import asyncio
import contextlib
import json

import httpx
from pydantic_ai.models import Model
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.models.test import TestModel

from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.infra.proxmox import ProxmoxCluster
from highfleet_warden.schemas import WebhookAlert, WebhookPayload
from highfleet_warden.telemetry import MetricsRegistry
from highfleet_warden.triage import AlertTriager
from highfleet_warden.triage.models import AlertSummary, FiringAlert, InvestigationReport
from tests.fakes import FakeShell, make_settings


class _Notifier:
    """Records delivered summaries and signals when one arrives."""

    def __init__(self) -> None:
        self.summaries: list[AlertSummary] = []
        self.arrived = asyncio.Event()

    async def __call__(self, summary: AlertSummary) -> str | None:
        self.summaries.append(summary)
        self.arrived.set()
        return None


def _decision_handler(
    action: str,
    *,
    safe: float = 0.95,
    probability: float = 0.95,
    choices_seen: list[list[str]] | None = None,
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if choices_seen is not None:
            body = json.loads(request.content)
            choices_seen.append(
                [choice["value"] for choice in body["questions"][1]["choices"]]
            )
        return httpx.Response(
            200,
            request=request,
            json={
                "model": "decision-test",
                "answers": [
                    {"name": "is_safe_to_automate", "probability": safe},
                    {
                        "name": "action",
                        "choice": action,
                        "confidence": probability,
                        "probabilities": [{"value": action, "probability": probability}],
                    },
                ],
            },
        )

    return httpx.MockTransport(handler)


def _forbidden_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("decision API must not be called")

    return httpx.MockTransport(handler)


def _investigation_model() -> TestModel:
    report = InvestigationReport(
        headline="Caddy failed to bind its listener after a config change.",
        key_findings=["Caddy service is in the failed state", "The unit is safe to restart"],
    )
    return TestModel(call_tools=[], custom_output_args=report)


@contextlib.asynccontextmanager
async def _triager(
    *,
    settings: Settings | None = None,
    model: Model | None = None,
    transport: httpx.MockTransport | None = None,
):
    settings = settings or make_settings(ai_gateway_api_key="test-key")
    shell = FakeShell()
    notifier = _Notifier()
    async with httpx.AsyncClient(
        transport=transport or _decision_handler("restart_systemd_unit")
    ) as client:
        triager = AlertTriager(
            settings=settings,
            metrics=MetricsRegistry(),
            cluster=ProxmoxCluster(settings, shell),
            model=model or _investigation_model(),
            http_client=client,
            notify=notifier,
        )
        yield triager, shell, notifier


async def test_handle_webhook_accepts_firing_skips_resolved_and_dedupes() -> None:
    async with _triager() as (triager, _shell, _notifier):
        payload = WebhookPayload(
            alerts=[
                WebhookAlert(
                    status="firing",
                    labels={"alertname": "CaddyDown", "node": "node1", "unit": "caddy"},
                ),
                WebhookAlert(
                    status="resolved",
                    labels={"alertname": "CaddyDown", "node": "node1"},
                ),
            ]
        )
        first = triager.handle_webhook(payload)
        second = triager.handle_webhook(payload)
        await triager.shutdown()

    assert (first.accepted, first.deduplicated) == (1, 0)
    assert (second.accepted, second.deduplicated) == (0, 1)


async def test_triage_alert_executes_allowlisted_action_and_notifies() -> None:
    choices_seen: list[list[str]] = []
    async with _triager(
        transport=_decision_handler("restart_systemd_unit", choices_seen=choices_seen)
    ) as (triager, shell, notifier):
        record = await triager.triage_alert(
            FiringAlert(
                alertname="CaddyDown",
                severity="critical",
                node="node1",
                unit="caddy.service",
            )
        )

    assert choices_seen == [[*ALLOWED_ACTIONS, "none"]]
    assert record.action.status == "executed"
    assert (record.action.node, record.action.target) == ("node1", "caddy")
    assert any(
        call.node == "node1" and "systemctl restart caddy" in call.command
        for call in shell.calls
    )
    assert record.notified is True
    assert notifier.summaries[-1].outcome == "executed"


async def test_low_safety_probability_blocks_without_remote_call() -> None:
    async with _triager(transport=_decision_handler("restart_systemd_unit", safe=0.2)) as (
        triager,
        shell,
        notifier,
    ):
        record = await triager.triage_alert(
            FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        )

    assert record.action.status == "blocked"
    assert "below threshold" in record.action.reason
    assert shell.calls == []
    assert notifier.summaries[-1].outcome == "blocked"


async def test_missing_decision_key_skips_without_remote_call() -> None:
    settings = make_settings(ai_gateway_api_key="")
    async with _triager(settings=settings, transport=_forbidden_transport()) as (
        triager,
        shell,
        notifier,
    ):
        record = await triager.triage_alert(
            FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        )

    assert record.action.status == "skipped"
    assert "not configured" in (record.decision_error or "")
    assert shell.calls == []
    assert notifier.summaries[-1].outcome == "skipped"


async def test_investigation_model_failure_still_notifies() -> None:
    def failing_model(messages, info):
        raise RuntimeError("model down")

    settings = make_settings(ai_gateway_api_key="")
    async with _triager(
        settings=settings,
        model=FunctionModel(failing_model),
        transport=_forbidden_transport(),
    ) as (triager, shell, notifier):
        record = await triager.triage_alert(
            FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        )

    assert record.investigation is None
    assert "model down" in (record.agent_error or "")
    assert record.notified is True
    assert "model down" in notifier.summaries[-1].investigation_error
    assert shell.calls == []


async def test_second_identical_action_is_blocked_by_cooldown() -> None:
    async with _triager() as (triager, shell, notifier):
        alert = FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        first = await triager.triage_alert(alert)
        second = await triager.triage_alert(alert)

    assert first.action.status == "executed"
    assert second.action.status == "blocked"
    assert "cooldown active" in second.action.reason
    restart_calls = [
        call for call in shell.calls if "systemctl restart caddy" in call.command
    ]
    assert len(restart_calls) == 1
    assert [summary.outcome for summary in notifier.summaries] == ["executed", "blocked"]


async def test_hourly_cap_blocks_second_distinct_action() -> None:
    settings = make_settings(ai_gateway_api_key="test-key", max_actions_per_hour=1)
    async with _triager(settings=settings) as (triager, _shell, notifier):
        first = await triager.triage_alert(
            FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        )
        second = await triager.triage_alert(
            FiringAlert(alertname="NginxDown", node="node2", unit="nginx")
        )

    assert first.action.status == "executed"
    assert second.action.status == "blocked"
    assert "hourly cap" in second.action.reason
    assert [summary.outcome for summary in notifier.summaries] == ["executed", "blocked"]


async def test_report_target_overrides_alert_labels() -> None:
    report = InvestigationReport(
        headline="Nginx needs a restart.",
        target_node="node2",
        target_unit="nginx",
    )
    model = TestModel(call_tools=[], custom_output_args=report)
    async with _triager(model=model) as (triager, shell, notifier):
        record = await triager.triage_alert(
            FiringAlert(alertname="CaddyDown", node="node1", unit="caddy")
        )

    assert (record.action.node, record.action.target) == ("node2", "nginx")
    assert any(
        call.node == "node2" and "systemctl restart nginx" in call.command
        for call in shell.calls
    )
    assert notifier.summaries[-1].outcome == "executed"


async def test_webhook_resolves_node_from_instance_ip() -> None:
    async with _triager() as (triager, shell, notifier):
        response = triager.handle_webhook(
            WebhookPayload(
                alerts=[
                    WebhookAlert(
                        status="firing",
                        labels={
                            "alertname": "CaddyDown",
                            "instance": "192.0.2.11:9100",
                            "unit": "caddy",
                        },
                    )
                ]
            )
        )
        assert response.accepted == 1
        await asyncio.wait_for(notifier.arrived.wait(), timeout=5)
        await triager.shutdown()

    assert notifier.summaries[-1].node == "node2"
    assert any(
        call.node == "node2" and "systemctl restart caddy" in call.command
        for call in shell.calls
    )
