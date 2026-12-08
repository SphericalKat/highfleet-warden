"""FastAPI application factory and Alertmanager webhook pipeline for highfleet-warden."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncGenerator

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from pydantic_ai.usage import UsageLimits

from highfleet_warden import __version__
from highfleet_warden.agents import build_investigation_agent, build_operator_agent
from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.decisions import DecisionClient
from highfleet_warden.formatting import format_alert_message, format_operator_reply
from highfleet_warden.models import (
    AlertFingerprint,
    AlertTriageRecord,
    FiringAlert,
    HealthResponse,
    InvestigationDeps,
    InvestigationReport,
    OperatorDeps,
    WebhookAlert,
    WebhookPayload,
    WebhookResponse,
)
from highfleet_warden.observability import ProxmoxInspector
from highfleet_warden.remediation import RemediationExecutor
from highfleet_warden.ssh import SSHClient, resolve_node, resolve_unit, resolve_vmid
from highfleet_warden.telegram import TelegramClient
from highfleet_warden.telemetry import MetricsRegistry, configure_telemetry, log_json


def create_app(settings: Settings | None = None) -> FastAPI:
    configure_telemetry()
    cfg = settings or Settings.from_env()
    metrics = MetricsRegistry()
    ssh = SSHClient(cfg)
    inspector = ProxmoxInspector(cfg, ssh)
    telegram = TelegramClient(cfg, metrics)
    pipeline = AlertPipeline(
        settings=cfg,
        metrics=metrics,
        inspector=inspector,
        decisions=DecisionClient(cfg, metrics),
        remediation=RemediationExecutor(cfg, ssh, metrics),
        telegram=telegram,
    )
    operator_agent = build_operator_agent(cfg, ssh, inspector, telegram, metrics)

    async def _run_operator(prompt: str, deps: OperatorDeps) -> tuple[str, str]:
        res = await operator_agent.run(
            prompt,
            deps=deps,
            usage_limits=UsageLimits(request_limit=cfg.request_limit),
        )
        return res.output.headline, format_operator_reply(res.output)

    @contextlib.asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        poll_task: asyncio.Task[None] | None = None
        if cfg.telegram_bot_token:
            poll_task = asyncio.create_task(telegram.polling_loop(_run_operator))
        try:
            yield
        finally:
            if poll_task is not None:
                poll_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await poll_task

    fastapi_app = FastAPI(title="highfleet-warden", version=__version__, lifespan=_lifespan)
    fastapi_app.state.pipeline = pipeline

    @fastapi_app.get("/health")
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version=__version__,
            agent_framework="pydantic-ai+monty",
            agent_model=cfg.warden_model,
            decision_api=f"{cfg.decision_api_url}/decisions",
            decision_model=cfg.decision_model,
            decision_configured=bool(cfg.ai_gateway_api_key),
            telegram_chat_enabled=cfg.telegram_chat_enabled,
            telegram_bash_approval=True,
            cooldown_seconds=cfg.cooldown_seconds,
            allowed_actions=list(ALLOWED_ACTIONS),
        )

    @fastapi_app.get("/metrics", response_class=PlainTextResponse)
    async def metrics_endpoint() -> str:
        return metrics.render_prometheus()

    @fastapi_app.post("/webhook")
    async def webhook(payload: WebhookPayload) -> WebhookResponse:
        metrics.inc("webhooks_received_total")
        return pipeline.enqueue_webhook(payload)

    return fastapi_app


class AlertPipeline:
    """Deduplicates firing alerts and runs investigation, decision, remediation, and notification."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        inspector: ProxmoxInspector,
        decisions: DecisionClient,
        remediation: RemediationExecutor,
        telegram: TelegramClient,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._decisions = decisions
        self._remediation = remediation
        self._telegram = telegram
        self._investigator = build_investigation_agent(settings, inspector, metrics)
        self._last_alert_ts: dict[AlertFingerprint, float] = {}
        self._webhook_tasks: set[asyncio.Task[AlertTriageRecord]] = set()

    def enqueue_webhook(self, payload: WebhookPayload) -> WebhookResponse:
        accepted = 0
        deduplicated = 0
        for raw_alert in payload.alerts:
            if raw_alert.status != "firing":
                continue
            if self.enqueue(_parse_firing_alert(raw_alert, self._settings)):
                accepted += 1
            else:
                deduplicated += 1
        return WebhookResponse(accepted=accepted, deduplicated=deduplicated)

    def enqueue(self, alert: FiringAlert) -> bool:
        now = time.monotonic()
        fp = alert.fingerprint
        last = self._last_alert_ts.get(fp)
        if last is not None and (now - last) < self._settings.alert_dedup_seconds:
            log_json("alert_deduplicated", fingerprint=fp)
            return False
        self._last_alert_ts[fp] = now
        task = asyncio.create_task(self.triage(alert))
        self._webhook_tasks.add(task)
        task.add_done_callback(self._webhook_tasks.discard)
        return True

    async def triage(self, alert: FiringAlert) -> AlertTriageRecord:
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
        tg_ok, tg_err = await self._telegram.send_message(msg_html)

        record = AlertTriageRecord(
            alert=alert,
            investigation=report,
            agent_error=agent_error,
            decision=decision,
            decision_error=decision_error,
            action=action_result,
            telegram_sent=tg_ok,
            telegram_error=tg_err,
        )
        log_json("alert_triaged", **record.model_dump())
        return record


def _parse_firing_alert(raw: WebhookAlert, settings: Settings) -> FiringAlert:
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


app = create_app()
