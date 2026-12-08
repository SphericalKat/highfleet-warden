"""Deep alert triage workflow: webhook intake, deduplication, investigation, remediation, and alerting."""

from __future__ import annotations

import asyncio
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from functools import partial

import httpx
from pydantic import BaseModel, Field
from pydantic_ai import Agent, RunContext
from pydantic_ai.models import Model
from pydantic_ai.usage import UsageLimits

from highfleet_warden.config import ALLOWED_ACTIONS, Settings
from highfleet_warden.infra.observability import query_logs, query_metrics
from highfleet_warden.infra.proxmox import (
    ActionOutcome,
    ProxmoxCluster,
    normalize_unit_name,
)
from highfleet_warden.infra.sandbox import run_monty_script
from highfleet_warden.schemas import WebhookAlert, WebhookPayload, WebhookResponse
from highfleet_warden.telemetry import MetricsRegistry, log_json
from highfleet_warden.triage.models import (
    AlertFingerprint,
    AlertTriageRecord,
    DecisionResult,
    FiringAlert,
    InvestigationReport,
    Notify,
    RemediationResult,
)

_MANUAL_ACTION_DESCRIPTION = (
    "Do not execute any automated action; escalate to human operator "
    "(use for smoke tests, ZFS/disk hardware faults, or issues requiring config/data changes)."
)


@dataclass
class _InvestigationDeps:
    """Mutable scratch state the investigation agent fills while it runs."""

    alert: FiringAlert
    evidence: list[str]


@dataclass(frozen=True)
class _Investigation:
    """Read-only investigation output handed to the decision and remediation steps."""

    report: InvestigationReport | None
    evidence: tuple[str, ...]
    error: str | None


class AlertTriager:
    """Owns the complete Alertmanager webhook triage, remediation, and notification lifecycle."""

    def __init__(
        self,
        *,
        settings: Settings,
        metrics: MetricsRegistry,
        cluster: ProxmoxCluster,
        model: Model,
        http_client: httpx.AsyncClient,
        notify: Notify,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._cluster = cluster
        self._http_client = http_client
        self._notify = notify
        self._decisions = _Decisions(settings, metrics, http_client)
        self._limiter = _ActionLimiter(
            cooldown_seconds=settings.cooldown_seconds,
            max_actions_per_hour=settings.max_actions_per_hour,
        )
        self._agent = self._build_investigation_agent(model)
        self._last_alert_ts: dict[AlertFingerprint, float] = {}
        self._tasks: set[asyncio.Task[AlertTriageRecord]] = set()
        self._semaphore = asyncio.Semaphore(8)

    def handle_webhook(self, payload: WebhookPayload) -> WebhookResponse:
        """Accept firing alerts, skip resolved ones, and deduplicate repeats."""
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
            alert = _parse_alert(raw_alert, self._settings)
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
        """Investigate one firing alert, decide, remediate, and notify."""
        async with self._semaphore:
            self._metrics.inc("alerts_triaged_total")
            investigation = await self._investigate(alert)
            decision, decision_error = await self._decisions.evaluate(alert, investigation)
            action = await self._execute(alert, investigation, decision)
            record = AlertTriageRecord(
                alert=alert,
                investigation=investigation.report,
                agent_error=investigation.error,
                decision=decision,
                decision_error=decision_error,
                action=action,
                notified=False,
                notify_error=None,
            )
            error = await self._notify(record.to_summary())
            record = record.model_copy(update={"notified": error is None, "notify_error": error})

        log_json("alert_triaged", **record.model_dump())
        return record

    async def shutdown(self) -> None:
        """Cancel all in-flight triage tasks and wait for them to finish."""
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _build_investigation_agent(
        self, model: Model
    ) -> Agent[_InvestigationDeps, InvestigationReport]:
        """Build the read-only investigation agent around the injected chat model."""
        nodes_desc = ", ".join(sorted(self._settings.allowed_nodes)) or "configured Proxmox nodes"
        agent: Agent[_InvestigationDeps, InvestigationReport] = Agent(
            model=model,
            deps_type=_InvestigationDeps,
            output_type=InvestigationReport,
            system_prompt=(
                f"You are highfleet-warden, an SRE investigation assistant for a Proxmox VE "
                f"cluster ({nodes_desc}). "
                "Use your single `run_code` tool to run every needed read-only check in ONE script. "
                "Return the final expression from your script, then write an InvestigationReport "
                "meant for a human glancing at Telegram on their phone: "
                "be calm, clear, and concise; use 2 to 4 short bullet points in key_findings; "
                "never dump raw tool queries, long timestamps, or walls of text; never use em dashes. "
                "Do NOT claim you fixed anything; a separate decision model decides whether any "
                "action runs."
            ),
        )

        agent.tool(name="run_code")(self._run_code)
        return agent

    async def _run_code(self, ctx: RunContext[_InvestigationDeps], code: str) -> str:
        """Execute a read-only Python investigation script in the Pydantic Monty sandbox.

        Available async external functions (no imports needed for these):
        - await inspect_proxmox_node(node: str, vmid: str = "", unit: str = "") -> str
        - await query_victorialogs(query: str, limit: int = 20) -> str
        - await query_victoriametrics(promql: str) -> str

        Use `import asyncio` and `await asyncio.gather(...)` to run multiple checks in one turn.
        The last expression in `code` is returned as the tool result.
        """
        self._metrics.inc("agent_tool_calls_total")
        inspect = self._cluster.inspect_node

        async def _ext_logs(query: str, limit: int = 20) -> str:
            res = await query_logs(self._http_client, self._settings.vl_url, query, limit=limit)
            ctx.deps.evidence.append(f"VictoriaLogs({query}):\n{res[:1200]}")
            return res

        async def _ext_metrics(promql: str) -> str:
            res = await query_metrics(self._http_client, self._settings.vm_url, promql)
            ctx.deps.evidence.append(f"VictoriaMetrics({promql}):\n{res[:800]}")
            return res

        async def _ext_inspect(node: str, vmid: str = "", unit: str = "") -> str:
            res = await inspect(node=node, vmid=vmid, unit=unit)
            ctx.deps.evidence.append(f"SSH({node}):\n{res[:1200]}")
            return res

        return await run_monty_script(
            code,
            inputs={"alert": ctx.deps.alert.model_dump()},
            external_lookup={
                "query_victorialogs": _ext_logs,
                "query_victoriametrics": _ext_metrics,
                "inspect_proxmox_node": _ext_inspect,
            },
        )

    async def _investigate(self, alert: FiringAlert) -> _Investigation:
        """Run the investigation agent and return its report with the evidence it gathered."""
        deps = _InvestigationDeps(alert=alert, evidence=[])
        prompt = (
            f"Investigate this firing Proxmox alert:\n"
            f"{alert.model_dump_json(indent=2)}\n\n"
            "Call `run_code` once to gather live diagnostics, then return InvestigationReport."
        )
        try:
            result = await self._agent.run(
                prompt,
                deps=deps,
                usage_limits=UsageLimits(request_limit=self._settings.request_limit),
            )
        except Exception as exc:  # noqa: BLE001 - isolate model failures so decision and alerting still run
            self._metrics.inc("triage_errors_total")
            return _Investigation(report=None, evidence=tuple(deps.evidence), error=str(exc))
        return _Investigation(report=result.output, evidence=tuple(deps.evidence), error=None)

    async def _execute(
        self, alert: FiringAlert, investigation: _Investigation, decision: DecisionResult | None
    ) -> RemediationResult:
        """Gate the decision, then run the one allowlisted action it selected."""
        if decision is None:
            return RemediationResult(status="skipped", reason="no decision model result")
        if gate_failure := self._check_gates(decision):
            return gate_failure
        if decision.action == "reload_caddy":
            target = f"{self._settings.caddy_vmid}-caddy"
            return await self._execute_limited(
                node=self._settings.caddy_node,
                action="reload_caddy",
                target_key=target,
                target_label=target,
                call=self._cluster.reload_caddy,
            )
        report = investigation.report
        node = (report.target_node if report and report.target_node else alert.node).strip()
        return await self._dispatch(decision.action, node, alert, report)

    def _check_gates(self, decision: DecisionResult) -> RemediationResult | None:
        """Return a blocking result when the decision fails a safety gate, else None."""
        if decision.action == "none":
            return RemediationResult(
                status="manual_required", reason="decision model selected none"
            )
        if decision.action not in ALLOWED_ACTIONS:
            return self._blocked(f"action '{decision.action}' is not in allowlist")
        if decision.is_safe_probability < self._settings.decision_safe_threshold:
            return self._blocked(
                f"is_safe_to_automate={decision.is_safe_probability:.2f} "
                f"below threshold {self._settings.decision_safe_threshold:.2f}"
            )
        if decision.action_probability < self._settings.decision_action_threshold:
            return self._blocked(
                f"action probability={decision.action_probability:.2f} "
                f"below threshold {self._settings.decision_action_threshold:.2f}"
            )
        return None

    async def _dispatch(
        self,
        action: str,
        node: str,
        alert: FiringAlert,
        report: InvestigationReport | None,
    ) -> RemediationResult:
        """Execute the allowlisted action against the target its investigation names."""
        unit = normalize_unit_name(
            (report.target_unit if report and report.target_unit else alert.unit).strip()
        )
        vmid = (report.target_vmid if report and report.target_vmid else alert.vmid).strip()
        container = (
            report.target_container if report and report.target_container else alert.container
        ).strip()

        result = RemediationResult(status="skipped", reason="unhandled action")
        match action:
            case "restart_systemd_unit":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=unit,
                    target_label=unit,
                    call=partial(self._cluster.restart_systemd_unit, node, unit),
                )
            case "restart_lxc_service":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=f"{vmid}:{unit}",
                    target_label=f"lxc/{vmid}:{unit}",
                    call=partial(self._cluster.restart_lxc_service, node, vmid, unit),
                )
            case "restart_lxc_docker_container":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=f"{vmid}:{container}",
                    target_label=f"lxc/{vmid}:{container}",
                    call=partial(
                        self._cluster.restart_lxc_docker_container, node, vmid, container
                    ),
                )
            case "start_guest":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=vmid,
                    target_label=vmid,
                    call=partial(self._cluster.start_onboot_guest, node, vmid),
                )
            case "restart_guest":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key=vmid,
                    target_label=vmid,
                    call=partial(self._cluster.power_guest, node, vmid, "reboot"),
                )
            case "clear_journal_vacuum":
                result = await self._execute_limited(
                    node=node,
                    action=action,
                    target_key="journald",
                    target_label="journald",
                    call=partial(self._cluster.vacuum_journal, node),
                )
        return result

    async def _execute_limited(
        self,
        *,
        node: str,
        action: str,
        target_key: str,
        target_label: str,
        call: Callable[[], Awaitable[ActionOutcome]],
    ) -> RemediationResult:
        """Reserve a cooldown slot, run the action, and roll the slot back if it does not run."""
        block_reason, previous_ts = await self._limiter.reserve(node, action, target_key)
        if block_reason is not None:
            return self._blocked(block_reason)
        outcome = await call()
        if outcome.status == "blocked":
            await self._limiter.release(node, action, target_key, previous_ts)
            return self._blocked(outcome.reason)
        if outcome.status == "executed":
            self._metrics.inc("auto_actions_executed_total")
            return RemediationResult(
                status="executed",
                action=action,
                node=node,
                target=target_label,
                returncode=outcome.returncode,
                stdout=outcome.stdout,
            )
        return RemediationResult(
            status="failed",
            action=action,
            node=node,
            target=target_label,
            returncode=outcome.returncode,
            error=outcome.stderr or outcome.stdout,
        )

    def _blocked(self, reason: str) -> RemediationResult:
        """Record and return one blocked remediation result."""
        self._metrics.inc("auto_actions_blocked_total")
        return RemediationResult(status="blocked", reason=reason)


class _Decisions:
    """Asks the Decisions API which non-destructive action is safe to run."""

    def __init__(
        self, settings: Settings, metrics: MetricsRegistry, http_client: httpx.AsyncClient
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._http_client = http_client

    async def evaluate(
        self, alert: FiringAlert, investigation: _Investigation
    ) -> tuple[DecisionResult | None, str | None]:
        """Return the decision plus an error description, never raising."""
        if not self._settings.ai_gateway_api_key:
            return None, "AI_GATEWAY_API_KEY not configured"

        self._metrics.inc("decision_calls_total")
        payload = self._build_payload(alert, investigation)
        try:
            resp = await self._http_client.post(
                f"{self._settings.decision_api_url}/decisions",
                headers={
                    "Authorization": f"Bearer {self._settings.ai_gateway_api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            resp.raise_for_status()
            response = _DecisionApiResponse.model_validate(resp.json())
        except (httpx.HTTPError, ValueError) as exc:
            self._metrics.inc("decision_errors_total")
            return None, str(exc)
        return self._to_result(response), None

    def _build_payload(
        self, alert: FiringAlert, investigation: _Investigation
    ) -> dict[str, object]:
        """Build the request body, sourcing action choices from the one action catalog."""
        state_sections = [f"Alert: {alert.model_dump_json()}"]
        if investigation.report is not None:
            state_sections.append(
                f"InvestigationReport: {investigation.report.model_dump_json()}"
            )
        if investigation.evidence:
            state_sections.append("Evidence:\n" + "\n---\n".join(investigation.evidence[:4]))
        choices: list[dict[str, str]] = [
            {"value": name, "description": description}
            for name, description in ALLOWED_ACTIONS.items()
        ]
        choices.append({"value": "none", "description": _MANUAL_ACTION_DESCRIPTION})
        return {
            "model": self._settings.decision_model,
            "input": "\n\n".join(state_sections)[:12000],
            "questions": [
                {
                    "type": "predicate",
                    "name": "is_safe_to_automate",
                    "instructions": (
                        "Is this alert safe to remediate automatically right now using a "
                        "non-destructive action (restarting a host service, starting or rebooting "
                        "a guest, reloading Caddy, or vacuuming journald logs) without deleting "
                        "any data or risking a hardware/ZFS fault?"
                    ),
                },
                {
                    "type": "choice",
                    "name": "action",
                    "instructions": (
                        "Select the single best non-destructive automated action for this "
                        "Proxmox alert."
                    ),
                    "choices": choices,
                },
            ],
        }

    def _to_result(self, response: _DecisionApiResponse) -> DecisionResult:
        """Map the API answer list into the typed decision result."""
        answers = {answer.name: answer for answer in response.answers if answer.name}
        safe = answers.get("is_safe_to_automate")
        action = answers.get("action")
        chosen = (action.choice or "none").strip() if action else "none"
        probability = 0.0
        if action is not None:
            probability = max(
                (item.probability for item in action.probabilities if item.value == chosen),
                default=0.0,
            )
        confidence = action.confidence if action else 0.0
        if probability == 0.0 and confidence > 0.0:
            probability = confidence
        safe_probability = safe.probability if safe else 0.0
        return DecisionResult(
            model=response.model or self._settings.decision_model,
            action=chosen,
            action_probability=round(probability, 4),
            action_confidence=round(confidence, 4),
            is_safe_probability=round(safe_probability, 4),
        )


class _ActionLimiter:
    """Enforces per-target cooldowns and a global hourly action cap."""

    def __init__(self, cooldown_seconds: int, max_actions_per_hour: int) -> None:
        self._cooldown_seconds = cooldown_seconds
        self._max_actions_per_hour = max_actions_per_hour
        self._last_action_ts: dict[tuple[str, str, str], float] = {}
        self._recent_timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def reserve(
        self, node: str, action: str, target_key: str
    ) -> tuple[str | None, float | None]:
        """Atomically reserve an action slot before any awaited work runs.

        Returns `(block_reason, previous_timestamp)`. A non-`None` reason means the
        slot was refused. Otherwise the caller owns the slot and must call `release`
        with `previous_timestamp` to roll it back if the action never executes.
        """
        async with self._lock:
            now = time.monotonic()
            cooldown_cutoff = now - self._cooldown_seconds
            for key, ts in list(self._last_action_ts.items()):
                if ts <= cooldown_cutoff:
                    del self._last_action_ts[key]
            hourly_cutoff = now - 3600.0
            while self._recent_timestamps and self._recent_timestamps[0] < hourly_cutoff:
                self._recent_timestamps.popleft()
            if len(self._recent_timestamps) >= self._max_actions_per_hour:
                return f"hourly cap reached ({self._max_actions_per_hour} actions/hour)", None
            key = (node, action, target_key)
            previous_ts = self._last_action_ts.get(key)
            if previous_ts is not None and (now - previous_ts) < self._cooldown_seconds:
                remaining = int(self._cooldown_seconds - (now - previous_ts))
                return f"cooldown active ({remaining}s remaining)", None
            self._last_action_ts[key] = now
            self._recent_timestamps.append(now)
            return None, previous_ts

    async def release(
        self, node: str, action: str, target_key: str, previous_ts: float | None
    ) -> None:
        """Roll back a reservation that never produced an executed action."""
        async with self._lock:
            key = (node, action, target_key)
            reserved_ts = self._last_action_ts.get(key)
            if reserved_ts is not None and reserved_ts in self._recent_timestamps:
                self._recent_timestamps.remove(reserved_ts)
            if previous_ts is None:
                self._last_action_ts.pop(key, None)
            else:
                self._last_action_ts[key] = previous_ts


def _parse_alert(raw: WebhookAlert, settings: Settings) -> FiringAlert:
    """Normalize one Alertmanager webhook alert into a typed firing alert."""
    labels = raw.labels
    annotations = raw.annotations
    vmid = ""
    for key in ("vmid", "id"):
        value = str(labels.get(key, "")).strip()
        if value.isdigit():
            vmid = value
            break
        match = re.match(r"^(?:lxc|qemu)/(\d+)$", value)
        if match:
            vmid = match.group(1)
            break
    unit = ""
    for key in ("unit", "name", "service"):
        value = str(labels.get(key, "")).strip()
        if value.endswith(".service"):
            unit = normalize_unit_name(value)
            break
        if key == "unit" and value:
            unit = value
            break
    return FiringAlert(
        alertname=labels.get("alertname", "UnknownAlert"),
        severity=labels.get("severity", "warning"),
        instance=labels.get("instance", ""),
        node=_resolve_node(labels, settings),
        vmid=vmid,
        unit=unit,
        container=labels.get("container", "").strip(),
        summary=annotations.get("summary", ""),
        description=annotations.get("description", ""),
    )


def _resolve_node(labels: Mapping[str, str], settings: Settings) -> str:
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


class _ActionProb(BaseModel):
    """One choice probability returned by the Decisions API."""

    value: str = ""
    probability: float = 0.0


class _DecisionAnswer(BaseModel):
    """One answer item returned by the Decisions API."""

    name: str = ""
    probability: float = 0.0
    confidence: float = 0.0
    choice: str | None = None
    probabilities: list[_ActionProb] = Field(default_factory=list)


class _DecisionApiResponse(BaseModel):
    """Top-level Decisions API response body."""

    model: str = ""
    answers: list[_DecisionAnswer] = Field(default_factory=list)
