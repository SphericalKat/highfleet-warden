"""Vercel AI Gateway Decisions API client for deterministic remediation gating."""

from __future__ import annotations

import httpx
from pydantic import BaseModel, Field

from highfleet_warden.config import Settings
from highfleet_warden.telemetry import MetricsRegistry
from highfleet_warden.triage.models import DecisionResult, FiringAlert, InvestigationReport


class DecisionClient:
    """Calls /v1/decisions to get calibrated safety and action probabilities."""

    def __init__(
        self,
        settings: Settings,
        metrics: MetricsRegistry,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        self._http_client = http_client

    async def evaluate(
        self,
        alert: FiringAlert,
        report: InvestigationReport | None,
        evidence: list[str],
    ) -> tuple[DecisionResult | None, str | None]:
        if not self._settings.ai_gateway_api_key:
            return None, "AI_GATEWAY_API_KEY not configured"

        self._metrics.inc("decision_calls_total")

        state_sections = [f"Alert: {alert.model_dump_json()}"]
        if report is not None:
            state_sections.append(f"InvestigationReport: {report.model_dump_json()}")
        if evidence:
            state_sections.append("Evidence:\n" + "\n---\n".join(evidence[:4]))
        shared_input = "\n\n".join(state_sections)[:12000]

        payload = {
            "model": self._settings.decision_model,
            "input": shared_input,
            "questions": [
                {
                    "type": "predicate",
                    "name": "is_safe_to_automate",
                    "instructions": (
                        "Is this alert safe to remediate automatically right now using a non-destructive "
                        "action (restarting a host service, starting or rebooting a guest, reloading Caddy, "
                        "or vacuuming journald logs) without deleting any data or risking a hardware/ZFS fault?"
                    ),
                },
                {
                    "type": "choice",
                    "name": "action",
                    "instructions": "Select the single best non-destructive automated action for this Proxmox alert.",
                    "choices": [
                        {
                            "value": "restart_systemd_unit",
                            "description": "Restart a failed host systemd unit on a Proxmox node.",
                        },
                        {
                            "value": "restart_lxc_service",
                            "description": "Restart a failed systemd or OpenRC service inside a running LXC container.",
                        },
                        {
                            "value": "restart_lxc_docker_container",
                            "description": "Restart an unhealthy, restarting, or crashed Docker container inside a running LXC.",
                        },
                        {
                            "value": "start_guest",
                            "description": "Start a stopped LXC container or VM that has onboot=1 enabled.",
                        },
                        {
                            "value": "restart_guest",
                            "description": "Gracefully reboot a running but unhealthy or unresponsive LXC container or VM.",
                        },
                        {
                            "value": "reload_caddy",
                            "description": "Reload Caddy reverse proxy when ingress is degraded or returning 5xx.",
                        },
                        {
                            "value": "clear_journal_vacuum",
                            "description": "Vacuum systemd journal logs to 200M due to host root disk pressure.",
                        },
                        {
                            "value": "none",
                            "description": (
                                "Do not execute any automated action; escalate to human operator "
                                "(use for smoke tests, ZFS/disk hardware faults, or issues requiring config/data changes)."
                            ),
                        },
                    ],
                },
            ],
        }

        client = self._http_client or httpx.AsyncClient(timeout=15.0)
        try:
            resp = await client.post(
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
        finally:
            if self._http_client is None:
                await client.aclose()

        answers_by_name = {answer.name: answer for answer in response.answers if answer.name}
        safe_answer = answers_by_name.get("is_safe_to_automate")
        action_answer = answers_by_name.get("action")
        chosen_action = (action_answer.choice or "none").strip() if action_answer else "none"
        action_prob = 0.0
        if action_answer is not None:
            action_prob = max(
                (
                    item.probability
                    for item in action_answer.probabilities
                    if item.value == chosen_action
                ),
                default=0.0,
            )
        action_conf = action_answer.confidence if action_answer else 0.0
        if action_prob == 0.0 and action_conf > 0.0:
            action_prob = action_conf
        safe_prob = safe_answer.probability if safe_answer else 0.0

        return (
            DecisionResult(
                model=response.model or self._settings.decision_model,
                action=chosen_action,
                action_probability=round(action_prob, 4),
                action_confidence=round(action_conf, 4),
                is_safe_probability=round(safe_prob, 4),
            ),
            None,
        )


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
