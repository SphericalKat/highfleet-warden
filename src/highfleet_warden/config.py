"""Environment-driven runtime configuration for highfleet-warden."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated

from pydantic import Field, ValidationInfo, computed_field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ALLOWED_ACTIONS: dict[str, str] = {
    "restart_systemd_unit": "Restart a failed host systemd unit on a Proxmox node.",
    "restart_lxc_service": (
        "Restart a failed systemd or OpenRC service inside a running LXC container."
    ),
    "restart_lxc_docker_container": (
        "Restart an unhealthy, restarting, or crashed Docker container inside a running LXC."
    ),
    "start_guest": "Start a stopped LXC container or VM that has onboot=1 enabled.",
    "restart_guest": (
        "Gracefully reboot a running but unhealthy or unresponsive LXC container or VM."
    ),
    "reload_caddy": "Reload Caddy reverse proxy when ingress is degraded or returning 5xx.",
    "clear_journal_vacuum": (
        "Vacuum systemd journal logs to 200M due to host root disk pressure."
    ),
}

DEFAULT_WARDEN_MODEL = "gpt-4o-mini"
DEFAULT_DECISION_MODEL = "microsoft/decision-1.1"


class Settings(BaseSettings):  # design: ignore[DESIGN003] - settings expose independent views
    """Immutable configuration snapshot loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=None,
        extra="ignore",
        frozen=True,
        validate_by_name=True,
        validate_default=True,
        str_strip_whitespace=True,
    )

    vm_url: str = "http://127.0.0.1:8428"
    vl_url: str = "http://127.0.0.1:9428"
    litellm_url: str = "http://127.0.0.1:4000/v1"
    litellm_api_key: str = ""
    warden_model: str = DEFAULT_WARDEN_MODEL
    decision_api_url: str = "https://ai-gateway.vercel.sh/v1"
    ai_gateway_api_key: str = ""
    decision_model: str = DEFAULT_DECISION_MODEL
    decision_safe_threshold: float = 0.70
    decision_action_threshold: float = 0.75
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_allowed_user_ids: Annotated[frozenset[str], NoDecode] = frozenset()
    ssh_key_path: str = "/root/.ssh/id_ed25519"
    ssh_known_hosts: str = str(Path(tempfile.gettempdir()) / "warden_known_hosts")
    pve_nodes: Annotated[dict[str, str], NoDecode, Field(validation_alias="PVE_NODES_JSON")] = (
        Field(default_factory=dict)
    )
    caddy_node: str = ""
    caddy_vmid: str = ""
    exa_api_key: str = ""
    cooldown_seconds: int = 600
    max_actions_per_hour: int = 6
    approval_timeout_seconds: float = 300.0
    alert_dedup_seconds: int = 14400
    request_limit: int = Field(default=50, validation_alias="AGENT_REQUEST_LIMIT")

    @computed_field
    @property
    def ip_to_node(self) -> dict[str, str]:
        return {ip: node for node, ip in self.pve_nodes.items()}

    @computed_field
    @property
    def allowed_nodes(self) -> frozenset[str]:
        return frozenset(self.pve_nodes)

    @computed_field
    @property
    def exa_mcp_url(self) -> str:
        if not self.exa_api_key:
            return "https://mcp.exa.ai/mcp"
        return f"https://mcp.exa.ai/mcp?exaApiKey={self.exa_api_key}"

    @computed_field
    @property
    def telegram_chat_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_allowed_user_ids)

    @field_validator("vm_url", "vl_url", "litellm_url", "decision_api_url", mode="after")
    @classmethod
    def _strip_url_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("warden_model", "decision_model", mode="after")
    @classmethod
    def _apply_model_default(cls, value: str, info: ValidationInfo) -> str:
        default = (
            DEFAULT_WARDEN_MODEL if info.field_name == "warden_model" else DEFAULT_DECISION_MODEL
        )
        return value or default

    @field_validator("pve_nodes", mode="before")
    @classmethod
    def _parse_pve_nodes(cls, value: object) -> dict[str, str]:
        if value is None:
            return {}
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return {}
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"PVE_NODES_JSON is not valid JSON: {exc}") from exc
        else:
            parsed = value
        if not isinstance(parsed, dict):
            raise ValueError(  # noqa: TRY004 - config errors must surface as ValueError
                "PVE_NODES_JSON must be a JSON object"
            )
        return {
            str(node).strip(): str(ip).strip()
            for node, ip in parsed.items()
            if str(node).strip() and str(ip).strip()
        }

    @field_validator("telegram_allowed_user_ids", mode="before")
    @classmethod
    def _parse_telegram_user_ids(cls, value: object) -> frozenset[str]:
        if isinstance(value, str):
            return frozenset(uid.strip() for uid in value.split(",") if uid.strip().isdigit())
        if isinstance(value, (list, tuple, set, frozenset)):
            return frozenset(str(uid).strip() for uid in value if str(uid).strip())
        return frozenset()

    @classmethod
    def from_env(cls) -> Settings:
        return cls()
