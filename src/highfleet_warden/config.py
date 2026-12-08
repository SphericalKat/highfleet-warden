"""Environment-driven runtime configuration for highfleet-warden."""

from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("highfleet-warden")

BLOCKED_SYSTEMD_UNITS: frozenset[str] = frozenset(
    {
        "ssh",
        "sshd",
        "networking",
        "ifupdown2",
        "corosync",
        "pve-cluster",
        "systemd-journald",
    }
)

ALLOWED_ACTIONS: tuple[str, ...] = (
    "restart_systemd_unit",
    "restart_lxc_service",
    "restart_lxc_docker_container",
    "start_guest",
    "restart_guest",
    "reload_caddy",
    "clear_journal_vacuum",
)


@dataclass(frozen=True)
class Settings:
    """Immutable configuration snapshot loaded from environment variables."""

    vm_url: str
    vl_url: str
    litellm_url: str
    litellm_api_key: str
    warden_model: str
    decision_api_url: str
    ai_gateway_api_key: str
    decision_model: str
    decision_safe_threshold: float
    decision_action_threshold: float
    telegram_bot_token: str
    telegram_chat_id: str
    telegram_allowed_user_ids: frozenset[str]
    ssh_key_path: str
    ssh_known_hosts: str
    pve_nodes: dict[str, str]
    caddy_node: str
    caddy_vmid: str
    exa_api_key: str
    cooldown_seconds: int = 600
    max_actions_per_hour: int = 6
    approval_timeout_seconds: float = 300.0
    alert_dedup_seconds: int = 14400
    request_limit: int = 50
    ip_to_node: dict[str, str] = field(init=False)
    allowed_nodes: frozenset[str] = field(init=False)
    exa_mcp_url: str = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip_to_node", {ip: node for node, ip in self.pve_nodes.items()})
        object.__setattr__(self, "allowed_nodes", frozenset(self.pve_nodes.keys()))
        exa_url = (
            f"https://mcp.exa.ai/mcp?exaApiKey={self.exa_api_key}"
            if self.exa_api_key
            else "https://mcp.exa.ai/mcp"
        )
        object.__setattr__(self, "exa_mcp_url", exa_url)

    @property
    def telegram_chat_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_allowed_user_ids)

    @classmethod
    def from_env(cls) -> Settings:
        raw_nodes = os.getenv("PVE_NODES_JSON", "").strip()
        pve_nodes: dict[str, str] = {}
        if raw_nodes:
            try:
                parsed = json.loads(raw_nodes)
                if isinstance(parsed, dict):
                    pve_nodes = {
                        str(k).strip(): str(v).strip()
                        for k, v in parsed.items()
                        if str(k).strip() and str(v).strip()
                    }
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                logger.warning("Failed to parse PVE_NODES_JSON: %s", exc)

        raw_user_ids = os.getenv("TELEGRAM_ALLOWED_USER_IDS", "")
        allowed_user_ids = frozenset(
            uid.strip() for uid in raw_user_ids.split(",") if uid.strip().isdigit()
        )
        default_known_hosts = str(Path(tempfile.gettempdir()) / "warden_known_hosts")

        return cls(
            vm_url=os.getenv("VM_URL", "http://127.0.0.1:8428").rstrip("/"),
            vl_url=os.getenv("VL_URL", "http://127.0.0.1:9428").rstrip("/"),
            litellm_url=os.getenv("LITELLM_URL", "http://127.0.0.1:4000/v1").rstrip("/"),
            litellm_api_key=os.getenv("LITELLM_API_KEY", "").strip(),
            warden_model=os.getenv("WARDEN_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
            decision_api_url=os.getenv("DECISION_API_URL", "https://ai-gateway.vercel.sh/v1").rstrip("/"),
            ai_gateway_api_key=os.getenv("AI_GATEWAY_API_KEY", "").strip(),
            decision_model=os.getenv("DECISION_MODEL", "microsoft/decision-1.1").strip() or "microsoft/decision-1.1",
            decision_safe_threshold=float(os.getenv("DECISION_SAFE_THRESHOLD", "0.70")),
            decision_action_threshold=float(os.getenv("DECISION_ACTION_THRESHOLD", "0.75")),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
            telegram_allowed_user_ids=allowed_user_ids,
            ssh_key_path=os.getenv("SSH_KEY_PATH", "/root/.ssh/id_ed25519"),
            ssh_known_hosts=os.getenv("SSH_KNOWN_HOSTS", default_known_hosts),
            pve_nodes=pve_nodes,
            caddy_node=os.getenv("CADDY_NODE", "").strip(),
            caddy_vmid=os.getenv("CADDY_VMID", "").strip(),
            exa_api_key=os.getenv("EXA_API_KEY", "").strip(),
            cooldown_seconds=int(os.getenv("COOLDOWN_SECONDS", "600")),
            max_actions_per_hour=int(os.getenv("MAX_ACTIONS_PER_HOUR", "6")),
            approval_timeout_seconds=float(os.getenv("APPROVAL_TIMEOUT_SECONDS", "300")),
            alert_dedup_seconds=int(os.getenv("ALERT_DEDUP_SECONDS", "14400")),
            request_limit=int(os.getenv("AGENT_REQUEST_LIMIT", "50")),
        )
