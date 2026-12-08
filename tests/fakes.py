"""Shared test doubles: an in-memory remote shell and a settings builder."""

from __future__ import annotations

from dataclasses import dataclass

from highfleet_warden.config import Settings
from highfleet_warden.infra.proxmox import RemoteResult


@dataclass(frozen=True)
class FakeCall:
    """One command recorded by FakeShell."""

    node: str
    command: str
    stdin: bytes | None


class FakeShell:
    """In-memory RemoteShell: records calls, replies by first matching substring."""

    def __init__(self) -> None:
        self.calls: list[FakeCall] = []
        self._replies: list[tuple[str, RemoteResult]] = []

    def reply(self, contains: str, result: RemoteResult) -> None:
        self._replies.append((contains, result))

    async def run(
        self,
        node: str,
        command: str,
        *,
        timeout_seconds: float,
        stdin: bytes | None = None,
    ) -> RemoteResult:
        self.calls.append(FakeCall(node=node, command=command, stdin=stdin))
        for contains, result in self._replies:
            if contains in command:
                return result
        return RemoteResult(0, "", "")


def make_settings(**overrides: object) -> Settings:
    """Build a deterministic Settings snapshot for tests."""
    values: dict[str, object] = {
        "vm_url": "http://127.0.0.1:8428",
        "vl_url": "http://127.0.0.1:9428",
        "litellm_url": "http://127.0.0.1:4000/v1",
        "litellm_api_key": "test-key",
        "warden_model": "test-model",
        "decision_api_url": "https://ai-gateway.vercel.sh/v1",
        "ai_gateway_api_key": "",
        "decision_model": "microsoft/decision-1.1",
        "decision_safe_threshold": 0.70,
        "decision_action_threshold": 0.75,
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "telegram_allowed_user_ids": frozenset({"12345"}),
        "ssh_key_path": "/tmp/id_ed25519",
        "ssh_known_hosts": "/tmp/known_hosts",
        "pve_nodes": {"node1": "192.0.2.10", "node2": "192.0.2.11"},
        "caddy_node": "node1",
        "caddy_vmid": "105",
        "exa_api_key": "",
    }
    values.update(overrides)
    return Settings.model_validate(values)
