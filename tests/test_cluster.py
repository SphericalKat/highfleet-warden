"""Interface tests for the guarded Proxmox cluster module."""

from __future__ import annotations

import pytest

from highfleet_warden.infra.proxmox import ProxmoxCluster, RemoteResult
from tests.fakes import FakeShell, make_settings


async def test_unknown_node_is_blocked_without_a_remote_call() -> None:
    shell = FakeShell()
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await cluster.restart_systemd_unit("node9", "caddy")

    assert outcome.status == "blocked"
    assert "invalid node 'node9'" in outcome.reason
    assert shell.calls == []


async def test_protected_unit_is_blocked_for_both_name_forms() -> None:
    shell = FakeShell()
    cluster = ProxmoxCluster(make_settings(), shell)

    for unit in ("sshd", "sshd.service"):
        outcome = await cluster.restart_systemd_unit("node1", unit)
        assert outcome.status == "blocked"
        assert "protected" in outcome.reason

    assert shell.calls == []


async def test_restart_systemd_unit_targets_the_node_and_maps_failures() -> None:
    shell = FakeShell()
    shell.reply("systemctl restart caddy", RemoteResult(0, "", ""))
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await cluster.restart_systemd_unit("node2", "caddy")

    assert outcome.status == "executed"
    assert shell.calls[0].node == "node2"
    assert "systemctl restart caddy" in shell.calls[0].command

    failing_shell = FakeShell()
    failing_shell.reply("systemctl restart caddy", RemoteResult(1, "", "access denied"))
    failing_cluster = ProxmoxCluster(make_settings(), failing_shell)

    failed = await failing_cluster.restart_systemd_unit("node2", "caddy")

    assert failed.status == "failed"
    assert failed.returncode == 1
    assert failed.stderr == "access denied"


async def test_start_onboot_guest_requires_onboot_and_a_stopped_guest() -> None:
    no_onboot = FakeShell()
    no_onboot.reply("pct config 105", RemoteResult(0, "hostname: caddy\n", ""))
    outcome = await ProxmoxCluster(make_settings(), no_onboot).start_onboot_guest("node1", "105")
    assert outcome.status == "blocked"
    assert "onboot" in outcome.reason

    running = FakeShell()
    running.reply("pct config 105", RemoteResult(0, "onboot: 1\n", ""))
    running.reply("pct status 105", RemoteResult(0, "status: running\n", ""))
    outcome = await ProxmoxCluster(make_settings(), running).start_onboot_guest("node1", "105")
    assert outcome.status == "blocked"
    assert "not stopped" in outcome.reason

    stopped = FakeShell()
    stopped.reply("pct config 105", RemoteResult(0, "onboot: 1\n", ""))
    stopped.reply("pct status 105", RemoteResult(0, "status: stopped\n", ""))
    stopped.reply("pct start 105", RemoteResult(0, "", ""))
    outcome = await ProxmoxCluster(make_settings(), stopped).start_onboot_guest("node1", "105")
    assert outcome.status == "executed"
    assert "pct start 105" in stopped.calls[-1].command


async def test_reload_caddy_is_blocked_when_unconfigured() -> None:
    shell = FakeShell()
    cluster = ProxmoxCluster(make_settings(caddy_node="", caddy_vmid=""), shell)

    outcome = await cluster.reload_caddy()

    assert outcome.status == "blocked"
    assert "CADDY_NODE" in outcome.reason
    assert shell.calls == []


async def test_write_file_streams_content_and_blocks_a_bad_vmid() -> None:
    shell = FakeShell()
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await cluster.write_file("node1", "/etc/caddy/Caddyfile", "hello\n", vmid="105")

    assert outcome.status == "executed"
    call = shell.calls[0]
    assert call.node == "node1"
    assert call.stdin == b"hello\n"
    assert "mktemp" in call.command
    assert "mv -f" in call.command
    assert "pct exec 105" in call.command

    blocked = await cluster.write_file("node1", "/etc/caddy/Caddyfile", "x", vmid="abc")

    assert blocked.status == "blocked"
    assert "invalid vmid 'abc'" in blocked.reason
    assert len(shell.calls) == 1


@pytest.mark.parametrize(
    "call",
    [
        lambda cluster, vmid: cluster.restart_lxc_service("node1", vmid, "caddy"),
        lambda cluster, vmid: cluster.restart_lxc_docker_container("node1", vmid, "caddy"),
        lambda cluster, vmid: cluster.power_guest("node1", vmid, "start"),
        lambda cluster, vmid: cluster.start_onboot_guest("node1", vmid),
    ],
    ids=["restart_lxc_service", "restart_lxc_docker", "power_guest", "start_onboot_guest"],
)
@pytest.mark.parametrize("vmid", ["", "abc"])
async def test_guest_actions_block_a_missing_or_non_numeric_vmid(call, vmid) -> None:
    shell = FakeShell()
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await call(cluster, vmid)

    assert outcome.status == "blocked"
    assert outcome.reason == f"invalid vmid '{vmid}'"
    assert shell.calls == []


async def test_read_text_returns_raw_unstripped_content() -> None:
    shell = FakeShell()
    shell.reply("cat /etc/caddy/Caddyfile", RemoteResult(0, "  leading\nvalue\n", ""))
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await cluster.read_text("node1", "/etc/caddy/Caddyfile")

    assert outcome.status == "executed"
    assert outcome.stdout == "  leading\nvalue\n"


async def test_run_shell_inside_an_lxc_wraps_in_pct_exec() -> None:
    shell = FakeShell()
    shell.reply("df -h", RemoteResult(0, "up\n", ""))
    cluster = ProxmoxCluster(make_settings(), shell)

    outcome = await cluster.run_shell("node1", "df -h", vmid="105")

    assert outcome.status == "executed"
    assert outcome.stdout == "up"
    command = shell.calls[0].command
    assert "pct exec 105 -- sh -c" in command
    assert "bash -lc" in command
