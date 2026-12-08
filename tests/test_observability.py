"""Behavioral tests for the read-only VictoriaLogs and VictoriaMetrics adapters."""

from __future__ import annotations

import httpx

from highfleet_warden.infra.observability import query_logs, query_metrics


async def test_query_logs_formats_json_lines() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/select/logsql/query"
        return httpx.Response(
            200,
            text=(
                '{"_time":"10:00","_msg":"restarting","unit":"caddy"}\n'
                '{"_time":"10:01","_msg":"recovered","job":"node_exporter"}\n'
            ),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text = await query_logs(client, "http://vl", "job:x")

    assert text.splitlines() == ["10:00 [caddy] restarting", "10:01 [node_exporter] recovered"]


async def test_query_logs_reports_http_error_as_text() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text = await query_logs(client, "http://vl", "job:x")

    assert text.startswith("(VictoriaLogs query failed:")
    assert "500" in text


async def test_query_metrics_formats_series() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["query"] == "up"
        return httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {"metric": {"instance": "node1"}, "value": [1700000000, "1"]},
                        {"metric": {"node": "node2"}, "value": [1700000000, "0"]},
                    ]
                }
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text = await query_metrics(client, "http://vm", "up")

    assert text.splitlines() == ["{'instance': 'node1'} = 1", "{'node': 'node2'} = 0"]
