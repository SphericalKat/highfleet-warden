"""Behavioral tests for the web research adapters."""

from __future__ import annotations

import json

import httpx

from highfleet_warden.infra.web import fetch_url, search_web


async def test_search_web_joins_result_text_from_an_sse_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["params"]["arguments"]["query"] == "proxmox backup"
        body = (
            'data: {"result": {"content": ['
            '{"type": "text", "text": "first hit"}, '
            '{"type": "text", "text": "second hit"}]}}\n\n'
        )
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, text=body
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text = await search_web(client, "https://exa.test/mcp", "proxmox backup")

    assert text == "first hit\n\nsecond hit"


async def test_fetch_url_strips_scripts_and_tags_from_html() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = "<html><body><script>steal()</script><h1>Hello</h1><p>world</p></body></html>"
        return httpx.Response(200, headers={"content-type": "text/html"}, text=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        text = await fetch_url(client, "https://example.test/page")

    assert text == "Hello world"
