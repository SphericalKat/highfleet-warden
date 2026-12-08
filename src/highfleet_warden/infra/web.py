"""Read-only web research adapters: Exa MCP search and HTML page fetch."""

from __future__ import annotations

import contextlib
import html
import json
import re

import httpx
from pydantic import BaseModel, Field


async def search_web(
    client: httpx.AsyncClient,
    exa_mcp_url: str,
    query: str,
    max_results: int = 5,
) -> str:
    """Search the web through the Exa MCP server and return concatenated result text."""
    q = str(query).strip()
    if not q:
        return "error: empty search query"
    limit = max(1, min(int(max_results), 8))
    try:
        resp = await _post_exa_search(client, exa_mcp_url, q, limit)

        body = resp.text
        ctype = resp.headers.get("content-type", "").lower()
        payloads: list[object] = []
        if "text/event-stream" in ctype or body.lstrip().startswith("event:"):
            for line in body.splitlines():
                if line.startswith("data: "):
                    with contextlib.suppress(json.JSONDecodeError):
                        payloads.append(json.loads(line[6:]))
        else:
            with contextlib.suppress(json.JSONDecodeError):
                payloads.append(json.loads(body))

        texts: list[str] = []
        for payload in payloads:
            with contextlib.suppress(ValueError):
                envelope = _ExaEnvelope.model_validate(payload)
                if envelope.result is None:
                    continue
                texts.extend(
                    item.text
                    for item in envelope.result.content
                    if item.type == "text" and item.text
                )
        return ("\n\n".join(texts).strip() or "(no search results)")[:6000]
    except (httpx.HTTPError, ValueError) as exc:
        return f"(search_web failed: {exc})"


async def fetch_url(client: httpx.AsyncClient, url: str, max_chars: int = 8000) -> str:
    """Fetch one HTML or text page and return its readable text."""
    target = str(url).strip()
    if not target.startswith(("http://", "https://")):
        return "error: url must start with http:// or https://"
    limit = max(500, min(int(max_chars), 12000))
    try:
        resp = await client.get(
            target,
            follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; highfleet-warden/0.1)"},
            timeout=12.0,
        )
        return _page_text(resp, limit)
    except (httpx.HTTPError, ValueError) as exc:
        return f"(fetch_url failed: {exc})"


async def _post_exa_search(
    client: httpx.AsyncClient, exa_mcp_url: str, query: str, limit: int
) -> httpx.Response:
    resp = await client.post(
        exa_mcp_url,
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "web_search_exa",
                "arguments": {"query": query, "numResults": limit},
            },
        },
        timeout=20.0,
    )
    resp.raise_for_status()
    return resp


def _page_text(resp: httpx.Response, limit: int) -> str:
    resp.raise_for_status()
    ctype = resp.headers.get("content-type", "").lower()
    text = resp.text
    if "html" in ctype:
        text = re.sub(r"(?is)<(script|style|noscript).*?>.*?</\1>", " ", text)
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        text = html.unescape(text)
        text = text.replace("\r", "\n")
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()[:limit] or "(empty response)"


class _ExaContentItem(BaseModel):
    """One content block in an Exa MCP tool result."""

    type: str = ""
    text: str = ""


class _ExaResult(BaseModel):
    """Result object returned by the Exa MCP `web_search_exa` tool."""

    content: list[_ExaContentItem] = Field(default_factory=list)


class _ExaEnvelope(BaseModel):
    """JSON-RPC payload carrying an Exa MCP tool result."""

    result: _ExaResult | None = None
