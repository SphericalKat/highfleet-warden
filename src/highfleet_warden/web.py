"""Public web search (Exa MCP endpoint) and HTTP URL text fetching."""

from __future__ import annotations

import html
import json
import re
from typing import Any

import httpx

from highfleet_warden.config import Settings


class WebClient:
    """Provides read-only web search and URL content retrieval."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def fetch_url(self, url: str, max_chars: int = 8000) -> str:
        target = str(url).strip()
        if not target.startswith(("http://", "https://")):
            return "error: url must start with http:// or https://"
        limit = max(500, min(int(max_chars), 12000))
        try:
            async with httpx.AsyncClient(
                timeout=12.0,
                follow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (compatible; highfleet-warden/0.1)"},
            ) as client:
                resp = await client.get(target)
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
        except Exception as exc:
            return f"(fetch_url failed: {exc})"

    async def search_web(self, query: str, max_results: int = 5) -> str:
        q = str(query).strip()
        if not q:
            return "error: empty search query"
        limit = max(1, min(int(max_results), 8))
        try:
            async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
                resp = await client.post(
                    self._settings.exa_mcp_url,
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
                            "arguments": {"query": q, "numResults": limit},
                        },
                    },
                )
                resp.raise_for_status()
                body = resp.text

            payloads: list[dict[str, Any]] = []
            ctype = resp.headers.get("content-type", "").lower()
            if "text/event-stream" in ctype or body.lstrip().startswith("event:"):
                for line in body.splitlines():
                    if line.startswith("data: "):
                        try:
                            payloads.append(json.loads(line[6:]))
                        except json.JSONDecodeError:
                            pass
            else:
                try:
                    payloads.append(resp.json())
                except json.JSONDecodeError:
                    pass

            texts: list[str] = []
            for payload in payloads:
                for item in payload.get("result", {}).get("content", []):
                    if isinstance(item, dict) and item.get("type") == "text" and item.get("text"):
                        texts.append(str(item["text"]))
            return ("\n\n".join(texts).strip() or "(no search results)")[:6000]
        except Exception as exc:
            return f"(search_web failed: {exc})"
