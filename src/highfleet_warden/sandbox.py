"""Pydantic Monty Rust Python sandbox runner for Code Mode tool execution."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pydantic_monty


async def run_monty_script(
    code: str,
    external_lookup: dict[str, Callable[..., Any]],
    inputs: dict[str, Any] | None = None,
    max_output_chars: int = 6000,
) -> str:
    """Execute a Python snippet inside Pydantic Monty with async external functions."""
    try:
        printed = pydantic_monty.CollectString()
        async with pydantic_monty.AsyncMonty() as pool:
            async with pool.checkout() as session:
                kwargs: dict[str, Any] = {
                    "external_lookup": external_lookup,
                    "print_callback": printed,
                }
                if inputs is not None:
                    kwargs["inputs"] = inputs
                result = await session.feed_run(code, **kwargs)
        parts: list[str] = []
        if printed.output:
            parts.append(printed.output.strip())
        if result is not None:
            parts.append(
                json.dumps(result, default=str) if isinstance(result, (dict, list)) else str(result)
            )
        return ("\n".join(parts) or "(script returned None)")[:max_output_chars]
    except Exception as exc:
        return f"(Monty code execution error: {exc})"
