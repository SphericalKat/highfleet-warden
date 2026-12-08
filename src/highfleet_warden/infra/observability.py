"""Read-only VictoriaMetrics and VictoriaLogs query adapters."""

from __future__ import annotations

import httpx
from pydantic import BaseModel, ConfigDict, Field


async def query_logs(
    client: httpx.AsyncClient,
    vl_url: str,
    logsql: str,
    limit: int = 20,
) -> str:
    try:
        resp = await client.post(
            f"{vl_url}/select/logsql/query",
            data={"query": logsql, "limit": str(min(max(int(limit), 1), 50))},
        )
        resp.raise_for_status()
        lines: list[str] = []
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = _LogEntry.model_validate_json(line)
            except ValueError:
                lines.append(line)
                continue
            unit = entry.unit or entry.job
            lines.append(f"{entry.time} [{unit}] {entry.message or line}")
        return "\n".join(lines[-limit:]) if lines else "(no matching logs)"
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaLogs query failed: {exc})"


async def query_metrics(
    client: httpx.AsyncClient,
    vm_url: str,
    promql: str,
) -> str:
    try:
        resp = await client.get(
            f"{vm_url}/api/v1/query",
            params={"query": promql},
        )
        resp.raise_for_status()
        series = _MetricsResponse.model_validate(resp.json()).data.result
        if not series:
            return "(no series returned)"
        return "\n".join(f"{item.metric} = {item.value[1]}" for item in series[:15])
    except (httpx.HTTPError, ValueError) as exc:
        return f"(VictoriaMetrics query failed: {exc})"


class _LogEntry(BaseModel):
    """One JSON line from a VictoriaLogs query response."""

    model_config = ConfigDict(extra="ignore", validate_by_name=True)

    time: str = Field(default="", validation_alias="_time")
    message: str = Field(default="", validation_alias="_msg")
    unit: str = ""
    job: str = ""


class _MetricSeries(BaseModel):
    """One time series from a VictoriaMetrics instant query response."""

    metric: dict[str, str] = Field(default_factory=dict)
    value: tuple[float, str]


class _MetricsData(BaseModel):
    """The `data` object of a VictoriaMetrics query response."""

    result: list[_MetricSeries] = Field(default_factory=list)


class _MetricsResponse(BaseModel):
    """A VictoriaMetrics instant query response."""

    data: _MetricsData = Field(default_factory=_MetricsData)
