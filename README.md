# highfleet-warden

Automated alert triage, deterministic self-healing, and an interactive Telegram SRE assistant for Proxmox VE clusters.

## Architecture

`highfleet-warden` combines three components behind a single FastAPI service:

1. **Read-only alert investigator** (`agents/investigator.py`): runs PydanticAI with Pydantic Monty Code Mode (`AsyncMonty`) to inspect Proxmox nodes, VictoriaMetrics, and VictoriaLogs in a single sandboxed script when Alertmanager sends a firing webhook.
2. **Deterministic auto-remediation** (`decisions.py`, `remediation.py`): passes the investigation report to the Vercel AI Gateway Decisions API (`/v1/decisions`) for calibrated safety and action probabilities, then executes only allowlisted non-destructive actions subject to per-target cooldowns and an hourly cap.
3. **Interactive Telegram operator** (`agents/operator.py`, `telegram.py`): listens via `getUpdates` for commands from allowlisted Telegram user IDs, exposing read-only cluster/file/search/web tools alongside approval-gated `run_bash`, `write_file`, and `edit_file` tools with inline Approve/Deny buttons.

## Module layout

- `src/highfleet_warden/config.py`: environment-driven `Settings` and safety allowlists.
- `src/highfleet_warden/ssh.py`: async SSH runner for Proxmox hosts and `pct exec` LXC targets.
- `src/highfleet_warden/observability.py`: VictoriaMetrics, VictoriaLogs, and Proxmox node/guest inspection.
- `src/highfleet_warden/web.py`: public Exa MCP web search (`https://mcp.exa.ai/mcp`) and URL fetching.
- `src/highfleet_warden/sandbox.py`: Pydantic Monty `AsyncMonty` execution wrapper.
- `src/highfleet_warden/decisions.py`: Vercel AI Gateway Decisions API client.
- `src/highfleet_warden/remediation.py`: rate limiter and allowlisted non-destructive action executor.
- `src/highfleet_warden/telegram.py`: Telegram Bot API client, inline approval workflow, and polling loop.
- `src/highfleet_warden/agents/`: PydanticAI investigator and interactive operator agents.
- `src/highfleet_warden/app.py`: FastAPI app factory (`/health`, `/metrics`, `/webhook`).

## Configuration

Copy `.env.example` and configure your environment variables:

```bash
cp .env.example .env
```

Key variables:
- `PVE_NODES_JSON`: JSON map of Proxmox node names to IPs (for example `{"pve1":"192.0.2.10"}`).
- `SSH_KEY_PATH`: path to the SSH private key authorized on your Proxmox nodes.
- `VM_URL` / `VL_URL`: VictoriaMetrics and VictoriaLogs endpoints.
- `LITELLM_URL` / `LITELLM_API_KEY` / `WARDEN_MODEL`: OpenAI-compatible LLM endpoint and model.
- `AI_GATEWAY_API_KEY` / `DECISION_MODEL`: Vercel AI Gateway key and decision model (for example `microsoft/decision-1.1`).
- `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` / `TELEGRAM_ALLOWED_USER_IDS`: Telegram bot credentials and comma-separated allowlisted user IDs.

## Running locally

```bash
uv pip install -e ".[dev]"
uvicorn highfleet_warden.app:app --host 0.0.0.0 --port 8085
```

Run tests:

```bash
pytest
```
