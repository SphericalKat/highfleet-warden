# highfleet-warden

Automated alert triage, deterministic self-healing, and an interactive Telegram SRE assistant for Proxmox VE clusters.

## Architecture

`highfleet-warden` combines three components behind a single FastAPI service:

1. **Read-only alert investigator** (`agents/investigator.py`): runs PydanticAI with Pydantic Monty Code Mode (`AsyncMonty`) to inspect Proxmox nodes, VictoriaMetrics, and VictoriaLogs in a single sandboxed script when Alertmanager sends a firing webhook.
2. **Deterministic auto-remediation** (`decisions.py`, `remediation.py`): passes the investigation report to the Vercel AI Gateway Decisions API (`/v1/decisions`) for calibrated safety and action probabilities, then executes only allowlisted non-destructive actions subject to per-target cooldowns and an hourly cap.
3. **Interactive Telegram operator** (`agents/operator.py`, `telegram.py`): listens via `getUpdates` for commands from allowlisted Telegram user IDs, exposing read-only cluster/file/search/web tools alongside approval-gated `run_bash`, `write_file`, and `edit_file` tools with inline Approve/Deny buttons.

## Module layout

- `src/highfleet_warden/app.py`: thin FastAPI entrypoint (`/health`, `/metrics`, `/webhook`) wiring the two subsystems.
- `src/highfleet_warden/cli.py`: Uvicorn CLI entrypoint.
- `src/highfleet_warden/config.py`: environment-driven `Settings` and safety allowlists.
- `src/highfleet_warden/telemetry.py`: structured JSON logging, OpenTelemetry setup, and Prometheus metrics.
- `src/highfleet_warden/infra/`: shared adapters (`proxmox.py`, `ssh.py`, `observability.py`, `web.py`, `sandbox.py`).
- `src/highfleet_warden/telegram_bot.py`: `python-telegram-bot` runtime for alert delivery, interactive chat, and inline approvals.
- `src/highfleet_warden/triage/`: alert triage subsystem (`AlertTriager`, alert models and label parsing, investigation agent, Decisions API client, rate-limited auto-remediation, and alert HTML formatting).
- `src/highfleet_warden/operator/`: transport-agnostic SRE operator (`Operator` and its Monty sandbox tools).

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
