"""CLI entrypoint for running highfleet-warden with Uvicorn."""

from __future__ import annotations

import os

import uvicorn


def main() -> None:
    host = os.getenv("WARDEN_HOST", "127.0.0.1")
    port = int(os.getenv("WARDEN_PORT", "8085"))
    uvicorn.run("highfleet_warden.app:app", host=host, port=port)


if __name__ == "__main__":
    main()
