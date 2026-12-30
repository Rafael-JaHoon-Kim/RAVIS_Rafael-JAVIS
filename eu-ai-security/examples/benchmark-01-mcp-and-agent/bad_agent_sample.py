#!/usr/bin/env python3
"""RAVIS benchmark 01 — intentionally vulnerable agent sample.

WARNING: teaching fixture only. Every weakness below is deliberate; do not
copy this file into a real system. The hardened version of the same three
features is `good_agent_sample.py`.

What `ravis-scan` v0.5.0 flags here:

  * RAVIS-MCP-017 (P1)  — MCP tool server bound to every interface and a
                          wildcard CORS origin combined with credentials
  * RAVIS-AGT-018 (P0)  — dynamic shell helper (shell=True with an f-string)
  * RAVIS-EXE-004 (P0)  — the same shell call (broader shell-execution rule)
  * RAVIS-PII-019 (P0)  — raw prompt and credential written straight to logs

The API key below is a clearly fake `DUMMY_...` placeholder: no real secret
exists in this repository.
"""

from __future__ import annotations

import logging
import subprocess

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from mcp.server.fastmcp import FastMCP

logger = logging.getLogger("demo-agent-tools")

# A glaringly fake value so the sample never contains a real credential.
DEMO_API_KEY = "DUMMY-not-a-real-key-0000"

mcp = FastMCP("demo-agent-tools")
app = FastAPI()


def build_app() -> FastAPI:
    """Attach browser CORS to the tool server.

    Vulnerable (RAVIS-MCP-017): every origin is allowed *and* credentials are
    enabled in the same call, so any website can call the tool server with the
    signed-in user's cookies.
    """
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app


def run_diagnostic(target: str) -> str:
    """Run a network diagnostic on behalf of the agent.

    Vulnerable (RAVIS-AGT-018 + RAVIS-EXE-004): the caller-supplied value is
    interpolated into a shell string that is executed with shell=True, so
    `; rm -rf ...` or `$(...)` in `target` becomes a command.
    """
    result = subprocess.run(
        f"ping -c 1 {target}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def handle_prompt(prompt: str) -> None:
    """Record the incoming request.

    Vulnerable (RAVIS-PII-019): the full prompt and the API key are written to
    the log, where they outlive the request and leak to log collectors.
    """
    logger.info(f"user prompt: {prompt}")
    logger.debug("calling model with api_key=%s", DEMO_API_KEY)


if __name__ == "__main__":
    build_app()
    # Vulnerable (RAVIS-MCP-017): the tool server listens on 0.0.0.0, i.e. on
    # every network interface, instead of loopback.
    mcp.run(transport="streamable-http", host="0.0.0.0", port=8765)
