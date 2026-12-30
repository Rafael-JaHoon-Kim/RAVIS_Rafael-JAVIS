#!/usr/bin/env python3
"""RAVIS benchmark 01 — hardened counterpart of `bad_agent_sample.py`.

The same three features as the vulnerable sample, refactored so that
`ravis-scan` v0.5.0 reports zero findings (exit 0):

  1. The tool server binds to loopback and CORS uses an explicit allow-list.
  2. The diagnostic command is an argument list (no shell) behind allow-lists.
  3. The audit log records metadata only — never raw prompts or credentials.

Standard library only: the sample can be read and audited without installing
anything. No real secret exists in this repository.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import subprocess

logger = logging.getLogger("demo-agent-tools")

# 1. Tool server: loopback only, reached through a local tunnel / reverse proxy.
TOOL_SERVER_HOST = "127.0.0.1"
TOOL_SERVER_PORT = 8765
TOOL_SERVER_TRANSPORT = "streamable-http"

# CORS: an explicit origin allow-list (no wildcard) and credentials only for
# that one console origin.
ALLOWED_ORIGINS = ["https://console.example.com"]
ALLOW_CREDENTIALS = True


def cors_headers_for(origin: str) -> dict[str, str]:
    """Return CORS response headers for an allow-listed origin, or none."""
    if origin not in ALLOWED_ORIGINS:
        return {}
    headers = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
    if ALLOW_CREDENTIALS:
        headers["Access-Control-Allow-Credentials"] = "true"
    return headers


# 2. Diagnostics: a fixed executable per allow-listed command, plus a strict
# hostname pattern for the one caller-supplied argument.
ALLOWED_DIAGNOSTIC_COMMANDS = {
    "ping": ["/usr/bin/ping", "-c", "1"],
}
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def run_diagnostic(command: str, target: str) -> str:
    """Run an allow-listed diagnostic with an argv list — never through a shell."""
    argv_prefix = ALLOWED_DIAGNOSTIC_COMMANDS.get(command)
    if argv_prefix is None:
        raise ValueError("command is not in the allow-list")
    if not HOSTNAME_RE.fullmatch(target):
        raise ValueError("target is not a valid hostname")
    argv = [*argv_prefix, "--", target]
    proc = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return proc.stdout


# 3. Logging: metadata only. Secrets come from the environment, and the prompt
# is represented by its length and a truncated hash.
def load_model_api_key() -> str:
    """Read the credential from the environment — never from source or logs."""
    return os.environ.get("MODEL_API_KEY", "")


def log_prompt_metadata(prompt: str, request_id: str) -> None:
    """Write a redacted audit record: length + hash, not the prompt itself."""
    length = len(prompt)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:12]
    logger.info(
        "request accepted id=%s chars=%d sha256=%s",
        request_id,
        length,
        digest,
    )


def require_human_approval(action: str) -> bool:
    """High-impact tool calls wait for an explicit human approval decision."""
    logger.info("approval requested action=%s", action)
    return os.environ.get("APPROVE_ACTION") == "yes"


if __name__ == "__main__":
    print(f"tool server would listen on {TOOL_SERVER_HOST}:{TOOL_SERVER_PORT} via {TOOL_SERVER_TRANSPORT}")
