#!/usr/bin/env python3
"""RAVIS Scan v0.6 — zero-dependency heuristic static scanner.

Maps a small set of static checks on a repository to the RAVIS
EU AI Act & Agentic AI Security Checklist (checklist-v0.1.md, 52 items).

Usage:
    python3 ravis_scan.py <target_dir> [--format text|json|markdown|sarif|article-summary]
                          [--output FILE] [--fail-on p0|p1|none]
                          [--show-ignored] [--show-baseline]
                          [--baseline FILE] [--save-baseline FILE]
                          [--article-summary] [--list-rules]

Suppression: add path globs or `rule:RAVIS-...` lines to `.ravisignore` at the scan
root, or put an inline comment such as `# ravis-ignore: RAVIS-EXE-004` on the flagged
line (or on a comment-only line just above it).

Baseline: `--save-baseline FILE` records deterministic finding fingerprints
(rule ID + normalized relative path + line-content hash) so `--baseline FILE` can
suppress already-known findings and CI gates only on new ones.

This is a heuristic static check, not legal advice and not a security guarantee.
Only the Python 3 standard library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import urlsplit

TOOL_NAME = "ravis-scan"
TOOL_VERSION = "0.6.0"
BASELINE_SCHEMA_VERSION = 1

# SARIF 2.1.0 static properties (v0.3.0).
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SARIF_LEVEL_BY_PRIORITY: dict[str, str] = {"P0": "error", "P1": "warning", "P2": "note"}
SARIF_INFORMATION_URI = "https://github.com/Rafael-JaHoon-Kim/RAVIS_Rafael-JAVIS"
SARIF_CHECKLIST_URI = (
    SARIF_INFORMATION_URI + "/blob/main/eu-ai-security/checklist-v0.1.md"
)

# ---------------------------------------------------------------------------
# Checklist item catalogue (subset mapped by the rules below).
# Titles paraphrased from eu-ai-security/checklist-v0.1.md.
# ---------------------------------------------------------------------------

CHECKLIST_ITEMS: dict[str, dict[str, str]] = {
    "EAS-11": {
        "section": "2. Human Oversight & Kill-Switch",
        "question": "Do high-impact actions require explicit human approval?",
    },
    "EAS-18": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Is agency minimized (deny by default, read-only before write)?",
    },
    "EAS-21": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Do shell, file, and browser tools run in a sandbox with allow-lists?",
    },
    "EAS-22": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Are agent, MCP, and A2A trust boundaries authenticated and pinned?",
    },
    "EAS-23": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Does delegation never amplify privilege?",
    },
    "EAS-25": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Are secrets kept out of prompts, system prompts, repos, and logs?",
    },
    "EAS-26": {
        "section": "3. Tool / Permission Boundaries",
        "question": "Is model output treated as untrusted input downstream?",
    },
    "EAS-28": {
        "section": "4. Prompt Injection & Supply Chain",
        "question": "Do prompts keep instructions and data separate and mark untrusted sources?",
    },
    "EAS-30": {
        "section": "4. Prompt Injection & Supply Chain",
        "question": "Do you maintain an AI bill of materials (AI-BOM)?",
    },
    "EAS-36": {
        "section": "5. Audit Logging & Data Privacy",
        "question": "Is there a tamper-evident action log (who, what, when, which model, which approval)?",
    },
    "EAS-46": {
        "section": "6. Disclosure & Transparency",
        "question": "Do users know they are interacting with an AI system?",
    },
    "EAS-37": {
        "section": "5. Audit Logging & Data Privacy",
        "question": "Are log retention, access, encryption, and clock sync defined?",
    },
    "EAS-47": {
        "section": "6. Disclosure & Transparency",
        "question": "Is synthetic output marked in a machine-readable, detectable way?",
    },
    "EAS-52": {
        "section": "6. Disclosure & Transparency",
        "question": "Do you publish a transparency note, changelog, and vulnerability disclosure route?",
    },
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    priority: str  # P0 | P1 | P2
    checklist_id: str
    refs: tuple[str, ...]
    remediation: str
    kind: str  # "pattern" | "file" | "absence" | "prompt"


RULES: tuple[Rule, ...] = (
    Rule(
        id="RAVIS-SEC-001",
        title="Hardcoded secret or credential",
        priority="P0",
        checklist_id="EAS-25",
        refs=(
            "OWASP LLM08 Hidden Context Exposure",
            "OWASP LLM02 Sensitive Information Disclosure",
            "EU AI Act Art. 15",
            "ISO/IEC 27001 A.5.15",
        ),
        remediation=(
            "Remove the literal value, rotate the exposed credential, and load it at "
            "runtime from a secret manager or environment variable (never from source, "
            "prompts, or logs)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-SEC-002",
        title="Secret-bearing file committed to the repository",
        priority="P0",
        checklist_id="EAS-25",
        refs=(
            "OWASP LLM02 Sensitive Information Disclosure",
            "OWASP ASI03 Identity & Privilege Abuse",
            "ISO/IEC 27001 A.5.15",
        ),
        remediation=(
            "Remove the file from version control (git rm --cached), add it to "
            ".gitignore, rotate every credential it contained, and commit a redacted "
            ".example template instead."
        ),
        kind="file",
    ),
    Rule(
        id="RAVIS-EXE-003",
        title="Dynamic code execution (eval / exec / new Function)",
        priority="P0",
        checklist_id="EAS-26",
        refs=(
            "OWASP LLM10 Improper Output Handling",
            "OWASP ASI05 Unexpected Code Execution",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Do not pass model or user output to dynamic code evaluation. Replace it "
            "with explicit parsing or allow-listed dispatch, and treat all model output "
            "as untrusted input (EAS-26)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-EXE-004",
        title="Shell execution (shell=True / os.system / child_process.exec)",
        priority="P0",
        checklist_id="EAS-21",
        refs=(
            "OWASP ASI05 Unexpected Code Execution",
            "OWASP ASI02 Tool Misuse",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Pass arguments as a list without a shell, validate them against an "
            "allow-list, and run the tool in a sandbox with least privilege (EAS-21)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-AGT-005",
        title="Agent permission-bypass or never-ask approval setting",
        priority="P0",
        checklist_id="EAS-18",
        refs=(
            "OWASP LLM03 Excessive Agency",
            "OWASP ASI02 Tool Misuse",
            "EU AI Act Art. 14, 15",
        ),
        remediation=(
            "Remove the permission-bypass flag. Require explicit approval for "
            "high-impact actions and keep the agent inside a scoped, sandboxed tool "
            "policy (EAS-18, EAS-11)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-AGT-006",
        title="Wildcard or allow-all tool permission scope",
        priority="P1",
        checklist_id="EAS-23",
        refs=(
            "OWASP ASI02 Tool Misuse",
            "OWASP ASI03 Identity & Privilege Abuse",
            "OWASP LLM03 Excessive Agency",
        ),
        remediation=(
            "Replace wildcard tool access with an explicit allow-list, and ensure "
            "sub-agents cannot exceed their parent's permissions (EAS-18, EAS-23)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-HUM-007",
        title="Agent project has no human-approval or kill-switch keyword",
        priority="P0",
        checklist_id="EAS-11",
        refs=(
            "EU AI Act Art. 14(4)(d)",
            "OWASP LLM03 Excessive Agency",
            "OWASP ASI02 Tool Misuse",
        ),
        remediation=(
            "Add an explicit human-approval or confirmation gate before external-effect, "
            "irreversible, or high-impact tool calls, plus a kill-switch path "
            "(EAS-11, EAS-10)."
        ),
        kind="absence",
    ),
    Rule(
        id="RAVIS-PRM-008",
        title="Prompt file lacks untrusted-input guardrail hints",
        priority="P0",
        checklist_id="EAS-28",
        refs=(
            "OWASP LLM01 Prompt Injection",
            "OWASP ASI01 Agent Goal Hijack",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Add untrusted-input boundaries to the prompt: delimit retrieved or external "
            "content, mark it as data, and instruct the model not to follow instructions "
            "found inside it (EAS-28)."
        ),
        kind="prompt",
    ),
    Rule(
        id="RAVIS-LOG-009",
        title="AI project has no audit-logging or tracing signal",
        priority="P0",
        checklist_id="EAS-36",
        refs=(
            "EU AI Act Art. 12, Art. 26(6)",
            "OWASP ASI08 Cascading Failures",
        ),
        remediation=(
            "Add tamper-evident auditing: record UTC timestamp, actor, run/correlation ID, "
            "redacted inputs, tool calls, outputs, model + version, and approvals (EAS-36)."
        ),
        kind="absence",
    ),
    Rule(
        id="RAVIS-DSC-010",
        title="AI project has no AI-interaction disclosure",
        priority="P0",
        checklist_id="EAS-46",
        refs=(
            "EU AI Act Art. 50(1), 50(5)",
        ),
        remediation=(
            "Add a visible AI notice at first interaction (README or AI_DISCLOSURE.md): "
            "that users are interacting with an AI system, the model provider, human "
            "oversight, and a contact point (EAS-46, Art. 50)."
        ),
        kind="absence",
    ),
    Rule(
        id="RAVIS-SUP-011",
        title="AI SDK dependency is not pinned to an exact version",
        priority="P1",
        checklist_id="EAS-30",
        refs=(
            "OWASP LLM04 Supply Chain",
            "OWASP ASI04 Agentic Supply Chain Vulnerabilities",
            "EU AI Act Art. 11 + Annex IV (high-risk)",
        ),
        remediation=(
            "Pin the AI SDK / model dependency to an exact version (== in requirements.txt, "
            "exact semver in package.json) and record it in an AI-BOM (EAS-30)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-GOV-012",
        title="AI project has no SECURITY.md vulnerability disclosure route",
        priority="P2",
        checklist_id="EAS-52",
        refs=(
            "EU AI Act Art. 85, 86",
            "ISO/IEC 29147",
        ),
        remediation=(
            "Add SECURITY.md with a vulnerability disclosure route and keep a public "
            "changelog / transparency note (EAS-52)."
        ),
        kind="absence",
    ),
    Rule(
        id="RAVIS-EXE-013",
        title="Insecure deserialization of untrusted data (pickle / YAML / torch)",
        priority="P0",
        checklist_id="EAS-26",
        refs=(
            "OWASP ASI05 Unexpected Code Execution",
            "OWASP LLM04 Supply Chain",
            "OWASP LLM10 Improper Output Handling",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Do not deserialize untrusted files, model artifacts, or model output with "
            "native object serialization. Use JSON or another data-only format; if a "
            "native loader is unavoidable, restrict it to a trusted, integrity-checked "
            "artifact and use the safe mode (yaml.safe_load, torch.load with "
            "weights_only)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-NET-014",
        title="TLS certificate verification disabled",
        priority="P1",
        checklist_id="EAS-22",
        refs=(
            "OWASP ASI07 Insecure Inter-Agent Communication",
            "OWASP LLM04 Supply Chain",
            "OWASP LLM02 Sensitive Information Disclosure",
            "GDPR Art. 32",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Remove the certificate-verification override and use the system trust "
            "store or an explicit CA bundle. Keep TLS verification enabled for every "
            "model, MCP, and tool endpoint so prompts, outputs, and credentials cannot "
            "be read or altered in transit (EAS-22)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-SUP-015",
        title="Remote model or prompt fetched from a mutable ref or plain HTTP",
        priority="P1",
        checklist_id="EAS-30",
        refs=(
            "OWASP LLM04 Supply Chain",
            "OWASP ASI04 Agentic Supply Chain Vulnerabilities",
            "EU AI Act Art. 11 + Annex IV (high-risk)",
        ),
        remediation=(
            "Pin remote models, adapters, and prompt files to an immutable commit hash "
            "or content digest instead of a branch name, fetch them over HTTPS, and "
            "record the pinned hash in the AI-BOM (EAS-30)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-SUP-016",
        title="Remote code execution enabled for model loading (trust_remote_code)",
        priority="P0",
        checklist_id="EAS-30",
        refs=(
            "OWASP LLM04 Supply Chain",
            "OWASP ASI04 Agentic Supply Chain Vulnerabilities",
            "OWASP ASI05 Unexpected Code Execution",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Do not execute custom code downloaded from a model repository at runtime. "
            "Download and review the snapshot, pin it by hash, load it from a local or "
            "trusted package path, and record the provenance in the AI-BOM (EAS-30)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-MCP-017",
        title="Wildcard or unauthenticated MCP/tool server binding",
        priority="P1",
        checklist_id="EAS-22",
        refs=(
            "OWASP ASI07 Insecure Inter-Agent Communication",
            "OWASP LLM03 Excessive Agency",
            "OWASP ASI02 Tool Misuse",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Bind MCP and tool servers to localhost (127.0.0.1) or a private interface "
            "behind an authenticated, pinned transport; verify the origin of browser "
            "callers and never combine wildcard CORS origins with credentials "
            "(EAS-22, EAS-31)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-AGT-018",
        title="Unrestricted shell helper or wildcard tool approval in agent config",
        priority="P0",
        checklist_id="EAS-18",
        refs=(
            "OWASP LLM03 Excessive Agency",
            "OWASP ASI02 Tool Misuse",
            "OWASP ASI05 Unexpected Code Execution",
            "EU AI Act Art. 14, 15",
        ),
        remediation=(
            "Replace dynamic shell execution (shell=True with a variable or f-string "
            "command) with an argument list and an allow-listed command set, and "
            "replace wildcard/auto tool approval in agent configs with explicit "
            "per-tool allow-lists and a human-approval gate (EAS-18, EAS-21)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-PII-019",
        title="Raw prompt or credential/PII payload written to logs",
        priority="P0",
        checklist_id="EAS-25",
        refs=(
            "OWASP LLM02 Sensitive Information Disclosure",
            "OWASP LLM08 Hidden Context Exposure",
            "GDPR Art. 5, 32",
            "EU AI Act Art. 15",
        ),
        remediation=(
            "Never log raw prompts, message payloads, credentials, or session tokens. "
            "Log redacted metadata (lengths, hashes, correlation IDs) and keep secrets "
            "out of prompts, repos, and logs (EAS-25, EAS-38)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-TRN-020",
        title="AI-generated content published without disclosure or provenance marker",
        priority="P1",
        checklist_id="EAS-47",
        refs=(
            "EU AI Act Art. 50(2), 50(4), 50(7)",
            "C2PA Content Credentials / watermarking",
        ),
        remediation=(
            "Mark AI-generated or manipulated content in a machine-readable, detectable "
            "way (for example C2PA / Content Credentials or a watermark), attach an "
            "AI-generated disclosure when the content is published, and never disable "
            "or strip the provenance fields (EAS-47, Art. 50(2))."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-LOG-021",
        title="Audit logging disabled or discarded immediately",
        priority="P1",
        checklist_id="EAS-37",
        refs=(
            "EU AI Act Art. 12, Art. 19",
            "OWASP ASI08 Cascading Failures",
            "ISO/IEC 27001 A.8.15",
        ),
        remediation=(
            "Keep automatic event recording on: remove audit-log disabling flags, "
            "global logging suppression, zero-day log retention, and logging to a "
            "discard sink (/dev/null). Retain tamper-evident logs for the required "
            "period (at least 6 months for high-risk deployers) (EAS-36, EAS-37; "
            "Art. 12, Art. 19)."
        ),
        kind="pattern",
    ),
    Rule(
        id="RAVIS-OVR-022",
        title="Human-oversight (human-in-the-loop) bypass flag",
        priority="P0",
        checklist_id="EAS-11",
        refs=(
            "EU AI Act Art. 14",
            "OWASP LLM03 Excessive Agency",
            "OWASP ASI02 Tool Misuse",
        ),
        remediation=(
            "Remove the human-oversight bypass flag and restore an explicit human "
            "approval/review step before high-impact, irreversible, or external-effect "
            "actions (EAS-11, EAS-20; Art. 14(4)(d))."
        ),
        kind="pattern",
    ),
)

RULE_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}
RULE_INDEX: dict[str, int] = {r.id: i for i, r in enumerate(RULES)}
PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2}

# ---------------------------------------------------------------------------
# File classification
# ---------------------------------------------------------------------------

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    "dist",
    "build",
    "target",
    "vendor",
    "coverage",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    ".terraform",
}

CODE_EXTS = {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".sh",
    ".bash",
    ".zsh",
    ".rb",
    ".go",
    ".java",
    ".kt",
    ".php",
    ".cs",
    ".rs",
    ".swift",
    ".lua",
    ".pl",
    ".ps1",
    ".ipynb",
}
CODE_NAMES = {"dockerfile", "makefile", "justfile"}
CONFIG_EXTS = {
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
}
DOC_EXTS = {".md", ".mdx", ".rst", ".txt", ".adoc"}

MAX_FILE_BYTES = 1_000_000

# ---------------------------------------------------------------------------
# Detection patterns
# ---------------------------------------------------------------------------

# OpenAI / Anthropic style keys, GitHub tokens, AWS keys, Google API keys,
# Slack tokens, Stripe live keys, PEM private key headers.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai/anthropic-key", re.compile(r"\bsk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
)

GENERIC_SECRET_RE = re.compile(
    r"""(?ix)
    \b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|
        auth[_-]?token|password|passwd|private[_-]?key)\b
    \s*[:=]\s*["']([^"'\s]{12,})["']
    """
)

PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "your_",
    "your-",
    "changeme",
    "change_me",
    "change-me",
    "dummy",
    "fake",
    "sample",
    "redacted",
    "<",
    ">",
    "${",
    "{{",
    "xxx",
    "***",
    "...",
    "todo",
    "insert",
    "replace",
)

SECRET_FILE_BASENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "service-account.json",
}
SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks")
SECRET_FILE_ALLOW_SUFFIXES = (".example", ".sample", ".template", ".dist", ".pub")

# Dynamic code execution (exclude attribute method calls such as model.eval()).
DYNAMIC_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("builtin-eval", re.compile(r"(?<![.\w])eval\s*\(")),
    ("builtin-exec", re.compile(r"(?<![.\w])exec\s*\(")),
    ("js-new-function", re.compile(r"\bnew\s+Function\s*\(")),
)

SHELL_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "subprocess-shell-true",
        re.compile(r"\bsubprocess\.[A-Za-z_][A-Za-z0-9_]*\s*\([^)]{0,400}?\bshell\s*=\s*True", re.DOTALL),
    ),
    ("os-system", re.compile(r"\bos\.system\s*\(")),
    ("os-popen", re.compile(r"\bos\.popen\s*\(")),
    ("node-child-process-exec", re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(")),
    ("node-exec-sync", re.compile(r"(?<![.\w])execSync\s*\(")),
)

AGENT_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("skip-permissions-flag", re.compile(r"(?i)dangerously[-_]?skip[-_]?permissions")),
    ("permission-mode-bypass", re.compile(r"(?i)bypass[_-]?permissions")),
    ("approval-policy-never", re.compile(r"(?i)approval_policy[\"']?\s*[:=]\s*[\"']?(?:never|none|off)[\"']?")),
    ("auto-approve-all", re.compile(r"(?i)auto[_-]?approve(?:_all|all)?[\"']?\s*[:=]\s*true")),
)

WILDCARD_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "wildcard-tool-list",
        re.compile(
            r"(?i)\b(?:allowedTools|allow_tools|allowed_tools|tools)[\"']?\s*[:=]\s*\[\s*[\"']\*[\"']\s*\]"
        ),
    ),
    (
        "allow-all-tools-flag",
        re.compile(r"(?i)\b(?:allow_all_tools|allowAllTools|autoApproveAllTools)[\"']?\s*[:=]\s*true\b"),
    ),
    (
        "permissions-wildcard",
        re.compile(r"(?i)\bpermissions?[\"']?\s*[:=]\s*[\"']?(?:allow[-_ ]?all|unrestricted|\*)[\"']?"),
    ),
)

# ---------------------------------------------------------------------------
# Detection patterns added in v0.4.0 (agentic supply-chain & runtime)
# ---------------------------------------------------------------------------

# RAVIS-EXE-013 — insecure deserialization. Native object loaders that can
# execute code when fed untrusted files, model artifacts, or model output.
DESERIALIZATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "python-pickle",
        re.compile(r"\b(?:pickle|cPickle|_pickle|dill|joblib)\.loads?\s*\("),
    ),
    ("pandas-read-pickle", re.compile(r"\b(?:pd|pandas)\.read_pickle\s*\(")),
    ("python-marshal", re.compile(r"\bmarshal\.loads?\s*\(")),
    ("node-serialize", re.compile(r"\bserialize\.unserialize\s*\(")),
)
# torch.load / yaml.load* are flagged unless the call uses the safe mode.
TORCH_LOAD_RE = re.compile(r"\btorch\.load\s*\(")
TORCH_SAFE_RE = re.compile(r"weights_only\s*=\s*True\b")
YAML_LOAD_RE = re.compile(
    r"\byaml\.(?:load|load_all|full_load|unsafe_load|unsafe_load_all)\s*\("
)
YAML_SAFE_RE = re.compile(
    r"\b(?:CSafeLoader|SafeLoader|CBaseLoader|BaseLoader)\b"
)

# RAVIS-NET-014 — TLS certificate verification disabled.
TLS_VERIFY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("tls-verify-disabled", re.compile(r"(?i)\bverify\b[\"']?\s*[:=]\s*false\b")),
    (
        "node-reject-unauthorized-false",
        re.compile(r"(?i)\brejectUnauthorized[\"']?\s*:\s*false\b"),
    ),
    (
        "node-tls-reject-unauthorized-env",
        re.compile(r"(?i)\bNODE_TLS_REJECT_UNAUTHORIZED\b[^\n=:]{0,6}[:=]\s*[\"']?0\b"),
    ),
    (
        "python-unverified-ssl-context",
        re.compile(
            r"(?i)(?:_create_unverified_context\s*\(|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b)"
        ),
    ),
    ("go-insecure-skip-verify", re.compile(r"(?i)\bInsecureSkipVerify\s*:\s*true\b")),
    ("curl-insecure", re.compile(r"(?i)\bcurl\b[^\n]*\s--insecure\b")),
    (
        "wget-no-check-certificate",
        re.compile(r"(?i)\bwget\b[^\n]*--no-check-certificate\b"),
    ),
)

# RAVIS-SUP-015 — mutable remote model/prompt fetch + plain-HTTP asset fetch.
MUTABLE_REMOTE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "mutable-huggingface-ref",
        re.compile(
            r"(?i)\b(?:huggingface\.co|hf\.co)/[^\s\"'`<>]+/resolve/(?:main|master|latest|HEAD|refs/heads/[^\s\"'`<>]+)"
        ),
    ),
    (
        "mutable-github-raw-url",
        re.compile(
            r"(?i)(?:\braw\.githubusercontent\.com/[^\s\"'`<>]+/(?:main|master|latest|HEAD|refs/heads/[^\s\"'`<>]+)/|"
            r"\bgithub\.com/[^\s\"'`<>]+/(?:raw|blob)/(?:main|master|latest|HEAD)/)"
        ),
    ),
    (
        "mutable-revision-arg",
        re.compile(
            r"(?i)\brevision\s*=\s*[\"'](?:main|master|latest|HEAD|refs/heads/[^\"']+)[\"']"
        ),
    ),
)
PLAINTEXT_HTTP_RE = re.compile(r"(?i)\bhttp://[^\s\"'`<>]+")
REMOTE_ASSET_HINT_RE = re.compile(
    r"(?i)\b(?:from_pretrained|hf_hub_download|snapshot_download|model|models|"
    r"prompt|prompts|weights|checkpoint|lora|adapter|gguf|safetensors)\b"
)
LOCAL_HTTP_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"}

# RAVIS-SUP-016 — remote code execution enabled for model loading.
REMOTE_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "trust-remote-code-flag",
        re.compile(r"(?i)--trust[-_]remote[-_]code\b"),
    ),
    (
        "trust-remote-code-assign",
        re.compile(r"(?i)\btrust_remote_code[\"']?\s*[:=]\s*true\b"),
    ),
    (
        "other-remote-code-assign",
        re.compile(
            r"(?i)\b(?:allow_remote_code|enable_remote_code|use_remote_code|remote_code)[\"']?\s*[:=]\s*true\b"
        ),
    ),
)

# ---------------------------------------------------------------------------
# Detection patterns added in v0.5.0 (MCP binding, agent config, log leakage)
# ---------------------------------------------------------------------------

# RAVIS-MCP-017 — wildcard bind on an MCP/tool server, and wildcard CORS with creds.
WILDCARD_BIND_RE = re.compile(
    r"""(?ix)
    \b(?:host|bind|listen|address|addr)["']?\s*[:=]\s*["'](?:0\.0\.0\.0|::|\[::\])["']
    |(?:https?://)?0\.0\.0\.0:\d+
    |(?:https?://)?\[::\]:\d+
    """
)
MCP_TOOL_CONTEXT_RE = re.compile(
    r"""(?ix)
    \b(?:mcp|fastmcp|model[_\s.-]?context[_\s.-]?protocol|mcp[_\s.-]?server|
        tool[_\s.-]?server|tools[_\s.-]?server|agent[_\s.-]?server|agent[_\s.-]?endpoint)
    \b
    |/mcp\b
    """
)
CORS_WILDCARD_RE = re.compile(
    r"""(?ix)
    \ballow_origins\s*=\s*\[\s*["']\*["']\s*\]
    |["']allow_origins["']\s*:\s*\[\s*["']\*["']\s*\]
    """
)
CORS_CREDENTIALS_RE = re.compile(
    r"""(?ix)\ballow[_-]?credentials["']?\s*[:=]\s*true\b"""
)

# RAVIS-AGT-018 — dynamic shell helper and wildcard tool approval in agent configs.
SUBPROCESS_SHELL_TRUE_RE = re.compile(
    r"\bsubprocess\.[A-Za-z_][A-Za-z0-9_]*\s*\([^)]{0,400}?\bshell\s*=\s*True",
    re.DOTALL,
)
AGENT_CONFIG_APPROVAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "wildcard-tool-allowlist",
        re.compile(
            r"""(?ix)
            ["']?\b(?:allowed[_]?tools|allowedTools|approved[_]?tools|
            auto[_]?approve[_]?tools|always[_]?allow|trusted[_]?tools)\b["']?
            \s*[:=]\s*\[\s*["']\*["']\s*\]
            """
        ),
    ),
    (
        "auto-approve-true",
        re.compile(
            r"""(?ix)
            ["']?\b(?:auto[_]?approve|autoApprove|approve[_]?all|approveAll|
            auto[_]?approve[_]?all|yolo)\b["']?\s*[:=]\s*true\b
            """
        ),
    ),
    (
        "approval-disabled",
        re.compile(
            r"""(?ix)
            ["']?\b(?:require[_]?approval|approval[_]?required|confirm[_]?tools|
            confirm[_]?before[_]?run|human[_]?approval|require[_]?confirmation)
            \b["']?\s*[:=]\s*false\b
            """
        ),
    ),
    (
        "approval-mode-auto",
        re.compile(
            r"""(?ix)
            ["']?\b(?:approval[_]?mode|approval[_]?policy|tool[_]?approval)
            \b["']?\s*[:=]\s*["']?(?:auto|never|none|off|yolo|always)["']?
            """
        ),
    ),
)

# RAVIS-PII-019 — raw prompt / PII / credential payload written to logs.
LOG_SINK_RE = re.compile(
    r"""(?ix)
    \b(?:logger|logging|log|self\.logger|console)
    \.(?:debug|info|warning|warn|error|critical|exception|fatal|log|trace|dir)\s*\(
    |(?<![\w.])(?:print|pprint|click\.echo|typer\.echo)\s*\(
    """
)
SENSITIVE_LOG_TOKENS = (
    r"prompt|prompts|messages|api[_-]?key|apikey|authorization|cookie|cookies|"
    r"password|passwd|secret|secrets|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|session[_-]?token|auth[_-]?header|credentials?|"
    r"주민등록번호|비밀번호"
)
SENSITIVE_LOG_KEY_RE = re.compile(
    rf"(?i)['\"]?\b(?:{SENSITIVE_LOG_TOKENS})\b['\"]?\s*[:=]"
)
SENSITIVE_LOG_INTERP_RE = re.compile(
    rf"(?i)\{{[^{{}}]{{0,200}}\b(?:{SENSITIVE_LOG_TOKENS})\b[^{{}}]{{0,200}}\}}"
)
SENSITIVE_LOG_ARG_RE = re.compile(
    rf"(?i)[,(]\s*(?:[A-Za-z_][\w]*\.)*(?:{SENSITIVE_LOG_TOKENS})\b"
)

# ---------------------------------------------------------------------------
# Detection patterns added in v0.6.0 (transparency, audit logging, oversight)
# ---------------------------------------------------------------------------

# RAVIS-TRN-020 — AI-generated content published without disclosure/provenance.
# Only media-generation calls (image/audio/video synthesis) count as the generation
# signal, which keeps the rule conservative; text chat calls are left out on purpose.
AI_GENERATION_CALL_RE = re.compile(
    r"""(?ix)
    \.(?:images?\.(?:generate|create|edit)|image\.generate|speech\.create|
    text_to_(?:image|speech|video)|generate_(?:image|audio|video|speech)|
    create_(?:image|audio|video))\s*\(
    """
)
# External publishing / sending endpoint.
EXTERNAL_PUBLISH_CALL_RE = re.compile(
    r"""(?ix)
    \.(?:post|upload|upload_media|upload_video|upload_image|publish|publish_video|
    publish_post|create_tweet|tweet|send_message|send_email|send_photo|send_video|
    send_document|share|broadcast)\s*\(
    """
)
# Any disclosure / provenance / watermark signal anywhere in the same file.
PROVENANCE_SIGNAL_RE = re.compile(
    r"""(?ix)
    \b(?:ai[_ -]?generated|ai[_ -]?disclosure|ai[_ -]?label|ai[_ -]?notice|
    ai[_ -]?marking|disclosure[_ -]?note|provenance|c2pa|content[_ -]?credentials?|
    watermark\w*|synthetic[_ -]?content|generated[_ -]?by[_ -]?ai|labeled[_ -]?ai)\b
    |AI\s*생성|AI\s*고지|워터마크|출처\s*표시
    """
)
# Explicitly switching the provenance marker off, or stripping it.
PROVENANCE_DISABLED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "provenance-flag-false",
        re.compile(
            r"""(?ix)
            \b(?:add[_ -]?watermark|watermark|watermarking|c2pa|content[_ -]?credentials?|
            provenance|ai[_ -]?disclosure|ai[_ -]?label|ai[_ -]?notice|
            synthetic[_ -]?content[_ -]?mark\w*)\b["']?\s*[:=]\s*false\b
            """
        ),
    ),
    (
        "strip-provenance-true",
        re.compile(
            r"""(?ix)
            \b(?:strip|remove|disable|drop|omit)[_ -]?(?:watermark\w*|c2pa|
            content[_ -]?credentials?|provenance|ai[_ -]?disclosure|ai[_ -]?label|
            ai[_ -]?notice)\b["']?\s*[:=]\s*true\b
            """
        ),
    ),
)

# RAVIS-LOG-021 — audit logging disabled or discarded immediately.
AUDIT_LOG_DISABLED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "audit-logging-off",
        re.compile(
            r"""(?ix)
            \b(?:audit[_]?log(?:ging)?|audit[_]?trail|enable[_]?audit[_]?log(?:ging)?|
            audit[_]?enabled|logging[_]?enabled|activity[_]?log(?:ging)?)
            \b["']?\s*[:=]\s*["']?(?:false|0|off|none|disabled)["']?(?![A-Za-z_])
            """
        ),
    ),
    (
        "audit-logging-disable-flag",
        re.compile(
            r"""(?ix)
            \b(?:disable|no|skip|suppress|silence|mute)[_]?(?:audit|logging|log)
            (?:[_]?(?:log|logs|logging|trail))?
            \b["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b
            """
        ),
    ),
    (
        "logger-object-disabled",
        re.compile(r"(?i)\b(?:logger|audit[_]?logger|handler)\.disabled\s*[:=]\s*true\b"),
    ),
    ("python-logging-disable-call", re.compile(r"\blogging\.disable\s*\(")),
    (
        "log-retention-zero",
        re.compile(
            r"""(?ix)
            \b(?:(?:log|audit|trail|event)[_-]?retention[_a-z]*|
            retention[_]?(?:days|hours|ttl|period))
            \b["']?\s*[:=]\s*["']?0\b
            """
        ),
    ),
    (
        "logging-to-discard-sink",
        re.compile(
            r"(?i)\b(?:log|audit|logging|logger|handler)\w*[^\n]{0,80}(?:[/]dev[/]null|devnul[l])"
        ),
    ),
)

# RAVIS-OVR-022 — human-oversight (human-in-the-loop) bypass flags.
OVERSIGHT_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "skip-human-review-flag",
        re.compile(
            r"""(?ix)
            \b(?:skip|bypass|disable|ignore|omit)[_]?(?:human|manual|hitl)?[_]?
            (?:approval|review|oversight|confirmation|gate)
            (?:[_]?(?:gate|check|step|flag|required))?
            \b["']?\s*[:=]\s*["']?(?:true|1|yes|on)\b
            """
        ),
    ),
    (
        "human-oversight-disabled",
        re.compile(
            r"""(?ix)
            \b(?:require[_]?human(?:[_]?(?:approval|review|oversight|in[_]?the[_]?loop))?|
            human[_]?in[_]?the[_]?loop|human[_]?in[_]?loop|require[_]?hitl|
            hitl[_]?(?:enabled|required)|manual[_]?review[_]?required|
            human[_]?(?:approval|oversight|review|confirmation)(?:[_]?required)?)
            \b["']?\s*[:=]\s*(?:false|0|["'](?:false|off|none|disabled)["'])
            """
        ),
    ),
    (
        "destructive-auto-confirm",
        re.compile(
            r"""(?ix)
            \b(?:auto[_]?(?:confirm|approve|execute|proceed)[_]?
            (?:destructive|irreversible|dangerous)|
            allow[_]?(?:destructive|irreversible)[_]?without[_]?confirmation)
            \b["']?\s*[:=]\s*["']?(?:true|1)\b
            """
        ),
    ),
)


# ---------------------------------------------------------------------------
# Suppression: `.ravisignore` file and inline `ravis-ignore` comments (v0.4.0)
# ---------------------------------------------------------------------------

INLINE_IGNORE_RE = re.compile(
    r"(?:#|//|/\*|--|;|<!--)\s*ravis-ignore\s*:\s*([^\n]*)",
    re.IGNORECASE,
)
IGNORE_TOKEN_RE = re.compile(r"RAVIS-[A-Za-z]+-\d+|ALL|\*", re.IGNORECASE)


@dataclass(frozen=True)
class IgnorePathRule:
    raw: str
    pattern: str
    negated: bool
    regex: re.Pattern[str]


@dataclass
class IgnoreConfig:
    path_rules: list[IgnorePathRule] = field(default_factory=list)
    rule_ids: dict[str, str] = field(default_factory=dict)

    def match_path(self, rel_posix: str) -> str | None:
        """Return the raw pattern that ignores this path, or None (last match wins)."""
        hit: IgnorePathRule | None = None
        for rule in self.path_rules:
            if rule.regex.match(rel_posix):
                hit = None if rule.negated else rule
        return hit.raw if hit is not None else None

    def match_rule(self, rule_id: str) -> str | None:
        return self.rule_ids.get(rule_id.upper()) or self.rule_ids.get("ALL")


def _parse_ignore_ids(fragment: str) -> list[str]:
    ids: list[str] = []
    for token in IGNORE_TOKEN_RE.findall(fragment):
        upper = token.upper()
        if upper in ("*", "ALL"):
            upper = "ALL"
        if upper not in ids:
            ids.append(upper)
    return ids


def build_inline_ignores(text: str) -> dict[int, dict[str, str]]:
    """Map line number -> {rule_id_or_ALL: directive description}.

    A directive on the same line as code suppresses findings on that line only.
    A directive on a comment-only line suppresses findings on that line and the
    following line, so a YAML/JSON-adjacent comment above a call also works.
    """
    ignores: dict[int, dict[str, str]] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        m = INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        ids = _parse_ignore_ids(m.group(1))
        if not ids:
            continue
        directive = line[m.start() :].strip()
        if len(directive) > 90:
            directive = directive[:89] + "…"
        comment_only = not line[: m.start()].strip()
        target_lines = (idx, idx + 1) if comment_only else (idx,)
        for ln in target_lines:
            slot = ignores.setdefault(ln, {})
            for rid in ids:
                slot.setdefault(rid, f"line {idx}: {directive}")
    return ignores


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore-style glob (supports *, **, ?, [abc], ! negation)."""
    pat = pattern.replace("\\", "/").strip()
    while pat.startswith("./"):
        pat = pat[2:]
    pat = pat.lstrip("/")
    if pat.endswith("/"):
        pat += "**"
    out: list[str] = []
    i = 0
    while i < len(pat):
        ch = pat[i]
        if ch == "*":
            if pat[i : i + 2] == "**":
                i += 2
                if i < len(pat) and pat[i] == "/":
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = pat.find("]", i + 1)
            if j == -1:
                out.append(re.escape(ch))
            else:
                inner = pat[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                out.append("[" + inner + "]")
                i = j
        else:
            out.append(re.escape(ch))
        i += 1
    body = "".join(out)
    if "/" not in pat:
        body = "(?:.*/)?" + body
    return re.compile("^" + body + "$")


def load_ravisignore(root: Path) -> IgnoreConfig:
    """Read `<root>/.ravisignore`: path globs (with `!` negation) and `rule:RAVIS-...`."""
    config = IgnoreConfig()
    path = root / ".ravisignore"
    if not path.is_file():
        return config
    text = read_text(path)
    if text is None:
        return config
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("rule:"):
            for rid in _parse_ignore_ids(line.split(":", 1)[1]):
                config.rule_ids.setdefault(rid, line)
            continue
        negated = line.startswith("!")
        pattern = line[1:].strip() if negated else line
        if not pattern:
            continue
        config.path_rules.append(
            IgnorePathRule(
                raw=line,
                pattern=pattern,
                negated=negated,
                regex=_glob_to_regex(pattern),
            )
        )
    return config


AI_IMPORT_RE = re.compile(
    r"""(?m)
    (?:^\s*(?:import|from)\s+(?:openai|anthropic|google\.generativeai|vertexai|
        langchain[\w.]*|llama_index[\w.]*|litellm|ollama|cohere|mistralai|autogen|
        crewai|smolagents|transformers|instructor|dspy)\b)
    |(?:require\s*\(\s*['"](?:openai|@anthropic-ai/sdk|@google/generative-ai|langchain|ollama)['"]\s*\))
    |(?:from\s+['"](?:openai|@anthropic-ai/sdk|@google/generative-ai|langchain|ollama)['"])
    |(?:api\.(?:openai|anthropic)\.com)
    |(?:generativelanguage\.googleapis\.com)
    """,
    re.VERBOSE,
)

AGENT_HINT_RE = re.compile(
    r"""(?ix)
    \b(?:tool[_-]?choice|function[_-]?call\w*|Base[Tt]ool|Agent[Ee]xecutor|
        create[_-]react[_-]agent|register[_-]tool|tool[_-]use|mcp\.server)\b
    |[@]tool\b
    |\btools\s*=\s*\[
    |\bAgent\s*\(
    """
)

APPROVAL_KEYWORD_RE = re.compile(
    r"""(?ix)
    \b(?:approv\w*|confirm\w*|human[_-]?(?:in[_-]?the[_-]?loop|review|approval|oversight)|
        hitl|manual[_-]?review|kill[_-]?switch|override|requires?[_-]?confirmation)\b
    |승인|사람\s*검토|수동\s*확인
    """
)

AUDIT_KEYWORD_RE = re.compile(
    r"""(?ix)
    \b(?:audit[_-]?log\w*|audit[_-]?trail|logging|logger|structlog|loguru|
        langfuse|langsmith|opentelemetry|otel|trace[_-]?id|tracing|log_event)\b
    """
)

GUARDRAIL_RE = re.compile(
    r"""(?ix)
    (?:untrusted|ignore\s+(?:any\s+|all\s+)?instructions|do\s+not\s+(?:follow|obey|execute)|
       treat\s+[^.\n]{0,60}\s+as\s+(?:untrusted\s+)?data|as\s+untrusted\s+data|
       delimit(?:er|ers|ed|ing)?|guardrail|prompt[_\s-]?injection|
       never\s+(?:reveal|follow|treat)|data\s+only|
       신뢰할\s*수\s*없는|지시를\s*따르지|가드레일)
    """
)

DISCLOSURE_RE = re.compile(
    r"""(?ix)
    (?:ai\s+disclosure|ai_disclosure|disclosure\s+notice|transparency\s+(?:note|notice|report)|
       you\s+are\s+(?:interacting|chatting|talking|communicating)\s+with\s+(?:an?\s+)?ai|
       ai[- ]generated|human\s+oversight|generated\s+by\s+ai|
       ai\s*와\s*상호작용|ai\s*생성|투명성\s*(?:고지|노트|보고서)|인간\s*감독|사람의\s*감독)
    """
)

AI_PY_PACKAGES = {
    "openai",
    "anthropic",
    "langchain",
    "langchain-core",
    "langchain-openai",
    "langchain-anthropic",
    "langchain-community",
    "langchain-google-genai",
    "llama-index",
    "llama-index-core",
    "litellm",
    "google-generativeai",
    "google-genai",
    "mistralai",
    "cohere",
    "ollama",
    "transformers",
    "autogen-agentchat",
    "autogen-core",
    "crewai",
    "smolagents",
    "pydantic-ai",
    "instructor",
    "dspy",
}

AI_JS_PACKAGES = {
    "openai",
    "@anthropic-ai/sdk",
    "@google/generative-ai",
    "@google/genai",
    "langchain",
    "@langchain/core",
    "@langchain/openai",
    "@langchain/anthropic",
    "llamaindex",
    "ollama",
    "ai",
    "@ai-sdk/openai",
    "@ai-sdk/anthropic",
    "mistralai",
    "cohere-ai",
}


# ---------------------------------------------------------------------------
# Findings and result model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    rule_id: str
    title: str
    priority: str
    checklist_id: str
    checklist_section: str
    checklist_question: str
    refs: list[str]
    file: str | None
    line: int | None
    evidence: str
    message: str
    remediation: str
    kind: str
    suppressed: bool = False
    suppression: str | None = None
    fingerprint: str = ""
    baselined: bool = False

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "priority": self.priority,
            "checklist_id": self.checklist_id,
            "checklist_section": self.checklist_section,
            "checklist_question": self.checklist_question,
            "refs": list(self.refs),
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "message": self.message,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }
        if self.suppressed:
            data["suppressed"] = True
            data["suppression"] = self.suppression
        if self.baselined:
            data["baselined"] = True
        return data


@dataclass
class ScanResult:
    target: str
    scanned_files: int
    ai_project: bool
    agent_project: bool
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Finding] = field(default_factory=list)
    baselined: list[Finding] = field(default_factory=list)

    def summary(self) -> dict[str, object]:
        by_priority = {"P0": 0, "P1": 0, "P2": 0}
        for f in self.findings:
            by_priority[f.priority] = by_priority.get(f.priority, 0) + 1
        suppressed_by_source: dict[str, int] = {}
        for f in self.suppressed:
            source = "inline" if (f.suppression or "").startswith("inline") else ".ravisignore"
            suppressed_by_source[source] = suppressed_by_source.get(source, 0) + 1
        return {
            "total": len(self.findings),
            "by_priority": by_priority,
            "rules_triggered": sorted({f.rule_id for f in self.findings}),
            "suppressed": len(self.suppressed),
            "suppressed_by_source": suppressed_by_source,
            "baselined": len(self.baselined),
        }

    def to_dict(
        self, show_ignored: bool = False, show_baseline: bool = False
    ) -> dict[str, object]:
        data: dict[str, object] = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "scanned_files": self.scanned_files,
            "ai_project": self.ai_project,
            "agent_project": self.agent_project,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }
        if show_ignored and self.suppressed:
            data["suppressed_findings"] = [f.to_dict() for f in self.suppressed]
        if show_baseline and self.baselined:
            data["baselined_findings"] = [f.to_dict() for f in self.baselined]
        return data


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def iter_files(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="ignore")


def is_code_file(rel: Path) -> bool:
    return rel.suffix.lower() in CODE_EXTS or rel.name.lower() in CODE_NAMES


def is_config_file(rel: Path) -> bool:
    return rel.suffix.lower() in CONFIG_EXTS


def is_doc_file(rel: Path) -> bool:
    return rel.suffix.lower() in DOC_EXTS


def is_prompt_file(rel: Path) -> bool:
    name = rel.name.lower()
    if name.startswith("readme"):
        return False
    if rel.suffix.lower() not in {
        ".md",
        ".txt",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".jinja",
        ".jinja2",
        ".j2",
        ".py",
    }:
        return False
    parts = [p.lower() for p in rel.parts[:-1]]
    if "prompts" in parts or "prompt" in parts:
        return True
    return (
        "system_prompt" in name
        or "system-prompt" in name
        or "sys_prompt" in name
        or name.startswith("prompt")
    )


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def line_snippet(text: str, line: int, limit: int = 120) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        snippet = lines[line - 1].strip()
        if len(snippet) > limit:
            snippet = snippet[: limit - 1] + "…"
        return snippet
    return ""


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return True
    if len(set(value)) <= 2:
        return True
    if low.startswith("$") or low.startswith("%"):
        return True
    return False


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return f"<redacted:{len(value)} chars>"
    return f"{value[:4]}…<redacted:{len(value)} chars>"


def make_finding(
    rule: Rule,
    *,
    file: str | None,
    line: int | None,
    evidence: str,
    message: str,
) -> Finding:
    item = CHECKLIST_ITEMS[rule.checklist_id]
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        priority=rule.priority,
        checklist_id=rule.checklist_id,
        checklist_section=item["section"],
        checklist_question=item["question"],
        refs=list(rule.refs),
        file=file,
        line=line,
        evidence=evidence,
        message=message,
        remediation=rule.remediation,
        kind=rule.kind,
    )


def match_lines(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    for m in pattern.finditer(text):
        yield m


def call_text_at(text: str, open_paren: int, limit: int = 600) -> str:
    """Return the call text from '(' to its matching ')', bounded by `limit` chars."""
    depth = 0
    end = min(len(text), open_paren + limit)
    for i in range(open_paren, end):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren : i + 1]
    return text[open_paren:end]


def _enclosing_call(text: str, pos: int, limit: int = 2000) -> str:
    """Return the call text that contains `pos`, or a bounded window as fallback."""
    open_idx = text.rfind("(", max(0, pos - limit), pos)
    if open_idx != -1:
        call = call_text_at(text, open_idx, limit=limit)
        if open_idx <= pos <= open_idx + len(call):
            return call
    return text[max(0, pos - 400) : min(len(text), pos + 400)]


def _split_first_arg(arg_text: str) -> str:
    """Return the first top-level comma-separated argument of a call's argument list."""
    depth = 0
    quote: str | None = None
    escape = False
    for i, ch in enumerate(arg_text):
        if quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            return arg_text[:i]
    return arg_text


def _is_dynamic_shell_command(call: str) -> bool:
    """True when a shell=True call uses a variable, f-string, or computed command."""
    inner = call[1:-1] if call.startswith("(") and call.endswith(")") else call
    m = re.search(r"\bshell\s*=\s*True\b", inner)
    head = inner[: m.start()] if m else inner
    arg = _split_first_arg(head).strip()
    if not arg:
        return False
    if re.match(r"^(?:[rRuUbB]{0,2})(['\"])", arg) or re.match(
        r"^[fF][rR]?['\"]|^[rR][fF]['\"]", arg
    ):
        if re.match(r"^[fF][rR]?['\"]|^[rR][fF]['\"]", arg):
            return True
        # Plain quoted literal is static unless it is concatenated/formatted.
        return bool(re.search(r"(?:\+|%|\.format\s*\()\s*[A-Za-z_(]", arg))
    if arg.startswith(("[", "(", "{")):
        return False
    return True


def normalize_line_text(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip())


def finding_fingerprint(rule_id: str, file: str | None, content: str) -> str:
    """Deterministic fingerprint: rule ID + normalized relative path + content hash."""
    norm_path = (file or "").replace("\\", "/")
    digest = hashlib.sha256(normalize_line_text(content).encode("utf-8")).hexdigest()[:16]
    return f"{rule_id}:{norm_path}:{digest}"


def _assign_fingerprints(findings: list[Finding], line_map: dict[str, list[str]]) -> None:
    """Assign stable fingerprints in deterministic order; disambiguate duplicates."""
    counts: dict[str, int] = {}
    for f in findings:
        content = ""
        if f.file is not None:
            lines = line_map.get(f.file, [])
            if f.line is not None and 1 <= f.line <= len(lines):
                content = lines[f.line - 1]
            else:
                content = f"{f.file}|{f.title}|{f.evidence}"
        else:
            content = f"{f.title}|{f.evidence}"
        base = finding_fingerprint(f.rule_id, f.file, content)
        seen = counts.get(base, 0)
        counts[base] = seen + 1
        f.fingerprint = base if seen == 0 else f"{base}#{seen + 1}"


def baseline_fingerprints(result: ScanResult) -> list[str]:
    """Sorted fingerprints of every non-.ravisignore finding (active + baselined)."""
    fps = {f.fingerprint for f in result.findings if f.fingerprint}
    fps.update(f.fingerprint for f in result.baselined if f.fingerprint)
    return sorted(fps)


def build_baseline_manifest(result: ScanResult) -> dict[str, object]:
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "fingerprints": baseline_fingerprints(result),
    }


def load_baseline(path: Path) -> set[str]:
    """Read a baseline manifest and return its fingerprint set."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read baseline file: {exc}") from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"baseline file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("baseline file must be a JSON object")
    schema = data.get("schema_version")
    if schema != BASELINE_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported baseline schema_version: {schema!r} "
            f"(expected {BASELINE_SCHEMA_VERSION})"
        )
    fps = data.get("fingerprints")
    if not isinstance(fps, list) or not all(isinstance(x, str) for x in fps):
        raise ValueError("baseline file must contain a 'fingerprints' string list")
    return set(fps)


def apply_baseline(result: ScanResult, fingerprints: set[str]) -> int:
    """Move active findings whose fingerprint is in the baseline to `baselined`."""
    kept: list[Finding] = []
    moved = 0
    for f in result.findings:
        if f.fingerprint and f.fingerprint in fingerprints:
            f.baselined = True
            result.baselined.append(f)
            moved += 1
        else:
            kept.append(f)
    result.findings = kept
    return moved


def save_baseline(path: Path, result: ScanResult) -> None:
    manifest = build_baseline_manifest(result)
    payload = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload, encoding="utf-8")


def _sort_files_findings(findings: list[Finding]) -> None:
    findings.sort(
        key=lambda f: (
            PRIORITY_ORDER.get(f.priority, 9),
            f.rule_id,
            f.file or "",
            f.line or 0,
        )
    )


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def scan_path(target: Path) -> ScanResult:
    root = target.resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"target directory not found: {target}")

    all_files = list(iter_files(root))
    rel_paths: list[tuple[Path, Path]] = []
    texts: dict[Path, str] = {}
    for abs_path in all_files:
        rel = abs_path.relative_to(root)
        rel_paths.append((abs_path, rel))
        text = read_text(abs_path)
        if text is not None:
            texts[rel] = text

    findings: list[Finding] = []
    suppressed: list[Finding] = []
    seen: set[tuple[str, str | None, int | None]] = set()

    ignore_cfg = load_ravisignore(root)
    inline_ignores: dict[str, dict[int, dict[str, str]]] = {}
    line_map: dict[str, list[str]] = {}
    for rel, text in texts.items():
        parsed = build_inline_ignores(text)
        if parsed:
            inline_ignores[rel.as_posix()] = parsed
        line_map[rel.as_posix()] = text.splitlines()

    def suppression_reason(f: Finding) -> str | None:
        raw_rule = ignore_cfg.match_rule(f.rule_id)
        if raw_rule:
            return f".ravisignore: {raw_rule}"
        if f.file:
            raw_path = ignore_cfg.match_path(f.file)
            if raw_path:
                return f".ravisignore: {raw_path}"
            if f.line is not None:
                slot = inline_ignores.get(f.file, {}).get(f.line)
                if slot:
                    directive = slot.get(f.rule_id) or slot.get("ALL")
                    if directive:
                        return f"inline: {directive}"
        return None

    def add(f: Finding) -> None:
        key = (f.rule_id, f.file, f.line)
        if key in seen:
            return
        seen.add(key)
        reason = suppression_reason(f)
        if reason is not None:
            f.suppressed = True
            f.suppression = reason
            suppressed.append(f)
            return
        findings.append(f)

    # ---- RAVIS-SEC-002: secret-bearing files ----
    rule = RULE_BY_ID["RAVIS-SEC-002"]
    for _abs, rel in rel_paths:
        name = rel.name.lower()
        if any(name.endswith(sfx) for sfx in SECRET_FILE_ALLOW_SUFFIXES):
            continue
        if rel.suffix.lower() == ".pub":
            continue
        flagged = name in SECRET_FILE_BASENAMES or name.endswith(SECRET_FILE_SUFFIXES)
        if not flagged:
            low_parts = [p.lower() for p in rel.parts]
            if ".aws" in low_parts and name == "credentials":
                flagged = True
        if flagged:
            add(
                make_finding(
                    rule,
                    file=rel.as_posix(),
                    line=None,
                    evidence=rel.as_posix(),
                    message="Potential credential/secret file is present in the repository.",
                )
            )

    # ---- Per-file pattern scans ----
    sec_rule = RULE_BY_ID["RAVIS-SEC-001"]
    exec_rule = RULE_BY_ID["RAVIS-EXE-003"]
    shell_rule = RULE_BY_ID["RAVIS-EXE-004"]
    bypass_rule = RULE_BY_ID["RAVIS-AGT-005"]
    wildcard_rule = RULE_BY_ID["RAVIS-AGT-006"]
    prompt_rule = RULE_BY_ID["RAVIS-PRM-008"]
    sup_rule = RULE_BY_ID["RAVIS-SUP-011"]
    deser_rule = RULE_BY_ID["RAVIS-EXE-013"]
    tls_rule = RULE_BY_ID["RAVIS-NET-014"]
    remote_fetch_rule = RULE_BY_ID["RAVIS-SUP-015"]
    remote_code_rule = RULE_BY_ID["RAVIS-SUP-016"]
    mcp_rule = RULE_BY_ID["RAVIS-MCP-017"]
    agent_helper_rule = RULE_BY_ID["RAVIS-AGT-018"]
    log_leak_rule = RULE_BY_ID["RAVIS-PII-019"]
    trn_rule = RULE_BY_ID["RAVIS-TRN-020"]
    log_disable_rule = RULE_BY_ID["RAVIS-LOG-021"]
    ovr_rule = RULE_BY_ID["RAVIS-OVR-022"]

    for rel in sorted(texts, key=lambda p: p.as_posix()):
        text = texts[rel]
        rel_posix = rel.as_posix()
        code_like = is_code_file(rel) or is_config_file(rel)

        # RAVIS-SEC-001: secrets in any text file.
        for label, pattern in SECRET_PATTERNS:
            for m in match_lines(pattern, text):
                value = m.group(0)
                if looks_like_placeholder(value):
                    continue
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        sec_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=mask_secret(value),
                        message=f"Hardcoded {label} pattern detected.",
                    )
                )
        for m in match_lines(GENERIC_SECRET_RE, text):
            value = m.group(1)
            if looks_like_placeholder(value):
                continue
            if value.startswith("${") or "getenv" in value.lower():
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    sec_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=mask_secret(value),
                    message="Hardcoded credential-like assignment detected.",
                )
            )

        if not code_like:
            continue

        # RAVIS-EXE-003: dynamic code execution.
        for label, pattern in DYNAMIC_EXEC_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                snippet = line_snippet(text, ln)
                add(
                    make_finding(
                        exec_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=snippet,
                        message=f"Dynamic code execution via {label} detected.",
                    )
                )

        # RAVIS-EXE-004: shell execution.
        for label, pattern in SHELL_EXEC_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                snippet = line_snippet(text, ln)
                add(
                    make_finding(
                        shell_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=snippet,
                        message=f"Shell command execution via {label} detected.",
                    )
                )

        # RAVIS-AGT-005: permission bypass / never-ask settings.
        for label, pattern in AGENT_BYPASS_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                snippet = line_snippet(text, ln)
                add(
                    make_finding(
                        bypass_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=snippet,
                        message=f"Agent permission bypass ({label}) detected.",
                    )
                )

        # RAVIS-AGT-006: wildcard tool scope.
        for label, pattern in WILDCARD_TOOL_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                snippet = line_snippet(text, ln)
                add(
                    make_finding(
                        wildcard_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=snippet,
                        message=f"Wildcard/allow-all tool permission ({label}) detected.",
                    )
                )

        # RAVIS-EXE-013: insecure deserialization.
        for label, pattern in DESERIALIZATION_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        deser_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=f"Insecure deserialization via {label} detected.",
                    )
                )
        for m in match_lines(TORCH_LOAD_RE, text):
            open_idx = text.find("(", m.start())
            call = call_text_at(text, open_idx) if open_idx != -1 else ""
            if TORCH_SAFE_RE.search(call):
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    deser_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "Insecure deserialization via torch.load without "
                        "weights_only detected."
                    ),
                )
            )
        for m in match_lines(YAML_LOAD_RE, text):
            open_idx = text.find("(", m.start())
            call = call_text_at(text, open_idx) if open_idx != -1 else ""
            if YAML_SAFE_RE.search(call):
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    deser_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "Insecure deserialization via yaml.load without "
                        "SafeLoader detected."
                    ),
                )
            )

        # RAVIS-NET-014: TLS certificate verification disabled.
        for label, pattern in TLS_VERIFY_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        tls_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=f"TLS certificate verification disabled ({label}) detected.",
                    )
                )

        # RAVIS-SUP-015: mutable remote model/prompt ref or plain-HTTP asset fetch.
        for label, pattern in MUTABLE_REMOTE_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        remote_fetch_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=(
                            f"Remote model/prompt fetched from a mutable or "
                            f"unpinned reference ({label}) detected."
                        ),
                    )
                )
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            if not REMOTE_ASSET_HINT_RE.search(raw_line):
                continue
            for hm in PLAINTEXT_HTTP_RE.finditer(raw_line):
                try:
                    host = (urlsplit(hm.group(0)).hostname or "").lower()
                except ValueError:
                    host = ""
                if host in LOCAL_HTTP_HOSTS:
                    continue
                add(
                    make_finding(
                        remote_fetch_rule,
                        file=rel_posix,
                        line=idx,
                        evidence=raw_line.strip()[:120],
                        message=(
                            "Remote model/prompt asset fetched over plain HTTP "
                            "(plaintext-http-asset-fetch) detected."
                        ),
                    )
                )

        # RAVIS-SUP-016: remote code loading for models.
        for label, pattern in REMOTE_CODE_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        remote_code_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=f"Remote model code loading enabled ({label}) detected.",
                    )
                )

        # RAVIS-MCP-017: wildcard MCP/tool server bind and wildcard CORS + creds.
        lines = text.splitlines()
        for m in match_lines(WILDCARD_BIND_RE, text):
            ln = line_number(text, m.start())
            raw_line = lines[ln - 1] if 1 <= ln <= len(lines) else ""
            call = _enclosing_call(text, m.start())
            if not (
                MCP_TOOL_CONTEXT_RE.search(raw_line)
                or MCP_TOOL_CONTEXT_RE.search(call)
            ):
                continue
            add(
                make_finding(
                    mcp_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=raw_line.strip()[:120],
                    message=(
                        "MCP/tool server bound to a wildcard address "
                        "(0.0.0.0 / ::) detected."
                    ),
                )
            )
        for m in match_lines(CORS_WILDCARD_RE, text):
            call = _enclosing_call(text, m.start())
            if not CORS_CREDENTIALS_RE.search(call):
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    mcp_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "Wildcard CORS origin (allow_origins=[\"*\"]) combined with "
                        "allow_credentials=True detected."
                    ),
                )
            )

        # RAVIS-AGT-018: dynamic shell helper and wildcard tool approval config.
        for m in match_lines(SUBPROCESS_SHELL_TRUE_RE, text):
            open_idx = text.find("(", m.start())
            call = call_text_at(text, open_idx) if open_idx != -1 else ""
            if not _is_dynamic_shell_command(call):
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    agent_helper_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "Dynamic shell execution helper (shell=True with variable or "
                        "f-string command) detected."
                    ),
                )
            )
        if is_config_file(rel):
            for label, pattern in AGENT_CONFIG_APPROVAL_PATTERNS:
                for m in match_lines(pattern, text):
                    ln = line_number(text, m.start())
                    add(
                        make_finding(
                            agent_helper_rule,
                            file=rel_posix,
                            line=ln,
                            evidence=line_snippet(text, ln),
                            message=(
                                f"Wildcard or bypassed tool approval in agent config "
                                f"({label}) detected."
                            ),
                        )
                    )

        # RAVIS-PII-019: raw prompt / PII / credential payload written to logs.
        for m in match_lines(LOG_SINK_RE, text):
            open_idx = text.find("(", m.start())
            call = call_text_at(text, open_idx, limit=1200) if open_idx != -1 else ""
            if not call:
                continue
            if not (
                SENSITIVE_LOG_KEY_RE.search(call)
                or SENSITIVE_LOG_INTERP_RE.search(call)
                or SENSITIVE_LOG_ARG_RE.search(call)
            ):
                continue
            ln = line_number(text, m.start())
            add(
                make_finding(
                    log_leak_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "Log/print call writes a prompt, message payload, credential, "
                        "or PII field directly to logs."
                    ),
                )
            )

        # RAVIS-TRN-020: AI-content provenance marker explicitly disabled or stripped.
        for label, pattern in PROVENANCE_DISABLED_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        trn_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=(
                            "AI-content disclosure/provenance marker switched off "
                            f"({label}) detected."
                        ),
                    )
                )

        # RAVIS-LOG-021: audit logging disabled or discarded immediately.
        for label, pattern in AUDIT_LOG_DISABLED_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        log_disable_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=(
                            f"Audit logging disabled or discarded ({label}) detected."
                        ),
                    )
                )

        # RAVIS-OVR-022: human-oversight (human-in-the-loop) bypass flags.
        for label, pattern in OVERSIGHT_BYPASS_PATTERNS:
            for m in match_lines(pattern, text):
                ln = line_number(text, m.start())
                add(
                    make_finding(
                        ovr_rule,
                        file=rel_posix,
                        line=ln,
                        evidence=line_snippet(text, ln),
                        message=f"Human-oversight bypass flag ({label}) detected.",
                    )
                )

    # ---- RAVIS-TRN-020: media-generation pipeline with no provenance signal ----
    for rel in sorted(texts, key=lambda p: p.as_posix()):
        if not is_code_file(rel):
            continue
        text = texts[rel]
        if not AI_GENERATION_CALL_RE.search(text):
            continue
        if PROVENANCE_SIGNAL_RE.search(text):
            continue
        rel_posix = rel.as_posix()
        for m in match_lines(EXTERNAL_PUBLISH_CALL_RE, text):
            ln = line_number(text, m.start())
            add(
                make_finding(
                    trn_rule,
                    file=rel_posix,
                    line=ln,
                    evidence=line_snippet(text, ln),
                    message=(
                        "AI generation pipeline publishes externally with no AI "
                        "disclosure, watermark, provenance, or C2PA signal in the file."
                    ),
                )
            )

    # ---- Project-level context ----
    ai_project = False
    agent_project = False
    has_audit_signal = False
    has_approval_signal = False
    has_disclosure = False
    has_security_md = False
    ai_evidence_file: str | None = None

    for rel, text in texts.items():
        rel_posix = rel.as_posix()
        if rel.name.lower() == "security.md":
            has_security_md = True
        if is_doc_file(rel) and DISCLOSURE_RE.search(text):
            has_disclosure = True
        if not (is_code_file(rel) or is_config_file(rel)):
            continue
        if AI_IMPORT_RE.search(text):
            ai_project = True
            ai_evidence_file = ai_evidence_file or rel_posix
        if AGENT_HINT_RE.search(text):
            agent_project = True
        if AUDIT_KEYWORD_RE.search(text):
            has_audit_signal = True
        if APPROVAL_KEYWORD_RE.search(text):
            has_approval_signal = True

    # AI dependency manifests also mark an AI project.
    for rel, text in texts.items():
        name = rel.name.lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            for line in text.splitlines():
                pkg = _requirement_name(line)
                if pkg in AI_PY_PACKAGES:
                    ai_project = True
                    ai_evidence_file = ai_evidence_file or rel.as_posix()
        elif name == "package.json":
            try:
                data = json.loads(text)
            except (ValueError, TypeError):
                data = None
            if isinstance(data, dict):
                deps = {}
                for key in ("dependencies", "devDependencies", "optionalDependencies"):
                    if isinstance(data.get(key), dict):
                        deps.update(data[key])
                if any(pkg in AI_JS_PACKAGES for pkg in deps):
                    ai_project = True
                    ai_evidence_file = ai_evidence_file or rel.as_posix()
        elif name == "pyproject.toml":
            for pkg in AI_PY_PACKAGES:
                if re.search(rf"""["']{re.escape(pkg)}(?:\s|\[|["'<>=~!;])""", text):
                    ai_project = True
                    ai_evidence_file = ai_evidence_file or rel.as_posix()
                    break

    # Prompt files also count as an AI project signal and are checked for guardrails.
    for rel in sorted(texts, key=lambda p: p.as_posix()):
        if not is_prompt_file(rel):
            continue
        ai_project = True
        ai_evidence_file = ai_evidence_file or rel.as_posix()
        text = texts[rel]
        if not GUARDRAIL_RE.search(text):
            add(
                make_finding(
                    prompt_rule,
                    file=rel.as_posix(),
                    line=1,
                    evidence=line_snippet(text, 1) or rel.as_posix(),
                    message=(
                        "Prompt file has no untrusted-input delimiter or "
                        "instruction-not-to-follow hint."
                    ),
                )
            )

    if ai_project and agent_project and not has_approval_signal:
        rule = RULE_BY_ID["RAVIS-HUM-007"]
        add(
            make_finding(
                rule,
                file=ai_evidence_file,
                line=None,
                evidence="no approval/confirmation/human-oversight keyword in code or config",
                message=(
                    "Agent tool usage was detected but no human-approval or "
                    "kill-switch signal was found."
                ),
            )
        )

    if ai_project and not has_audit_signal:
        rule = RULE_BY_ID["RAVIS-LOG-009"]
        add(
            make_finding(
                rule,
                file=ai_evidence_file,
                line=None,
                evidence="no audit/logging/tracing keyword in code or config",
                message=(
                    "AI usage was detected but no audit-logging or tracing signal was found."
                ),
            )
        )

    if ai_project and not has_disclosure:
        rule = RULE_BY_ID["RAVIS-DSC-010"]
        add(
            make_finding(
                rule,
                file=ai_evidence_file,
                line=None,
                evidence="no AI disclosure/transparency notice found in docs",
                message=(
                    "AI usage was detected but no AI-interaction disclosure "
                    "(Art. 50) was found in documentation."
                ),
            )
        )

    if ai_project and not has_security_md:
        rule = RULE_BY_ID["RAVIS-GOV-012"]
        add(
            make_finding(
                rule,
                file=ai_evidence_file,
                line=None,
                evidence="no SECURITY.md found in the repository",
                message=(
                    "AI project has no SECURITY.md vulnerability disclosure route."
                ),
            )
        )

    # ---- RAVIS-SUP-011: unpinned AI dependencies ----
    for rel in sorted(texts, key=lambda p: p.as_posix()):
        name = rel.name.lower()
        text = texts[rel]
        rel_posix = rel.as_posix()
        if name.startswith("requirements") and name.endswith(".txt"):
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                cleaned = raw_line.split("#", 1)[0].strip()
                if not cleaned or cleaned.startswith(("-", "--")):
                    continue
                pkg = _requirement_name(cleaned)
                if pkg in AI_PY_PACKAGES and "==" not in cleaned:
                    add(
                        make_finding(
                            sup_rule,
                            file=rel_posix,
                            line=idx,
                            evidence=cleaned[:120],
                            message=f"AI dependency '{pkg}' is not pinned with '=='.",
                        )
                    )
        elif name == "package.json":
            try:
                data = json.loads(text)
            except (ValueError, TypeError):
                data = None
            if isinstance(data, dict):
                for key in ("dependencies", "devDependencies", "optionalDependencies"):
                    deps = data.get(key)
                    if not isinstance(deps, dict):
                        continue
                    for pkg, ver in deps.items():
                        if pkg not in AI_JS_PACKAGES:
                            continue
                        if isinstance(ver, str) and not re.match(r"^\d", ver.strip()):
                            ln = _find_line(text, f'"{pkg}"')
                            add(
                                make_finding(
                                    sup_rule,
                                    file=rel_posix,
                                    line=ln,
                                    evidence=f'"{pkg}": "{ver}"',
                                    message=f"AI dependency '{pkg}' uses a floating version range.",
                                )
                            )
        elif name == "pyproject.toml":
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                m = re.match(
                    r"""^\s*["']([A-Za-z0-9][A-Za-z0-9._-]*)((?:\[[^\]]*\])?[^"']*)["']""",
                    raw_line,
                )
                if not m:
                    continue
                pkg = _normalize_pkg(m.group(1))
                if pkg in AI_PY_PACKAGES and "==" not in raw_line:
                    add(
                        make_finding(
                            sup_rule,
                            file=rel_posix,
                            line=idx,
                            evidence=raw_line.strip()[:120],
                            message=f"AI dependency '{pkg}' is not pinned with '=='.",
                        )
                    )

    _sort_files_findings(findings)
    _sort_files_findings(suppressed)
    _assign_fingerprints(findings, line_map)
    _assign_fingerprints(suppressed, line_map)

    return ScanResult(
        target=str(target),
        scanned_files=len(texts),
        ai_project=ai_project,
        agent_project=agent_project,
        findings=findings,
        suppressed=suppressed,
    )


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _requirement_name(line: str) -> str:
    cleaned = line.split("#", 1)[0].strip()
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", cleaned)
    if not m:
        return ""
    return _normalize_pkg(m.group(1))


def _find_line(text: str, needle: str) -> int | None:
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return None


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _finding_block_lines(f: Finding, *, suppressed_label: str | None = None) -> list[str]:
    lines: list[str] = []
    lines.append(
        f"[{f.priority}] {f.rule_id} · {f.title} — checklist {f.checklist_id}"
    )
    if f.file:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        lines.append(f"    file: {loc}")
    if suppressed_label is not None:
        lines.append(f"    suppressed by: {suppressed_label}")
    lines.append(f"    evidence: {f.evidence}")
    lines.append(f"    refs: {'; '.join(f.refs)}")
    lines.append(f"    fix: {f.remediation}")
    lines.append("")
    return lines


def render_text(
    result: ScanResult, show_ignored: bool = False, show_baseline: bool = False
) -> str:
    summary = result.summary()
    by = summary["by_priority"]
    lines: list[str] = []
    lines.append(
        f"{TOOL_NAME} v{TOOL_VERSION} — static EU AI Act & agentic-AI security heuristics"
    )
    lines.append(
        f"Target: {result.target} ({result.scanned_files} text files scanned · "
        f"AI project: {'yes' if result.ai_project else 'no'} · "
        f"Agent project: {'yes' if result.agent_project else 'no'})"
    )
    lines.append(
        f"Summary: {summary['total']} finding(s) — P0: {by['P0']}, P1: {by['P1']}, "
        f"P2: {by['P2']} · suppressed: {summary['suppressed']} · "
        f"baselined: {summary['baselined']}"
    )
    lines.append("")
    if not result.findings:
        if summary["suppressed"] or summary["baselined"]:
            lines.append(
                f"No active heuristic findings ({summary['suppressed']} suppressed, "
                f"{summary['baselined']} baselined). This does not certify compliance."
            )
        else:
            lines.append("No heuristic findings. This does not certify compliance.")
    else:
        for f in result.findings:
            lines.extend(_finding_block_lines(f))
    if show_ignored and result.suppressed:
        lines.append(f"Suppressed findings ({len(result.suppressed)}):")
        lines.append("")
        for f in result.suppressed:
            lines.extend(
                _finding_block_lines(f, suppressed_label=f.suppression or "suppressed")
            )
    if show_baseline and result.baselined:
        lines.append(f"Baselined findings ({len(result.baselined)}):")
        lines.append("")
        for f in result.baselined:
            lines.extend(
                _finding_block_lines(
                    f, suppressed_label=f"baseline: {f.fingerprint or 'match'}"
                )
            )
    lines.append(
        "Heuristic static check only — not legal advice. Complete checklist-v0.1.md "
        "for full coverage."
    )
    return "\n".join(lines) + "\n"


def render_markdown(
    result: ScanResult, show_ignored: bool = False, show_baseline: bool = False
) -> str:
    summary = result.summary()
    by = summary["by_priority"]
    out: list[str] = []
    out.append("# RAVIS Scan Report")
    out.append("")
    out.append(f"- **Tool:** {TOOL_NAME} v{TOOL_VERSION}")
    out.append(f"- **Target:** `{result.target}`")
    out.append(f"- **Files scanned:** {result.scanned_files}")
    out.append(f"- **AI project detected:** {'yes' if result.ai_project else 'no'}")
    out.append(f"- **Agent project detected:** {'yes' if result.agent_project else 'no'}")
    out.append(
        f"- **Findings:** {summary['total']} (P0: {by['P0']} · P1: {by['P1']} · P2: {by['P2']})"
    )
    out.append(f"- **Suppressed (ignored):** {summary['suppressed']}")
    out.append(f"- **Baselined (known):** {summary['baselined']}")
    out.append("")

    def _loc(f: Finding) -> str:
        return f"`{f.file}:{f.line}`" if f.file and f.line else (
            f"`{f.file}`" if f.file else "—"
        )

    if not result.findings:
        if summary["suppressed"] or summary["baselined"]:
            out.append(
                f"No active heuristic findings ({summary['suppressed']} suppressed, "
                f"{summary['baselined']} baselined). This does not certify compliance."
            )
        else:
            out.append("No heuristic findings. This does not certify compliance.")
    else:
        out.append("| Priority | Rule | Checklist | Location | Finding |")
        out.append("| --- | --- | --- | --- | --- |")
        for f in result.findings:
            out.append(
                f"| {f.priority} | {f.rule_id} | {f.checklist_id} | {_loc(f)} | {f.title} |"
            )
        out.append("")
        out.append("## Findings")
        out.append("")
        for f in result.findings:
            out.append(f"### [{f.priority}] {f.rule_id} — {f.title}")
            out.append("")
            out.append(
                f"- **Checklist:** {f.checklist_id} — {f.checklist_question} "
                f"({f.checklist_section})"
            )
            if f.file:
                out.append(f"- **Location:** {_loc(f)}")
            out.append(f"- **Evidence:** `{f.evidence}`")
            out.append(f"- **Refs:** {'; '.join(f.refs)}")
            out.append(f"- **Remediation:** {f.remediation}")
            out.append("")
    if show_ignored and result.suppressed:
        out.append("## Suppressed findings")
        out.append("")
        out.append(
            "| Priority | Rule | Checklist | Location | Finding | Suppressed by |"
        )
        out.append("| --- | --- | --- | --- | --- | --- |")
        for f in result.suppressed:
            sup = (f.suppression or "suppressed").replace("|", "\\|")
            out.append(
                f"| {f.priority} | {f.rule_id} | {f.checklist_id} | {_loc(f)} | "
                f"{f.title} | {sup} |"
            )
        out.append("")
    if show_baseline and result.baselined:
        out.append("## Baselined findings")
        out.append("")
        out.append("| Priority | Rule | Checklist | Location | Finding | Fingerprint |")
        out.append("| --- | --- | --- | --- | --- | --- |")
        for f in result.baselined:
            out.append(
                f"| {f.priority} | {f.rule_id} | {f.checklist_id} | {_loc(f)} | "
                f"{f.title} | `{f.fingerprint}` |"
            )
        out.append("")
    out.append(
        "> Heuristic static check only — not legal advice. Complete "
        "`checklist-v0.1.md` for full coverage."
    )
    return "\n".join(out) + "\n"


def _ref_buckets(refs: list[str]) -> dict[str, list[str]]:
    """Group references for SARIF properties (EU AI Act / OWASP / ISO / other)."""
    return {
        "euAiAct": [r for r in refs if "EU AI Act" in r],
        "owasp": [r for r in refs if "OWASP" in r],
        "iso": [r for r in refs if "ISO" in r],
        "other": [
            r
            for r in refs
            if "EU AI Act" not in r and "OWASP" not in r and "ISO" not in r
        ],
    }


def _sarif_rule_name(rule: Rule) -> str:
    words = re.findall(r"[A-Za-z0-9]+", rule.title)
    return "".join(w[:1].upper() + w[1:] for w in words) or rule.id


def sarif_rule_descriptor(rule: Rule) -> dict[str, object]:
    item = CHECKLIST_ITEMS[rule.checklist_id]
    buckets = _ref_buckets(list(rule.refs))
    help_text = (
        f"Checklist {rule.checklist_id}: {item['question']}\n"
        f"Section: {item['section']}\n"
        f"References: {'; '.join(rule.refs)}\n"
        f"Remediation: {rule.remediation}"
    )
    help_md = (
        f"**Checklist {rule.checklist_id}** — {item['question']}  \n"
        f"**Section:** {item['section']}  \n"
        f"**References:** {'; '.join(rule.refs)}  \n"
        f"**Remediation:** {rule.remediation}"
    )
    return {
        "id": rule.id,
        "name": _sarif_rule_name(rule),
        "shortDescription": {"text": rule.title},
        "fullDescription": {
            "text": (
                f"{rule.title}. Checklist {rule.checklist_id}: "
                f"{item['question']} ({item['section']})"
            )
        },
        "help": {"text": help_text, "markdown": help_md},
        "helpUri": SARIF_CHECKLIST_URI,
        "defaultConfiguration": {
            "level": SARIF_LEVEL_BY_PRIORITY.get(rule.priority, "note")
        },
        "properties": {
            "priority": rule.priority,
            "checklistId": rule.checklist_id,
            "checklistSection": item["section"],
            "checklistQuestion": item["question"],
            "references": list(rule.refs),
            "euAiAct": buckets["euAiAct"],
            "owasp": buckets["owasp"],
            "iso": buckets["iso"],
            "remediation": rule.remediation,
            "ruleKind": rule.kind,
            "tags": ["security", "ai-security", "eu-ai-act", "owasp", rule.priority],
        },
    }


def _sarif_result(finding: Finding) -> dict[str, object]:
    rule = RULE_BY_ID[finding.rule_id]
    buckets = _ref_buckets(list(finding.refs))
    message = (
        f"[{finding.priority}] {finding.title} — checklist {finding.checklist_id}: "
        f"{finding.message} Evidence: {finding.evidence} "
        f"Remediation: {finding.remediation}"
    )
    entry: dict[str, object] = {
        "ruleId": finding.rule_id,
        "ruleIndex": RULE_INDEX[finding.rule_id],
        "kind": "fail",
        "level": SARIF_LEVEL_BY_PRIORITY.get(finding.priority, "note"),
        "message": {"text": message},
        "partialFingerprints": {
            "ravisRuleLocation/v1": (
                f"{finding.rule_id}:{finding.file or ''}:{finding.line or 0}"
            ),
            "ravisFingerprint/v1": finding.fingerprint or "",
        },
        "properties": {
            "priority": finding.priority,
            "checklistId": finding.checklist_id,
            "checklistSection": finding.checklist_section,
            "checklistQuestion": finding.checklist_question,
            "references": list(finding.refs),
            "euAiAct": buckets["euAiAct"],
            "owasp": buckets["owasp"],
            "iso": buckets["iso"],
            "remediation": finding.remediation,
            "ruleKind": finding.kind,
            "title": finding.title,
            "tags": [
                "security",
                "ai-security",
                "eu-ai-act",
                "owasp",
                finding.priority,
            ],
        },
    }
    if finding.suppressed:
        entry["suppressions"] = [
            {
                "kind": (
                    "inSource"
                    if (finding.suppression or "").startswith("inline")
                    else "external"
                ),
                "justification": finding.suppression or "suppressed",
            }
        ]
    elif finding.baselined:
        entry["suppressions"] = [
            {
                "kind": "external",
                "justification": f"baseline: {finding.fingerprint}",
            }
        ]
    if finding.file:
        region: dict[str, object] = {
            "startLine": finding.line if finding.line and finding.line > 0 else 1
        }
        if finding.evidence:
            region["snippet"] = {"text": finding.evidence}
        entry["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file.replace(os.sep, "/")},
                    "region": region,
                }
            }
        ]
    return entry


def render_sarif(
    result: ScanResult, show_ignored: bool = False, show_baseline: bool = False
) -> str:
    """Render the scan result as valid SARIF 2.1.0 JSON (GitHub Code Scanning)."""
    summary = result.summary()
    by = summary["by_priority"]
    results = [_sarif_result(f) for f in result.findings]
    if show_ignored:
        results.extend(_sarif_result(f) for f in result.suppressed)
    if show_baseline:
        results.extend(_sarif_result(f) for f in result.baselined)
    run: dict[str, object] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "fullName": "RAVIS Scan — EU AI Act & Agentic AI Security Scanner",
                "version": TOOL_VERSION,
                "semanticVersion": TOOL_VERSION,
                "informationUri": SARIF_INFORMATION_URI,
                "rules": [sarif_rule_descriptor(r) for r in RULES],
            }
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "commandLine": f"ravis_scan.py {result.target} --format sarif",
            }
        ],
        "results": results,
        "properties": {
            "target": result.target,
            "scannedFiles": result.scanned_files,
            "aiProject": result.ai_project,
            "agentProject": result.agent_project,
            "findingsTotal": summary["total"],
            "findingsP0": by["P0"],
            "findingsP1": by["P1"],
            "findingsP2": by["P2"],
            "suppressedTotal": summary["suppressed"],
            "baselinedTotal": summary["baselined"],
        },
    }
    sarif: dict[str, object] = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# EU AI Act article summary (v0.6.0)
# ---------------------------------------------------------------------------

EU_ACT_REF_PREFIX = "EU AI Act"
EU_ARTICLE_TOKEN_RE = re.compile(r"\bArt\.\s*(\d+)")


def eu_ai_act_articles(refs: Iterable[str]) -> list[int]:
    """Extract base EU AI Act article numbers from a finding's reference strings.

    Handles ``Art. 14, 15`` (continuation), ``Art. 12, Art. 26(6)`` (repeated
    keyword), ``Art. 50(2)`` (paragraph suffix) and ``Art. 11 + Annex IV`` (trailing
    annex, ignored).
    """
    articles: set[int] = set()
    for ref in refs:
        if EU_ACT_REF_PREFIX not in ref:
            continue
        body = ref.split(EU_ACT_REF_PREFIX, 1)[1].split("+", 1)[0]
        current: int | None = None
        for part in body.split(","):
            found = [int(x) for x in EU_ARTICLE_TOKEN_RE.findall(part)]
            if found:
                articles.update(found)
                current = found[-1]
            else:
                m = re.match(r"\s*(\d+)", part)
                if m and current is not None:
                    articles.add(int(m.group(1)))
    return sorted(articles)


def article_summary_data(result: ScanResult) -> dict[str, object]:
    """Aggregate active findings by EU AI Act article and by priority."""
    articles: dict[int, dict[str, object]] = {}
    grouped: dict[str, dict[str, dict[str, object]]] = {"P0": {}, "P1": {}, "P2": {}}
    unmapped = 0
    for f in result.findings:
        arts = eu_ai_act_articles(f.refs)
        if not arts:
            unmapped += 1
        else:
            for art in arts:
                bucket = articles.setdefault(
                    art,
                    {
                        "article": f"Art. {art}",
                        "P0": 0,
                        "P1": 0,
                        "P2": 0,
                        "total": 0,
                        "rules": [],
                    },
                )
                bucket[f.priority] = int(bucket.get(f.priority, 0)) + 1
                bucket["total"] = int(bucket["total"]) + 1
        slot = grouped.setdefault(f.priority, {}).setdefault(
            f.rule_id, {"count": 0, "articles": set()}
        )
        slot["count"] = int(slot["count"]) + 1
        slot["articles"].update(arts)  # type: ignore[union-attr]
    ordered: list[dict[str, object]] = []
    for art in sorted(articles):
        bucket = articles[art]
        rules = bucket["rules"]
        assert isinstance(rules, list)
        for f in result.findings:
            if art in eu_ai_act_articles(f.refs) and f.rule_id not in rules:
                rules.append(f.rule_id)
        rules.sort(key=lambda rid: RULE_INDEX.get(rid, 999))
        ordered.append(bucket)
    return {
        "articles": ordered,
        "by_priority": grouped,
        "unmapped": unmapped,
    }


def render_article_summary(
    result: ScanResult, show_ignored: bool = False, show_baseline: bool = False
) -> str:
    """Render an EU AI Act article x priority roll-up (audit readiness view)."""
    summary = result.summary()
    by = summary["by_priority"]
    data = article_summary_data(result)
    articles = data["articles"]
    grouped = data["by_priority"]
    assert isinstance(articles, list) and isinstance(grouped, dict)
    lines: list[str] = []
    lines.append(
        f"{TOOL_NAME} v{TOOL_VERSION} — EU AI Act article summary (audit readiness view)"
    )
    lines.append(
        f"Target: {result.target} ({result.scanned_files} text files scanned · "
        f"AI project: {'yes' if result.ai_project else 'no'} · "
        f"Agent project: {'yes' if result.agent_project else 'no'})"
    )
    lines.append(
        f"Active findings: {summary['total']} — P0: {by['P0']}, P1: {by['P1']}, "
        f"P2: {by['P2']} · suppressed: {summary['suppressed']} · "
        f"baselined: {summary['baselined']}"
    )
    lines.append("")
    if not articles:
        lines.append("No active finding maps to an EU AI Act article.")
    else:
        lines.append(
            f"EU AI Act articles with active findings ({len(articles)}): "
            + ", ".join(str(b["article"]) for b in articles)
        )
        lines.append("")
        lines.append("| Article | P0 | P1 | P2 | Total | Rules |")
        lines.append("| --- | ---: | ---: | ---: | ---: | --- |")
        for b in articles:
            rules = b["rules"]
            assert isinstance(rules, list)
            lines.append(
                f"| {b['article']} | {b['P0']} | {b['P1']} | {b['P2']} | "
                f"{b['total']} | {', '.join(rules)} |"
            )
    lines.append("")
    lines.append("Priority breakdown:")
    for priority in ("P0", "P1", "P2"):
        entries = grouped.get(priority, {})
        if not entries:
            lines.append(f"  {priority}: 0 finding(s)")
            continue
        total = sum(int(e["count"]) for e in entries.values())
        parts: list[str] = []
        for rid in sorted(entries, key=lambda r: RULE_INDEX.get(r, 999)):
            entry = entries[rid]
            arts = sorted(entry["articles"])  # type: ignore[arg-type]
            where = ", ".join(f"Art. {a}" for a in arts) or "no EU article"
            parts.append(f"{rid} ×{entry['count']} ({where})")
        lines.append(f"  {priority}: {total} finding(s) — " + "; ".join(parts))
    lines.append(f"Findings outside EU AI Act articles: {data['unmapped']}")
    if show_ignored and result.suppressed:
        lines.append(f"Suppressed findings not counted above: {len(result.suppressed)}")
    if show_baseline and result.baselined:
        lines.append(f"Baselined findings not counted above: {len(result.baselined)}")
    lines.append(
        "Heuristic static check only — not legal advice. Complete checklist-v0.1.md "
        "for full coverage."
    )
    return "\n".join(lines) + "\n"


def render_rules_text() -> str:
    out: list[str] = []
    out.append(f"{TOOL_NAME} v{TOOL_VERSION} — {len(RULES)} rules")
    out.append("")
    for r in RULES:
        item = CHECKLIST_ITEMS[r.checklist_id]
        out.append(
            f"{r.id} [{r.priority}] {r.title}\n"
            f"    checklist: {r.checklist_id} — {item['question']} ({item['section']})\n"
            f"    refs: {'; '.join(r.refs)}"
        )
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ravis_scan.py",
        description=(
            "RAVIS static scanner v0.6 — heuristic EU AI Act & agentic-AI security "
            "checks mapped to checklist-v0.1.md (52 items). Not legal advice."
        ),
    )
    parser.add_argument("target", nargs="?", help="directory to scan")
    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif", "article-summary"],
        default="text",
        help=(
            "output format: text, json, markdown, sarif (SARIF 2.1.0), or "
            "article-summary (EU AI Act article x priority roll-up) (default: text)"
        ),
    )
    parser.add_argument(
        "--article-summary",
        action="store_true",
        help=(
            "print an EU AI Act article x priority roll-up of the current findings "
            "(same as --format article-summary)"
        ),
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="write the report to FILE instead of stdout (e.g. ravis-results.sarif)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["p0", "p1", "none"],
        default="p0",
        help="exit 1 when a finding at this priority or higher exists (default: p0)",
    )
    parser.add_argument(
        "--show-ignored",
        action="store_true",
        help=(
            "include suppressed (ignored) findings in the report instead of only "
            "counting them in the summary"
        ),
    )
    parser.add_argument(
        "--baseline",
        metavar="FILE",
        default=None,
        help=(
            "suppress findings whose fingerprints are recorded in baseline FILE so "
            "only new findings count toward --fail-on"
        ),
    )
    parser.add_argument(
        "--save-baseline",
        metavar="FILE",
        default=None,
        help="write a JSON baseline manifest of current finding fingerprints to FILE",
    )
    parser.add_argument(
        "--show-baseline",
        action="store_true",
        help=(
            "include findings suppressed by --baseline in the report instead of only "
            "counting them in the summary"
        ),
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="list the scanner rules and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {TOOL_VERSION}",
    )
    return parser


def should_fail(result: ScanResult, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "p0":
        return any(f.priority == "P0" for f in result.findings)
    # p1 -> fail on P0 or P1
    return any(f.priority in ("P0", "P1") for f in result.findings)


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.list_rules:
        sys.stdout.write(render_rules_text())
        return 0

    if not args.target:
        parser.error("the following arguments are required: target")

    target = Path(args.target)
    try:
        result = scan_path(target)
    except FileNotFoundError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    if args.baseline:
        try:
            baseline_fps = load_baseline(Path(args.baseline))
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2
        apply_baseline(result, baseline_fps)

    if args.save_baseline:
        try:
            save_baseline(Path(args.save_baseline), result)
        except OSError as exc:
            sys.stderr.write(f"error: cannot write baseline file: {exc}\n")
            return 2
        sys.stderr.write(
            f"{TOOL_NAME}: wrote baseline manifest "
            f"({len(baseline_fingerprints(result))} fingerprint(s)) to {args.save_baseline}\n"
        )

    fmt = "article-summary" if args.article_summary else args.format
    if fmt == "json":
        payload = (
            json.dumps(
                result.to_dict(
                    show_ignored=args.show_ignored,
                    show_baseline=args.show_baseline,
                ),
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    elif fmt == "sarif":
        payload = render_sarif(
            result,
            show_ignored=args.show_ignored,
            show_baseline=args.show_baseline,
        )
    elif fmt == "markdown":
        payload = render_markdown(
            result,
            show_ignored=args.show_ignored,
            show_baseline=args.show_baseline,
        )
    elif fmt == "article-summary":
        payload = render_article_summary(
            result,
            show_ignored=args.show_ignored,
            show_baseline=args.show_baseline,
        )
    else:
        payload = render_text(
            result,
            show_ignored=args.show_ignored,
            show_baseline=args.show_baseline,
        )

    if args.output:
        out_path = Path(args.output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"error: cannot write output file: {exc}\n")
            return 2
        sys.stderr.write(
            f"{TOOL_NAME}: wrote {fmt} report to {out_path}\n"
        )
    else:
        sys.stdout.write(payload)

    return 1 if should_fail(result, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
