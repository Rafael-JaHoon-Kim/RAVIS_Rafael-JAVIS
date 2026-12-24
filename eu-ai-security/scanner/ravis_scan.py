#!/usr/bin/env python3
"""RAVIS Scan v0.3 — zero-dependency heuristic static scanner.

Maps a small set of static checks on a repository to the RAVIS
EU AI Act & Agentic AI Security Checklist (checklist-v0.1.md, 52 items).

Usage:
    python3 ravis_scan.py <target_dir> [--format text|json|markdown|sarif]
                          [--output FILE] [--fail-on p0|p1|none] [--list-rules]

This is a heuristic static check, not legal advice and not a security guarantee.
Only the Python 3 standard library is used.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

TOOL_NAME = "ravis-scan"
TOOL_VERSION = "0.3.0"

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

    def to_dict(self) -> dict[str, object]:
        return {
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
        }


@dataclass
class ScanResult:
    target: str
    scanned_files: int
    ai_project: bool
    agent_project: bool
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict[str, object]:
        by_priority = {"P0": 0, "P1": 0, "P2": 0}
        for f in self.findings:
            by_priority[f.priority] = by_priority.get(f.priority, 0) + 1
        return {
            "total": len(self.findings),
            "by_priority": by_priority,
            "rules_triggered": sorted({f.rule_id for f in self.findings}),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "scanned_files": self.scanned_files,
            "ai_project": self.ai_project,
            "agent_project": self.agent_project,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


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
    seen: set[tuple[str, str | None, int | None]] = set()

    def add(f: Finding) -> None:
        key = (f.rule_id, f.file, f.line)
        if key in seen:
            return
        seen.add(key)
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

    findings.sort(
        key=lambda f: (
            PRIORITY_ORDER.get(f.priority, 9),
            f.rule_id,
            f.file or "",
            f.line or 0,
        )
    )

    return ScanResult(
        target=str(target),
        scanned_files=len(texts),
        ai_project=ai_project,
        agent_project=agent_project,
        findings=findings,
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


def render_text(result: ScanResult) -> str:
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
        f"Summary: {summary['total']} finding(s) — P0: {by['P0']}, P1: {by['P1']}, P2: {by['P2']}"
    )
    lines.append("")
    if not result.findings:
        lines.append("No heuristic findings. This does not certify compliance.")
    else:
        for f in result.findings:
            lines.append(
                f"[{f.priority}] {f.rule_id} · {f.title} — checklist {f.checklist_id}"
            )
            if f.file:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                lines.append(f"    file: {loc}")
            lines.append(f"    evidence: {f.evidence}")
            lines.append(f"    refs: {'; '.join(f.refs)}")
            lines.append(f"    fix: {f.remediation}")
            lines.append("")
    lines.append(
        "Heuristic static check only — not legal advice. Complete checklist-v0.1.md "
        "for full coverage."
    )
    return "\n".join(lines) + "\n"


def render_markdown(result: ScanResult) -> str:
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
    out.append("")
    if not result.findings:
        out.append("No heuristic findings. This does not certify compliance.")
    else:
        out.append("| Priority | Rule | Checklist | Location | Finding |")
        out.append("| --- | --- | --- | --- | --- |")
        for f in result.findings:
            loc = f"`{f.file}:{f.line}`" if f.file and f.line else (
                f"`{f.file}`" if f.file else "—"
            )
            out.append(
                f"| {f.priority} | {f.rule_id} | {f.checklist_id} | {loc} | {f.title} |"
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
                loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
                out.append(f"- **Location:** {loc}")
            out.append(f"- **Evidence:** `{f.evidence}`")
            out.append(f"- **Refs:** {'; '.join(f.refs)}")
            out.append(f"- **Remediation:** {f.remediation}")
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
            )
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


def render_sarif(result: ScanResult) -> str:
    """Render the scan result as valid SARIF 2.1.0 JSON (GitHub Code Scanning)."""
    summary = result.summary()
    by = summary["by_priority"]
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
        "results": [_sarif_result(f) for f in result.findings],
        "properties": {
            "target": result.target,
            "scannedFiles": result.scanned_files,
            "aiProject": result.ai_project,
            "agentProject": result.agent_project,
            "findingsTotal": summary["total"],
            "findingsP0": by["P0"],
            "findingsP1": by["P1"],
            "findingsP2": by["P2"],
        },
    }
    sarif: dict[str, object] = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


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
            "RAVIS static scanner v0.3 — heuristic EU AI Act & agentic-AI security "
            "checks mapped to checklist-v0.1.md (52 items). Not legal advice."
        ),
    )
    parser.add_argument("target", nargs="?", help="directory to scan")
    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif"],
        default="text",
        help="output format: text, json, markdown, or sarif (SARIF 2.1.0) (default: text)",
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

    if args.format == "json":
        payload = json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"
    elif args.format == "sarif":
        payload = render_sarif(result)
    elif args.format == "markdown":
        payload = render_markdown(result)
    else:
        payload = render_text(result)

    if args.output:
        out_path = Path(args.output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"error: cannot write output file: {exc}\n")
            return 2
        sys.stderr.write(
            f"{TOOL_NAME}: wrote {args.format} report to {out_path}\n"
        )
    else:
        sys.stdout.write(payload)

    return 1 if should_fail(result, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
