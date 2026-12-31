# RAVIS Scanner — `ravis_scan.py` (v0.6.0)

A **zero-dependency, Python 3 standard-library-only** static scanner that maps a
repository to the **RAVIS EU AI Act & Agentic AI Security Checklist v0.1**
([`../checklist-v0.1.md`](../checklist-v0.1.md), 52 items).

> **Heuristic static check only — not legal advice, not a security guarantee, not a
> compliance certification.** It looks for common signals and missing documents; it
> cannot understand intent or prove absence of risk. Use it as a fast first pass, then
> complete the checklist by hand.

---

## Quick start (no install)

Requires **Python 3.9+**. No packages, no API keys, no network.

```bash
# Scan the current repository (text report)
python3 eu-ai-security/scanner/ravis_scan.py .

# Machine-readable JSON for CI
python3 eu-ai-security/scanner/ravis_scan.py path/to/your-ai-project --format json --fail-on p0

# Markdown report (for a PR comment or an issue)
python3 eu-ai-security/scanner/ravis_scan.py path/to/your-ai-project --format markdown

# SARIF 2.1.0 for GitHub Code Scanning (Security tab) — write to a file
python3 eu-ai-security/scanner/ravis_scan.py . --format sarif --output ravis-results.sarif --fail-on p0

# Show findings that were suppressed by .ravisignore or inline comments
python3 eu-ai-security/scanner/ravis_scan.py . --show-ignored

# Baseline: record current findings, then gate CI only on NEW findings
python3 eu-ai-security/scanner/ravis_scan.py . --save-baseline ravis-baseline.json --fail-on none
python3 eu-ai-security/scanner/ravis_scan.py . --baseline ravis-baseline.json --fail-on p0
python3 eu-ai-security/scanner/ravis_scan.py . --baseline ravis-baseline.json --show-baseline

# EU AI Act article x priority roll-up (audit readiness view)
python3 eu-ai-security/scanner/ravis_scan.py . --article-summary

# List the rules and their checklist mapping
python3 eu-ai-security/scanner/ravis_scan.py --list-rules
```

### CLI

```text
python3 ravis_scan.py <target_dir> [--format text|json|markdown|sarif|article-summary]
                      [--output FILE] [--fail-on p0|p1|none]
                      [--show-ignored] [--show-baseline]
                      [--baseline FILE] [--save-baseline FILE]
                      [--article-summary] [--list-rules]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--format` | `text` | `text`, `json`, `markdown`, `sarif` (SARIF 2.1.0), or `article-summary` (EU AI Act article × priority roll-up) output |
| `--article-summary` | off | Shorthand for `--format article-summary`: aggregate the active findings by EU AI Act article (`Art. 12`, `Art. 14`, `Art. 50`, …) and priority (`P0` / `P1` / `P2`) (v0.6.0) |
| `--output` | stdout | Write the report to `FILE` instead of stdout (e.g. `ravis-results.sarif`) |
| `--fail-on` | `p0` | Exit `1` if an active (non-suppressed, non-baselined) finding at this priority or higher exists: `p0` (P0 only), `p1` (P0 or P1), `none` (always exit `0` unless the scan failed) |
| `--show-ignored` | off | Include suppressed findings in the report instead of only counting them (v0.4.0) |
| `--baseline FILE` | — | Suppress findings whose fingerprint is recorded in baseline `FILE`; CI gates only on new findings (v0.5.0) |
| `--save-baseline FILE` | — | Write a JSON baseline manifest (`schema_version`, `tool_version`, `fingerprints`) of current findings (v0.5.0) |
| `--show-baseline` | off | Include baseline-matched findings in the report (marked `baselined`) (v0.5.0) |
| `--list-rules` | — | Print the rule catalogue with checklist IDs and exit |
| `--version` | — | Print `ravis-scan 0.6.0` |

Exit codes: **0** = no active finding at or above the threshold, **1** = policy failure
(active findings at/above `--fail-on`), **2** = usage or scan error.
Suppressed and baselined findings never count toward `--fail-on`.

Skipped directories: `.git`, `node_modules`, `venv`/`.venv`, `dist`, `build`, `target`,
`vendor`, caches, and similar. Binary files and files larger than 1 MB are skipped.
Secrets are **masked** in output (never printed in full).

---

## Rules (22 heuristics)

Each finding carries the mapped **checklist item ID** (`EAS-xx`), its **priority**
(`P0` / `P1` / `P2`, aligned with the checklist), file and line (when applicable),
masked evidence, references (EU AI Act / OWASP / GDPR), and a remediation.

| Rule ID | Priority | Checklist | What it detects | References |
| --- | :---: | --- | --- | --- |
| `RAVIS-SEC-001` | P0 | `EAS-25` | Hardcoded secrets: OpenAI/Anthropic-style `sk-…` keys, GitHub tokens, AWS access keys, Google API keys, Slack/Stripe keys, PEM private-key headers, generic `api_key` / `password` / `token` assignments (placeholders like `example` / `your_…` are ignored) | OWASP LLM08, LLM02; EU AI Act Art. 15 |
| `RAVIS-SEC-002` | P0 | `EAS-25` | Secret-bearing files committed: `.env`, `.env.local`, `id_rsa`, `*.pem`, `*.key`, `credentials.json`, `.npmrc`, `.pypirc`, etc. (`*.example`, `*.sample`, `*.pub` are allowed) | OWASP LLM02, ASI03; ISO/IEC 27001 A.5.15 |
| `RAVIS-EXE-003` | P0 | `EAS-26` | Dynamic code execution: `eval` / `exec` built-ins and JavaScript `new Function` (attribute calls like `model.eval()` are not flagged) | OWASP LLM10, ASI05; EU AI Act Art. 15 |
| `RAVIS-EXE-004` | P0 | `EAS-21` | Shell execution: `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, Node `child_process.exec` / `execSync` | OWASP ASI05, ASI02; EU AI Act Art. 15 |
| `RAVIS-AGT-005` | P0 | `EAS-18` | Agent permission bypass: `--dangerously-skip-permissions`, `bypassPermissions`, `approval_policy: never`, `autoApprove: true` (code/config files) | OWASP LLM03, ASI02; EU AI Act Art. 14, 15 |
| `RAVIS-AGT-006` | P1 | `EAS-23` | Wildcard / allow-all tool scope: `allowedTools: ["*"]`, `allow_all_tools: true`, `permissions: allow-all` (code/config files) | OWASP ASI02, ASI03, LLM03 |
| `RAVIS-HUM-007` | P0 | `EAS-11` | **Absence:** agent tool use detected (e.g. `tools = [...]`, `tool_choice`, `@tool`, `mcp.server`) but no approval / confirmation / human-oversight / kill-switch keyword in code or config | EU AI Act Art. 14(4)(d); OWASP LLM03, ASI02 |
| `RAVIS-PRM-008` | P0 | `EAS-28` | **Prompt files** (e.g. `prompts/*.md`, `system_prompt*`) without untrusted-input guardrail hints (delimit / untrusted / "do not follow instructions" / guardrail, English or Korean) | OWASP LLM01, ASI01; EU AI Act Art. 15 |
| `RAVIS-LOG-009` | P0 | `EAS-36` | **Absence (AI projects):** no audit-logging or tracing signal (audit log, `logging`, `logger`, `structlog`, `langfuse`, `langsmith`, `opentelemetry`, `trace_id`, …) | EU AI Act Art. 12, 26(6); OWASP ASI08 |
| `RAVIS-DSC-010` | P0 | `EAS-46` | **Absence (AI projects):** no AI-interaction disclosure in docs (Art. 50). Looks for disclosure / transparency / "you are interacting with an AI" / "AI-generated" / human oversight (English or Korean) in README or other docs | EU AI Act Art. 50(1), 50(5) |
| `RAVIS-SUP-011` | P1 | `EAS-30` | AI SDK dependency not pinned to an exact version: `openai>=1.0` in `requirements*.txt`, `"openai": "^4"` in `package.json`, unpinned `pyproject.toml` dependency (`==` / exact semver passes) | OWASP LLM04, ASI04; EU AI Act Art. 11 + Annex IV |
| `RAVIS-GOV-012` | P2 | `EAS-52` | **Absence (AI projects):** no `SECURITY.md` vulnerability disclosure route | EU AI Act Art. 85, 86; ISO/IEC 29147 |
| `RAVIS-EXE-013` | P0 | `EAS-26` | **Insecure deserialization (new in v0.4.0):** `pickle` / `cPickle` / `_pickle` / `dill` / `joblib` `load(s)`, `pandas.read_pickle`, `marshal.load(s)`, Node `serialize.unserialize`, `torch.load` without `weights_only=True`, and `yaml.load` / `load_all` / `full_load` / `unsafe_load` without `SafeLoader` / `CSafeLoader` / `BaseLoader` | OWASP ASI05, LLM04, LLM10; EU AI Act Art. 15 |
| `RAVIS-NET-014` | P1 | `EAS-22` | **TLS certificate verification disabled (new in v0.4.0):** `verify=False` / `"verify": false` (Python, JS, YAML), Node `rejectUnauthorized: false` and `NODE_TLS_REJECT_UNAUTHORIZED=0`, `ssl._create_unverified_context`, `ssl.CERT_NONE`, `check_hostname = False`, Go `InsecureSkipVerify: true`, `curl --insecure`, `wget --no-check-certificate` | OWASP ASI07, LLM04, LLM02; GDPR Art. 32; EU AI Act Art. 15 |
| `RAVIS-SUP-015` | P1 | `EAS-30` | **Mutable remote model/prompt fetch (new in v0.4.0):** Hugging Face URLs pinned to `main` / `master` / `latest` / `HEAD` / `refs/heads/...` (`.../resolve/main/...`), `raw.githubusercontent.com/.../main/...`, `github.com/.../raw|blob/main/...`, `revision="main"`, and `http://` model/prompt/weight/checkpoint URLs (localhost is skipped) | OWASP LLM04, ASI04; EU AI Act Art. 11 + Annex IV |
| `RAVIS-SUP-016` | P0 | `EAS-30` | **Remote code loading for models (new in v0.4.0):** `trust_remote_code=True` (Python or config), `--trust-remote-code`, and `allow_remote_code` / `enable_remote_code` / `use_remote_code` / `remote_code` set to true | OWASP LLM04, ASI04, ASI05; EU AI Act Art. 15 |
| `RAVIS-MCP-017` | P1 | `EAS-22` | **Wildcard or unauthenticated MCP/tool server binding (new in v0.5.0):** `host="0.0.0.0"` / `"::"` bind or `0.0.0.0:<port>` URL in an MCP / FastMCP / tool-server / agent-server context, and `allow_origins=["*"]` combined with `allow_credentials=True` in the same call | OWASP ASI07, LLM03, ASI02; EU AI Act Art. 15 |
| `RAVIS-AGT-018` | P0 | `EAS-18` | **Unrestricted shell helper or wildcard tool approval in agent config (new in v0.5.0):** `subprocess.*(..., shell=True)` with a variable, f-string, or concatenated command (static quoted literal is left to `EXE-004`); in `.yaml`/`.yml`/`.json`/`.toml` agent configs: `allowed_tools: ["*"]`, `auto_approve: true`, `require_approval: false`, `approval_mode: auto`/`never` | OWASP LLM03, ASI02, ASI05; EU AI Act Art. 14, 15 |
| `RAVIS-PII-019` | P0 | `EAS-25` | **Raw prompt or credential/PII payload written to logs (new in v0.5.0):** `logger.*` / `logging.*` / `console.*` / `print` / `pprint` calls whose call text contains `prompt`, `messages`, `api_key`, `authorization`, `cookie`, `password`, `secret`, `access_token`, `session_token`, `credentials`, or Korean `주민등록번호` / `비밀번호` (key-value, `{interpolation}`, or bare argument form) | OWASP LLM02, LLM08; GDPR Art. 5, 32; EU AI Act Art. 15 |
| `RAVIS-TRN-020` | P1 | `EAS-47` | **AI-generated content published without disclosure or provenance marker (new in v0.6.0):** a code file that calls a media-generation API (`images.generate`, `text_to_image`, `text_to_speech`, `generate_image`, …) and an external publish/upload/send call (`.post(`, `.upload(`, `.publish(`, `send_email`, …) with no AI-disclosure / watermark / provenance / C2PA signal anywhere in the file; also flags provenance markers switched off or stripped (`watermark=False`, `c2pa=False`, `ai_disclosure=False`, `strip_c2pa=True`, …) | EU AI Act Art. 50(2), 50(4), 50(7); C2PA Content Credentials / watermarking |
| `RAVIS-LOG-021` | P1 | `EAS-37` | **Audit logging disabled or discarded immediately (new in v0.6.0):** `audit_log=False` / `logging_enabled: false`, `disable_logging=True` / `skip_audit_log: true`, `logger.disabled = True`, `logging.disable(...)`, zero retention (`retention_days=0`, `log_retention_days: 0`), and log streams pointed at `/dev/null` (or Python `os.devnull`) | EU AI Act Art. 12, Art. 19; OWASP ASI08; ISO/IEC 27001 A.8.15 |
| `RAVIS-OVR-022` | P0 | `EAS-11` | **Human-oversight (human-in-the-loop) bypass flag (new in v0.6.0):** `skip_approval=True`, `bypass_review=True`, `require_human=False`, `human_approval=False`, `human_in_the_loop=False`, `hitl_enabled=False`, `auto_confirm_destructive=True`, `allow_destructive_without_confirmation=True` (snake_case or camelCase, `=` or `:` values, code and config files) | EU AI Act Art. 14; OWASP LLM03, ASI02 |

### How "AI project" is detected

The absence rules (`HUM-007`, `LOG-009`, `DSC-010`, `GOV-012`) and prompt handling fire
only when the target looks like an AI project:

- code that imports an AI SDK (`openai`, `anthropic`, `google.generativeai`, `vertexai`,
  `langchain*`, `llama_index*`, `litellm`, `ollama`, `cohere`, `mistralai`, `autogen`,
  `crewai`, `smolagents`, `transformers`, Node `@anthropic-ai/sdk`, etc.) or calls
  `api.openai.com` / `api.anthropic.com`;
- AI dependencies declared in `requirements*.txt`, `pyproject.toml`, or `package.json`;
- presence of a prompt file (`prompts/`, `system_prompt*`, `*sys_prompt*`).

A documentation-only repository (like RAVIS itself) is **not** treated as an AI project.
An "agent project" is an AI project that also shows tool/agent hints (`tools = [...]`,
`tool_choice`, `@tool`, `mcp.server`, …).

The pattern rules (`SEC-*`, `EXE-*`, `AGT-*`, `MCP-017`, `NET-014`, `SUP-015`, `SUP-016`, `PII-019`, `LOG-021`, `OVR-022`) run on
code and config files regardless of whether the target looks like an AI project.
`TRN-020`'s generation-pipeline check runs on code files.

---

## Suppressing findings (`.ravisignore` and inline comments — new in v0.4.0)

For incremental adoption, specific files or findings can be suppressed without losing
auditability: every report still shows the **suppressed count**, and `--show-ignored`
prints the suppressed findings themselves with their suppression source.

### `.ravisignore` at the scan root

```text
# Path globs (gitignore-style): * matches within one path segment, ** across
# directories, ? one character, [abc] a character class; a trailing / ignores a
# directory; ! re-includes a previously ignored path.
legacy/
tests/fixtures/**
!tests/fixtures/keep.py

# Rule-wide suppression (also covers absence findings that have no line number)
rule:RAVIS-DSC-010
# rule:all suppresses every rule
```

- Globs are matched against the path relative to the scan root; a pattern without `/`
  matches the file name anywhere in the tree. Last matching pattern wins.
- `rule:RAVIS-XXX-NNN` (or `rule:all`) suppresses that rule repo-wide.

### Inline comments

```python
os.system(cmd)  # ravis-ignore: RAVIS-EXE-004

# ravis-ignore: RAVIS-EXE-004
os.system(cmd)

legacy_call()  # ravis-ignore: RAVIS-EXE-003, RAVIS-EXE-004
generated_call()  # ravis-ignore: all
```

- `# ravis-ignore: <RULE_ID>` (also recognized with `//`, `/*`, `--`, `;`, `<!--`
  comment markers) suppresses the named rule on that line. Comma-separate several IDs;
  `all` or `*` suppresses every rule on the line.
- A directive on a **comment-only line** also applies to the **next line**, so a comment
  placed just above a call works for formats that dislike trailing comments.
- Suppressed findings do not fail `--fail-on`. They are counted as `suppressed` in the
  summary, and with `--show-ignored` they appear in text, JSON
  (`suppressed_findings`), Markdown, and SARIF (`suppressions[].kind` = `inSource` for
  inline directives, `external` for `.ravisignore`).

---

## Baseline regression gating (`--save-baseline` / `--baseline` — new in v0.5.0)

For an existing codebase with accepted findings, record a baseline once and let CI fail
only on **new** findings:

```bash
# 1. Record current findings (JSON manifest with schema_version, tool_version, fingerprints)
python3 eu-ai-security/scanner/ravis_scan.py . --save-baseline ravis-baseline.json --fail-on none

# 2. In CI: fail only when a finding is NOT in the baseline (exit 0 when all are known)
python3 eu-ai-security/scanner/ravis_scan.py . --baseline ravis-baseline.json --fail-on p0 \
  --format sarif --output ravis-results.sarif

# 3. Audit what the baseline is hiding
python3 eu-ai-security/scanner/ravis_scan.py . --baseline ravis-baseline.json --show-baseline
```

### How fingerprints work

Each finding gets a deterministic fingerprint:

```text
<RULE_ID>:<normalized relative path>:<sha256(normalized line content)[:16]>
```

- It uses the **normalized line content**, not the line number, so adding imports or
  comments above a finding does not invalidate the baseline. (Line numbers still move,
  and the finding still reports its current line.)
- Duplicate identical fingerprints get a stable `#2`, `#3` suffix in order of appearance.
- File-level findings without a line (e.g. `SEC-002`) and absence findings (`HUM-007`,
  `LOG-009`, `DSC-010`, `GOV-012`) hash their file path and evidence description instead.
- Only the hash is stored — the manifest never contains source lines or secret values.

### Manifest format

```json
{
  "schema_version": 1,
  "tool_version": "0.6.0",
  "fingerprints": [
    "RAVIS-SEC-001:app.py:5d41402abc4b2a76",
    "RAVIS-EXE-004:tools/run.py:1b2e3f4a5c6d7e8f"
  ]
}
```

- `--baseline FILE`: findings whose fingerprint is in the manifest move to the
  **baselined** list and no longer count toward `--fail-on`. The summary always reports
  `baselined: N`; `--show-baseline` lists them in text / JSON (`baselined_findings`) /
  Markdown / SARIF (`suppressions[].kind` = `external`, justification `baseline: <fp>`).
- `--save-baseline FILE` combined with `--baseline FILE` regenerates the manifest from the
  full current finding set (old baseline + new findings), which is a quick way to accept
  reviewed findings.
- A missing, malformed, or wrong-`schema_version` baseline file is an error (exit `2`),
  never silently ignored.
- Suppressed (`.ravisignore` / inline) findings are not written to the baseline; only
  active findings are fingerprinted.

---

## Output examples

### `--format text`

```text
ravis-scan v0.6.0 — static EU AI Act & agentic-AI security heuristics
Target: demo-ai-app (14 text files scanned · AI project: yes · Agent project: yes)
Summary: 2 finding(s) — P0: 1, P1: 1, P2: 0 · suppressed: 1 · baselined: 0

[P0] RAVIS-SEC-001 · Hardcoded secret or credential — checklist EAS-25
    file: app.py:12
    evidence: sk-p…[redacted:51 chars]
    refs: OWASP LLM08 Hidden Context Exposure; OWASP LLM02 Sensitive Information Disclosure; EU AI Act Art. 15; ISO/IEC 27001 A.5.15
    fix: Remove the literal value, rotate the exposed credential, and load it at runtime from a secret manager or environment variable (never from source, prompts, or logs).

[P1] RAVIS-SUP-011 · AI SDK dependency is not pinned to an exact version — checklist EAS-30
    file: requirements.txt:3
    evidence: openai>=1.40.0
    refs: OWASP LLM04 Supply Chain; OWASP ASI04 Agentic Supply Chain Vulnerabilities; EU AI Act Art. 11 + Annex IV (high-risk)
    fix: Pin the AI SDK / model dependency to an exact version (== in requirements.txt, exact semver in package.json) and record it in an AI-BOM (EAS-30).

Heuristic static check only — not legal advice. Complete checklist-v0.1.md for full coverage.
```

With `--show-ignored`, a `Suppressed findings (N):` section follows the active findings,
and each suppressed entry shows `suppressed by: inline: line 14: # ravis-ignore: …` (or
`.ravisignore: <pattern>`).

### `--format json`

```json
{
  "tool": "ravis-scan",
  "version": "0.6.0",
  "target": "demo-ai-app",
  "scanned_files": 14,
  "ai_project": true,
  "agent_project": true,
  "summary": {
    "total": 1,
    "by_priority": {"P0": 1, "P1": 0, "P2": 0},
    "rules_triggered": ["RAVIS-SEC-001"],
    "suppressed": 0,
    "suppressed_by_source": {},
    "baselined": 0
  },
  "findings": [
    {
      "rule_id": "RAVIS-SEC-001",
      "title": "Hardcoded secret or credential",
      "priority": "P0",
      "checklist_id": "EAS-25",
      "checklist_section": "3. Tool / Permission Boundaries",
      "checklist_question": "Are secrets kept out of prompts, system prompts, repos, and logs?",
      "refs": ["OWASP LLM08 Hidden Context Exposure", "OWASP LLM02 Sensitive Information Disclosure", "EU AI Act Art. 15", "ISO/IEC 27001 A.5.15"],
      "file": "app.py",
      "line": 12,
      "evidence": "sk-p…[redacted:51 chars]",
      "message": "Hardcoded openai/anthropic-key pattern detected.",
      "remediation": "Remove the literal value, rotate the exposed credential, and load it at runtime from a secret manager or environment variable (never from source, prompts, or logs).",
      "fingerprint": "RAVIS-SEC-001:app.py:5d41402abc4b2a76"
    }
  ]
}
```

With `--show-ignored`, suppressed findings are added under a top-level
`"suppressed_findings"` array; each suppressed item carries `"suppressed": true` and
`"suppression": "<source>"`.

### `--format markdown`

A Markdown report with a summary header (`Findings`, `Suppressed (ignored)`), a findings
table (`| Priority | Rule | Checklist | Location | Finding |`), and a per-finding section
with checklist question, evidence, references, and remediation. With `--show-ignored`, a
`## Suppressed findings` table lists each suppressed entry and its suppression source.

### `--format sarif` (SARIF 2.1.0, v0.3.0+)

A valid **SARIF 2.1.0** document that GitHub Code Scanning (the repository's Security
tab) can read directly. Same zero dependencies — it is built from the Python standard
library.

- `$schema` (`https://json.schemastore.org/sarif-2.1.0.json`), `version: "2.1.0"`, one
  `runs[]` entry.
- `runs[0].tool.driver`: `name` (`ravis-scan`), `version` / `semanticVersion` (`0.6.0`),
  `informationUri`, and `rules[]` — one descriptor per rule (22) with `id`, `name`,
  `shortDescription`, `fullDescription`, `help` (text + markdown), `helpUri`,
  `defaultConfiguration.level`, and `properties` (`priority`, `checklistId` = `EAS-xx`,
  `checklistSection`, `checklistQuestion`, `references`, `euAiAct`, `owasp`, `iso`,
  `remediation`, `ruleKind`, `tags`).
- `runs[0].results[]`: `ruleId`, `ruleIndex` (points into `rules[]`), `level`, `message`,
  `locations[].physicalLocation.artifactLocation.uri` + `region.startLine` (and a masked
  evidence `snippet`), `partialFingerprints`, and `properties` with the same `EAS-xx` /
  EU AI Act / OWASP mapping.
- **Level mapping:** `P0 → error`, `P1 → warning`, `P2 → note`.
- A clean scan produces `"results": []` — still a complete, valid SARIF file.
- `runs[0].properties.suppressedTotal` counts suppressed findings. With `--show-ignored`,
  suppressed findings are appended to `results[]` with a standard `suppressions` array
  (`kind`: `inSource` for inline directives, `external` for `.ravisignore`, plus
  `justification`).
- `runs[0].properties.baselinedTotal` counts baseline-matched findings. With
  `--show-baseline`, those results are appended with `suppressions[].kind` = `external` and
  justification `baseline: <fingerprint>`. Each result also carries
  `partialFingerprints["ravisFingerprint/v1"]`.
- Secrets remain **masked** in evidence and snippets; full secret values never appear.

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "ravis-scan",
          "version": "0.6.0",
          "informationUri": "https://github.com/Rafael-JaHoon-Kim/RAVIS_Rafael-JAVIS",
          "rules": [
            {
              "id": "RAVIS-SEC-001",
              "shortDescription": {"text": "Hardcoded secret or credential"},
              "defaultConfiguration": {"level": "error"},
              "properties": {"priority": "P0", "checklistId": "EAS-25", "owasp": ["OWASP LLM08 Hidden Context Exposure", "OWASP LLM02 Sensitive Information Disclosure"], "euAiAct": ["EU AI Act Art. 15"]}
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "RAVIS-SEC-001",
          "ruleIndex": 0,
          "level": "error",
          "message": {"text": "[P0] Hardcoded secret or credential — checklist EAS-25: …"},
          "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 12, "snippet": {"text": "sk-p…<redacted:51 chars>"}}}}
          ],
          "properties": {"priority": "P0", "checklistId": "EAS-25"}
        }
      ],
      "properties": {"findingsTotal": 1, "findingsP0": 1, "findingsP1": 0, "findingsP2": 0, "suppressedTotal": 0}
    }
  ]
}
```

### `--article-summary` (EU AI Act article roll-up — new in v0.6.0)

`--article-summary` (or `--format article-summary`) turns the current active
(non-suppressed, non-baselined) findings into an **EU AI Act article × priority**
roll-up, so you can see audit readiness at a glance: which articles are triggered,
how many findings sit at P0 / P1 / P2, and which rules drive them. Article numbers
are read from each rule's `EU AI Act Art. …` references (`Art. 14, 15` and
`Art. 12, Art. 26(6)` are both expanded; trailing annexes such as `+ Annex IV` are
ignored). `--fail-on`, `--baseline`, `.ravisignore`, `--output`, and `--show-ignored`
work exactly as with the other formats.

```text
ravis-scan v0.6.0 — EU AI Act article summary (audit readiness view)
Target: . (2 text files scanned · AI project: yes · Agent project: no)
Active findings: 6 — P0: 2, P1: 3, P2: 1 · suppressed: 0 · baselined: 0

EU AI Act articles with active findings (6): Art. 12, Art. 14, Art. 19, Art. 50, Art. 85, Art. 86

| Article | P0 | P1 | P2 | Total | Rules |
| --- | ---: | ---: | ---: | ---: | --- |
| Art. 12 | 0 | 2 | 0 | 2 | RAVIS-LOG-021 |
| Art. 14 | 1 | 0 | 0 | 1 | RAVIS-OVR-022 |
| Art. 19 | 0 | 2 | 0 | 2 | RAVIS-LOG-021 |
| Art. 50 | 1 | 1 | 0 | 2 | RAVIS-DSC-010, RAVIS-TRN-020 |
| Art. 85 | 0 | 0 | 1 | 1 | RAVIS-GOV-012 |
| Art. 86 | 0 | 0 | 1 | 1 | RAVIS-GOV-012 |

Priority breakdown:
  P0: 2 finding(s) — RAVIS-DSC-010 ×1 (Art. 50); RAVIS-OVR-022 ×1 (Art. 14)
  P1: 3 finding(s) — RAVIS-TRN-020 ×1 (Art. 50); RAVIS-LOG-021 ×2 (Art. 12, Art. 19)
  P2: 1 finding(s) — RAVIS-GOV-012 ×1 (Art. 85, Art. 86)
Findings outside EU AI Act articles: 0
Heuristic static check only — not legal advice. Complete checklist-v0.1.md for full coverage.
```

Rules without an `EU AI Act` reference (for example `RAVIS-AGT-006`) are counted in
`Findings outside EU AI Act articles` instead of an article row.

### CI usage

```bash
# Fail the build only on ship-blocking findings
python3 eu-ai-security/scanner/ravis_scan.py . --format json --fail-on p0 > ravis-report.json

# SARIF report for GitHub Code Scanning (stdout works too; --output is cleaner in CI)
python3 eu-ai-security/scanner/ravis_scan.py . --format sarif --output ravis-results.sarif --fail-on p0
```

### GitHub Actions — copy-paste guide

1. Copy [`examples/github-action-example.yml`](examples/github-action-example.yml) into
   your repository as `.github/workflows/ravis-scan.yml`.
2. Either vendor `ravis_scan.py` into your repo (e.g. `tools/ravis_scan.py`, Option A in
   the example) or use Option B, which checks out this public repository and runs the
   scanner from there. No `pip install` step is needed either way.
3. The example runs on `push` to `main` and on every `pull_request`, fails the build on
   P0 findings (`--fail-on p0`), uploads the SARIF report to GitHub Code Scanning
   (`github/codeql-action/upload-sarif@v3`), and keeps it as a build artifact
   (`actions/upload-artifact@v4`).
4. `upload-sarif` needs **GitHub Code Scanning** — free on public repositories, but on
   private repositories without GitHub Advanced Security that step fails. If you lack
   GHAS, delete the `upload-sarif` step and keep the artifact upload.

This repository ships the workflow only as the copy-paste example above; no workflow is
enabled here by default.

---

## Limitations

- **Heuristics, not proof.** Regexes can miss real issues and can flag patterns used in
  tests, examples, or comments. Review every finding.
- **Absence rules are keyword-based.** A single `logger` or "approval" comment satisfies
  them; they indicate presence of a signal, not quality of the control.
- **Suppression is trust-based.** Anyone who can edit the repository can add an ignore
  directive or `.ravisignore` entry. Suppressed findings stay visible through the summary
  count and `--show-ignored`, so reviewers can audit them, but the scanner does not
  enforce who may suppress.
- **Baseline is content-fingerprinted, not semantic.** Fingerprints use the flagged
  line's normalized text, so a line edit to the finding (even a comment at the end of the
  line) becomes a "new" finding. Long-lived baselines should be reviewed and
  regenerated; a baseline file can become stale as code changes.
- **Log-leak rule is call-text based.** `PII-019` looks inside a single `logger.*` /
  `print` / `console.*` call (up to the matching parenthesis) for sensitive field names;
  payloads built in a variable first (`payload = {...}; logger.info(payload)`) are not
  followed.
- **Transparency rule is file-scoped and media-only.** `TRN-020` only raises its
  pipeline finding when a code file contains a media-generation call (image / audio /
  video) **and** an external publish call **and** no disclosure / watermark / provenance /
  C2PA keyword anywhere in that file. Text-only chat pipelines and disclosure supplied by
  a separate file or template are not detected; the flag-off patterns (`watermark=False`,
  `strip_c2pa=True`, …) are line-based.
- **Audit-log and oversight rules are flag-name based.** `LOG-021` and `OVR-022` match
  common disabling flag names; behaviour hidden behind wrappers, environment variables, or
  custom configuration keys is not followed. `OVR-022` deliberately avoids the flag names
  already covered by `AGT-005` / `AGT-018` (`require_approval: false`, `approval_policy`).
- **Language coverage** is mostly Python / JavaScript / TypeScript / shell and common
  config formats (`.json`, `.yaml`, `.toml`, `.ini`, `.cfg`). Other languages are only
  partially covered by the generic secret and agent rules.
- **Secret detection is pattern-based** and limited to well-known prefixes plus generic
  quoted assignments; entropy-based detection and git-history scanning are out of scope
  for v0.6.
- **Context checks are shallow.** `torch.load` / `yaml.load` calls are inspected up to
  the matching closing parenthesis (600-character window) for a safe-mode keyword;
  deserialization or TLS settings hidden behind wrappers or variables are not followed.
- **SARIF output is structural only.** It writes valid SARIF 2.1.0 (rules, results,
  locations, levels, suppressions) but does not add code-flow graphs or GitHub-specific
  `rule.helpUri` to external documentation beyond the checklist link.
- **Docs are not scanned by code rules.** Flag mentions in README/docs do not trigger
  execution or agent rules (secret scanning does cover docs, with placeholder filtering).
- **No network, no LLM, no runtime analysis, no data-flow analysis.**
- **Not legal advice.** Regulatory obligations depend on your role, use case, and
  jurisdiction. Verify against the official EU AI Act text and complete
  [`../checklist-v0.1.md`](../checklist-v0.1.md).

## Tests

```bash
python3 -m unittest discover -s eu-ai-security/scanner -v
```

46 `unittest` cases cover positive and negative cases for every rule (including the four
v0.4.0 rules: insecure deserialization, disabled TLS verification, mutable remote
model/prompt fetch, remote code loading), inline `# ravis-ignore` and `.ravisignore`
suppression (path globs, `!` negation, `rule:` suppression, `--show-ignored` across text
/ JSON / Markdown / SARIF), output formats (text / JSON / Markdown / SARIF 2.1.0), SARIF
level and rule-index mapping, empty-result SARIF, `--output` file writing, exit codes,
secret masking, and a clean self-scan of this repository. No third-party test
dependencies.

v0.5.0 adds **9 more** cases (38 total): wildcard MCP/tool server bind vs localhost,
wildcard CORS with and without credentials, dynamic shell helper vs static command,
wildcard/bypassed tool approval in agent YAML config, raw prompt/credential log calls vs
safe metadata logs, baseline manifest save/filter/`--show-baseline` across text / JSON /
Markdown / SARIF, line-number-shift resilience, new-finding-only gating, baseline
regeneration, and invalid baseline error handling (exit `2`).

v0.6.0 adds **8 more** cases (46 total): AI media-generation pipeline with and without a
provenance signal (and generation-only / publish-only negatives), explicit provenance
flag-off and strip patterns, audit-logging disabled / `logging.disable` / zero retention /
`/dev/null` sink vs enabled negatives, the five human-oversight bypass flags vs enabled
negatives, `EU AI Act` article extraction from each reference shape, and `--article-summary`
/ `--format article-summary` output, exit codes, suppression counts, and unchanged default
formats.

## 한국어 핵심 요약

`ravis_scan.py`는 **설치·외부 패키지 없이 Python 3 표준 라이브러리만으로** 실행되는
정적 점검 CLI입니다. 저장소를 훑어 `checklist-v0.1.md`(52개 항목)의 해당 ID·우선순위
(P0/P1/P2)와 함께 결과를 보여 줍니다.

- **실행**: `python3 eu-ai-security/scanner/ravis_scan.py <대상폴더> [--format text|json|markdown|sarif|article-summary] [--output FILE] [--fail-on p0|p1|none] [--show-ignored] [--show-baseline] [--baseline FILE] [--save-baseline FILE] [--article-summary]`
- **v0.6.0 (2027-01-01)**: 규칙 3개 추가(총 22개)와 EU AI Act 조항별 요약 `--article-summary`.
  - `RAVIS-TRN-020` (P1, EAS-47): AI 생성 콘텐츠 투명성 고지·출처 표시 누락 징후 — 이미지·오디오·
    영상 생성 호출(`images.generate`, `text_to_image`, `text_to_speech` 등)과 외부 게시·전송
    호출(`.post(`, `.upload(`, `.publish(`, `send_email` 등)이 같은 코드 파일에 있는데
    `ai_generated` / `disclosure` / `provenance` / `c2pa` / `watermark` 같은 고지·출처 신호가
    파일 어디에도 없는 경우, 그리고 고지·워터마크를 명시적으로 끄거나 제거하는 플래그
    (`watermark=False`, `c2pa=False`, `strip_c2pa=True` 등)
  - `RAVIS-LOG-021` (P1, EAS-37): 감사 로그 비활성화·즉시 폐기 — `audit_log=False`,
    `logging_enabled: false`, `disable_logging=True`, `logger.disabled = True`,
    `logging.disable(...)`, `retention_days=0`, `/dev/null`(또는 `os.devnull`)로 흘리는 로깅
  - `RAVIS-OVR-022` (P0, EAS-11): 인간 감독(Human-in-the-loop) 우회 플래그 —
    `skip_approval=True`, `bypass_review=True`, `require_human=False`,
    `human_approval=False`, `human_in_the_loop=False`, `hitl_enabled=False`,
    `auto_confirm_destructive=True`, `allow_destructive_without_confirmation=True`
  - **`--article-summary`** (`--format article-summary`): 현재 활성 발견을 EU AI Act 조항별
    (`Art. 12`, `Art. 14`, `Art. 19`, `Art. 50` …) × 우선순위(`P0/P1/P2`)로 집계한 감사 준비도
    표를 출력합니다. 기존 `text`/`json`/`markdown`/`sarif` 출력과 `--baseline`·`.ravisignore`
    동작은 그대로입니다. 테스트 46개.
- **v0.5.0 (2026-12-30)**: 규칙 3개 추가(총 19개)와 **베이스라인 회귀 게이팅**.
  - `RAVIS-MCP-017` (P1, EAS-22): MCP·도구 서버의 와일드카드 바인딩(`host="0.0.0.0"` /
    `::` 등)과 `allow_origins=["*"]` + `allow_credentials=True` 조합
  - `RAVIS-AGT-018` (P0, EAS-18): 동적 셸 헬퍼(`shell=True`에 변수·f-string 명령) 및
    에이전트 설정의 와일드카드/자동 도구 승인(`allowed_tools: ["*"]`, `auto_approve: true`,
    `require_approval: false`, `approval_mode: auto|never`)
  - `RAVIS-PII-019` (P0, EAS-25): 로그·print 호출에 프롬프트·메시지·API 키·인증 토큰·
    비밀번호 등 민감 필드를 그대로 기록
  - **베이스라인**: `--save-baseline FILE`로 결정적 지문(규칙 ID + 정규화 경로 + 줄 내용
    해시 — 줄 번호 이동에 견딤)을 담은 JSON 매니페스트(`schema_version`·`tool_version`·
    `fingerprints`)를 저장하면, `--baseline FILE`은 기존 발견을 억제해 **새 발견만**
    `--fail-on`에 반영합니다. 요약에 `baselined` 건수가 항상 표시되고 `--show-baseline`으로
    베이스라인 처리된 항목을 text/JSON/Markdown/SARIF에서 감사할 수 있습니다.
- **v0.4.0 (2026-12-28)**: 에이전트·LLM 공급망/런타임 규칙 4개 추가(총 16개)와 억제(ignore)
  지원.
  - `RAVIS-EXE-013` (P0, EAS-26): 안전하지 않은 역직렬화 — `pickle`/`dill`/`joblib`/`marshal`
    로드, `torch.load`(`weights_only=True` 없음), `yaml.load`(`SafeLoader` 없음) 등
  - `RAVIS-NET-014` (P1, EAS-22): TLS 인증서 검증 비활성화 — `verify=False`,
    `rejectUnauthorized: false`, `ssl.CERT_NONE`, `InsecureSkipVerify` 등
  - `RAVIS-SUP-015` (P1, EAS-30): 가변 참조(`main`/`latest`)·평문 HTTP로 원격 모델·프롬프트
    내려받기
  - `RAVIS-SUP-016` (P0, EAS-30): 모델 로딩 시 원격 코드 실행 허용
    (`trust_remote_code=True`, `--trust-remote-code`, `allow_remote_code=True` 등)
- **억제(ignore)**: 스캔 루트의 `.ravisignore`에 경로 글롭(`legacy/`, `tests/**`,
  `!keep.py`, `rule:RAVIS-DSC-010`)을 적거나, 코드에 `# ravis-ignore: RAVIS-EXE-004`
  인라인 주석을 달아 특정 규칙을 억제합니다. 억제된 항목은 `--fail-on` 실패에 포함되지
  않지만 리포트 요약에 `suppressed` 건수로 항상 표시되고, `--show-ignored`를 주면
  억제된 항목 자체도(output: text/JSON/Markdown/SARIF) 보여 줍니다.
- **SARIF 2.1.0**: `--format sarif`는 GitHub Code Scanning(Security 탭)이 바로 읽는
  SARIF 2.1.0 JSON을 출력합니다. P0→`error`, P1→`warning`, P2→`note`, 규칙별 `EAS-xx`·EU AI Act·
  OWASP 매핑이 `properties`에 들어가고, `--output ravis-results.sarif`로 파일로 저장합니다.
  외부 의존성은 여전히 0개(Python 3 표준 라이브러리만)입니다.
- **GitHub Actions**: 다른 저장소에 그대로 복붙할 예시는
  `scanner/examples/github-action-example.yml`에 있습니다. `upload-sarif`는 GitHub Code
  Scanning(GHAS)이 켜져 있어야 동작하므로, 꺼진 저장소에서는 아티팩트 업로드만 남기고 그
  단계를 지우면 CI가 실패하지 않습니다. 이 저장소 자체에는 워크플로가 활성화되어 있지
  않습니다.
- **규칙 22개** (기존 19개 + v0.6.0 3개): 하드코딩된 API 키·시크릿(`SEC-001`), 커밋된
  `.env`·키 파일(`SEC-002`), `eval`/`exec`·`new Function`(`EXE-003`), `shell=True`·`os.system`
  류 셸 실행(`EXE-004`), 에이전트 권한 우회 플래그(`AGT-005`), 와일드카드 도구 권한
  (`AGT-006`), 사람 승인·킬스위치 신호 부재(`HUM-007`), 프롬프트 파일의 신뢰할 수 없는
  입력 경계 문구 부재(`PRM-008`), 감사 로그 신호 부재(`LOG-009`), AI 상호작용 고지 부재
  (`DSC-010`), AI SDK 버전 미고정(`SUP-011`), `SECURITY.md` 부재(`GOV-012`), 안전하지 않은
  역직렬화(`EXE-013`), TLS 검증 비활성화(`NET-014`), 가변 원격 참조·평문 HTTP
  (`SUP-015`), 원격 코드 로딩(`SUP-016`), MCP·도구 서버 와일드카드 바인딩·CORS(`MCP-017`),
  동적 셸 헬퍼·에이전트 설정 와일드카드 승인(`AGT-018`), 민감 정보 로그 기록(`PII-019`),
  AI 생성 콘텐츠 고지·출처 누락(`TRN-020`), 감사 로그 비활성화·즉시 폐기(`LOG-021`),
  인간 감독 우회 플래그(`OVR-022`).
- **출력 안전**: 탐지된 시크릿 값은 마스킹(`sk-p…[redacted:N chars]`)되어 출력됩니다.
- **종료 코드**: `--fail-on p0`이면 활성(억제되지 않은) P0 이슈가 있을 때 1, 없으면 0
  (CI 연동용). 억제된 항목은 실패에 포함되지 않습니다.
- **테스트**: `python3 -m unittest discover -s eu-ai-security/scanner -v` (46개 통과).
- **면책**: 규칙 기반 **휴리스틱 정적 점검**이며 법률 자문·보안 보증·컴플라이언스 인증이
  아닙니다. 발견 항목은 사람이 검토하고, 최종 판단은 체크리스트와 공식 원문으로 하세요.

## Changelog

- **v0.6.0 (2027-01-01)** — Three new rules (22 total) and an EU AI Act article roll-up:
  - `RAVIS-TRN-020` (P1, `EAS-47`): AI-generated content published without a disclosure or
    provenance marker. File-scoped check on code files: a media-generation call
    (`images.generate`, `text_to_image`, `text_to_speech`, `generate_image`, …) plus an
    external publish/upload/send call (`.post(`, `.upload(`, `.publish(`, `send_email`, …)
    with no `ai_generated` / `disclosure` / `provenance` / `c2pa` / `watermark` signal in
    the file; also line patterns for provenance switched off or stripped
    (`watermark=False`, `c2pa=False`, `ai_disclosure=False`, `strip_c2pa=True`).
  - `RAVIS-LOG-021` (P1, `EAS-37`): audit logging disabled or discarded immediately —
    `audit_log=False` / `logging_enabled: false`, `disable_logging=True` /
    `skip_audit_log: true`, `logger.disabled = True`, `logging.disable(...)`,
    `retention_days=0`, and log streams pointed at `/dev/null` (or `os.devnull`).
  - `RAVIS-OVR-022` (P0, `EAS-11`): human-oversight (human-in-the-loop) bypass flags —
    `skip_approval=True`, `bypass_review=True`, `require_human=False`,
    `human_approval=False`, `human_in_the_loop=False`, `hitl_enabled=False`,
    `auto_confirm_destructive=True`, `allow_destructive_without_confirmation=True`.
  - `--article-summary` (same as `--format article-summary`): aggregates active findings
    by EU AI Act article (`Art. 12`, `Art. 14`, `Art. 50`, …) × priority (`P0/P1/P2`),
    with a per-article table and a priority breakdown. Existing `text` / `json` /
    `markdown` / `sarif` formats, baselines, and `.ravisignore` behaviour are unchanged.
    46 unit tests. Still zero dependencies (Python 3 standard library only).
- **v0.5.0 (2026-12-30)** — Baseline regression gating and three new rules (19 total):
  - `RAVIS-MCP-017` (P1, `EAS-22`): wildcard MCP/tool-server bind (`host="0.0.0.0"` / `::`
    in an MCP/FastMCP/tool-server/agent-server context) and `allow_origins=["*"]` with
    `allow_credentials=True`.
  - `RAVIS-AGT-018` (P0, `EAS-18`): `subprocess.*(..., shell=True)` with a dynamic
    (variable / f-string / concatenated) command, and wildcard or bypassed tool approval
    in agent config files (`allowed_tools: ["*"]`, `auto_approve: true`,
    `require_approval: false`, `approval_mode: auto|never`).
  - `RAVIS-PII-019` (P0, `EAS-25`): `logger.*` / `logging.*` / `console.*` / `print` calls
    that write `prompt`, `messages`, `api_key`, `authorization`, `cookie`, `password`,
    `secret`, tokens, or credentials to logs.
  - Baseline: deterministic fingerprints (`rule:path:sha256(line)[:16]`, line-shift
    resilient), `--save-baseline FILE` (`schema_version`, `tool_version`, `fingerprints`),
    `--baseline FILE` (suppresses known findings; summary reports `baselined` count),
    `--show-baseline` audit output across text / JSON / Markdown / SARIF, `fingerprint`
    field in JSON and SARIF `partialFingerprints["ravisFingerprint/v1"]`. 38 unit tests.
    Still zero dependencies (Python 3 standard library only).
- **v0.4.0 (2026-12-28)** — Four new agentic/LLM supply-chain & runtime rules (16 rules
  total): `RAVIS-EXE-013` insecure deserialization, `RAVIS-NET-014` TLS verification
  disabled, `RAVIS-SUP-015` mutable remote model/prompt ref or plain HTTP,
  `RAVIS-SUP-016` remote code loading (`trust_remote_code`). Suppression support:
  `.ravisignore` (path globs with `!` negation, `rule:` repo-wide suppression), inline
  `# ravis-ignore: <RULE_ID>` (same line or comment-only line above, comma-separated IDs,
  `all`), `--show-ignored` flag across text/JSON/Markdown/SARIF, and a `suppressed`
  count (plus `suppressed_by_source`) in every summary. 29 unit tests. Still zero
  dependencies.
- **v0.3.0 (2026-12-25)** — SARIF 2.1.0 output (`--format sarif`) with GitHub Code Scanning
  mappings, `--output FILE` option, copy-paste workflow example in
  `examples/github-action-example.yml`, 22 unit tests. Still zero dependencies (Python 3
  standard library only).
- **v0.2.0 (2026-12-23)** — Initial public release: 12-rule static scanner mapped to
  `checklist-v0.1.md`, text/JSON/Markdown output, `--fail-on` exit policy, 17 unit tests.
