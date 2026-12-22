# RAVIS Scanner — `ravis_scan.py` (v0.2.0)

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

# List the rules and their checklist mapping
python3 eu-ai-security/scanner/ravis_scan.py --list-rules
```

### CLI

```text
python3 ravis_scan.py <target_dir> [--format text|json|markdown] [--fail-on p0|p1|none]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--format` | `text` | `text`, `json`, or `markdown` output |
| `--fail-on` | `p0` | Exit `1` if a finding at this priority or higher exists: `p0` (P0 only), `p1` (P0 or P1), `none` (always exit `0` unless the scan failed) |
| `--list-rules` | — | Print the rule catalogue with checklist IDs and exit |
| `--version` | — | Print `ravis-scan 0.2.0` |

Exit codes: **0** = no finding at or above the threshold, **1** = policy failure
(findings at/above `--fail-on`), **2** = usage or scan error.

Skipped directories: `.git`, `node_modules`, `venv`/`.venv`, `dist`, `build`, `target`,
`vendor`, caches, and similar. Binary files and files larger than 1 MB are skipped.
Secrets are **masked** in output (never printed in full).

---

## Rules (12 heuristics)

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

---

## Output examples

### `--format text`

```text
ravis-scan v0.2.0 — static EU AI Act & agentic-AI security heuristics
Target: demo-ai-app (14 text files scanned · AI project: yes · Agent project: yes)
Summary: 2 finding(s) — P0: 1, P1: 1, P2: 0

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

### `--format json`

```json
{
  "tool": "ravis-scan",
  "version": "0.2.0",
  "target": "demo-ai-app",
  "scanned_files": 14,
  "ai_project": true,
  "agent_project": true,
  "summary": {
    "total": 1,
    "by_priority": {"P0": 1, "P1": 0, "P2": 0},
    "rules_triggered": ["RAVIS-SEC-001"]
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
      "remediation": "Remove the literal value, rotate the exposed credential, and load it at runtime from a secret manager or environment variable (never from source, prompts, or logs)."
    }
  ]
}
```

### `--format markdown`

A Markdown report with a summary header, a findings table
(`| Priority | Rule | Checklist | Location | Finding |`), and a per-finding section with
checklist question, evidence, references, and remediation.

### CI usage

```bash
# Fail the build only on ship-blocking findings
python3 eu-ai-security/scanner/ravis_scan.py . --format json --fail-on p0 > ravis-report.json
```

---

## Limitations

- **Heuristics, not proof.** Regexes can miss real issues and can flag patterns used in
  tests, examples, or comments. Review every finding.
- **Absence rules are keyword-based.** A single `logger` or "approval" comment satisfies
  them; they indicate presence of a signal, not quality of the control.
- **Language coverage** is mostly Python / JavaScript / TypeScript / shell and common
  config formats (`.json`, `.yaml`, `.toml`, `.ini`, `.cfg`). Other languages are only
  partially covered by the generic secret and agent rules.
- **Secret detection is pattern-based** and limited to well-known prefixes plus generic
  quoted assignments; entropy-based detection and git-history scanning are out of scope
  for v0.2.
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

17 `unittest` cases cover positive and negative cases for every rule, output formats,
exit codes, secret masking, and a clean self-scan of this repository. No third-party
test dependencies.

## 한국어 핵심 요약

`ravis_scan.py`는 **설치·외부 패키지 없이 Python 3 표준 라이브러리만으로** 실행되는
정적 점검 CLI입니다. 저장소를 훑어 `checklist-v0.1.md`(52개 항목)의 해당 ID·우선순위
(P0/P1/P2)와 함께 결과를 보여 줍니다.

- **실행**: `python3 eu-ai-security/scanner/ravis_scan.py <대상폴더> [--format text|json|markdown] [--fail-on p0|p1|none]`
- **규칙 12개**:
  - 하드코딩된 API 키·시크릿(`SEC-001`), 저장소에 커밋된 `.env`·키 파일(`SEC-002`)
  - `eval`/`exec`·`new Function`(`EXE-003`), `shell=True`·`os.system` 류 셸 실행(`EXE-004`)
  - 에이전트 권한 우회 플래그(`AGT-005`), 와일드카드 도구 권한(`AGT-006`)
  - 에이전트 프로젝트의 사람 승인·킬스위치 신호 부재(`HUM-007`), 프롬프트 파일의
    신뢰할 수 없는 입력 경계 문구 부재(`PRM-008`)
  - AI 프로젝트의 감사 로그·트레이스 신호 부재(`LOG-009`), AI 상호작용 고지 부재
    (`DSC-010`, EU AI Act 제50조)
  - AI SDK 버전 미고정(`SUP-011`), `SECURITY.md` 취약점 신고 경로 부재(`GOV-012`)
- **출력 안전**: 탐지된 시크릿 값은 마스킹(`sk-p…[redacted:N chars]`)되어 출력됩니다.
- **종료 코드**: `--fail-on p0`이면 P0 이슈가 있을 때 1, 없으면 0 (CI 연동용).
- **테스트**: `python3 -m unittest discover -s eu-ai-security/scanner -v` (17개 통과).
- **면책**: 규칙 기반 **휴리스틱 정적 점검**이며 법률 자문·보안 보증·컴플라이언스 인증이
  아닙니다. 발견 항목은 사람이 검토하고, 최종 판단은 체크리스트와 공식 원문으로 하세요.

## Changelog

- **v0.2.0 (2026-12-23)** — Initial public release: 12-rule static scanner mapped to
  `checklist-v0.1.md`, text/JSON/Markdown output, `--fail-on` exit policy, 17 unit tests.
