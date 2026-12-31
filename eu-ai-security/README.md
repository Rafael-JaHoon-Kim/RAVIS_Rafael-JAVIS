# eu-ai-security — EU AI Act & Agentic AI Security

**Mon · Wed · Fri track** — a practical checklist and open-source CLI scanner for teams
building or deploying AI systems and AI agents (v0.3 adds SARIF 2.1.0 output; v0.4 adds
ignore suppression and four agentic security rules; v0.5 adds baseline regression gating
and three new rules; v0.6 adds an EU AI Act article summary and three new rules —
22 rules total).

> This track is **general information**, not legal advice. Always verify against the official
> regulation text and the current EU AI Act implementation timeline.

## What is in this folder

| File | Version | What it is |
| --- | --- | --- |
| [`checklist-v0.1.md`](checklist-v0.1.md) | v0.1 (2026 edition) | EU AI Act & Agentic AI Security Checklist — 52 items across 6 sections, each with a check question, references, and a P0/P1/P2 priority. |
| [`scanner/`](scanner/README.md) | v0.6.0 | `ravis_scan.py` — zero-dependency Python 3 static CLI scanner (22 heuristic rules mapped to checklist IDs, text/JSON/Markdown/SARIF 2.1.0, `--fail-on` for CI, `.ravisignore` + inline `# ravis-ignore: <RULE_ID>` suppression, `--show-ignored`, `--save-baseline` / `--baseline` / `--show-baseline` regression gating, `--article-summary` EU AI Act article × priority roll-up) + 46 unit tests + GitHub Actions copy-paste example. |
| [`examples/benchmark-01-mcp-and-agent/`](examples/benchmark-01-mcp-and-agent/README.md) | benchmark 01 (v0.5 rules) | Worked `ravis-scan` benchmark: an intentionally vulnerable agent sample (`RAVIS-MCP-017`, `RAVIS-AGT-018`, `RAVIS-PII-019`) beside its hardened twin that scans clean, with per-rule **Why it matters** / **What changed** notes and the real scan output. |

Quick start for the scanner:

```bash
python3 eu-ai-security/scanner/ravis_scan.py . --format text

# SARIF 2.1.0 for GitHub Code Scanning
python3 eu-ai-security/scanner/ravis_scan.py . --format sarif --output ravis-results.sarif --fail-on p0

# Review findings suppressed by .ravisignore or inline `# ravis-ignore: <RULE_ID>` comments
python3 eu-ai-security/scanner/ravis_scan.py . --show-ignored

# Baseline regression gating: record known findings, fail CI only on new ones
python3 eu-ai-security/scanner/ravis_scan.py . --save-baseline ravis-baseline.json --fail-on none
python3 eu-ai-security/scanner/ravis_scan.py . --baseline ravis-baseline.json --fail-on p0

# EU AI Act article x priority roll-up (audit readiness view)
python3 eu-ai-security/scanner/ravis_scan.py . --article-summary
```

## Who it is for

- Solo developers, indie builders, and small teams shipping LLM features or AI agents.
- Teams preparing an internal AI governance or procurement review.
- Anyone who wants a short, verifiable list of what "good" looks like before reading the full
  regulation.

## The six sections at a glance

| # | Section | Focus | Example references |
| --- | --- | --- | --- |
| 1 | **Risk Classification** | Inventory, prohibited practices, high-risk mapping, role in the value chain | EU AI Act Art. 5, 6, Annex III, Art. 4, 25 |
| 2 | **Human Oversight & Kill-Switch** | Accountable human, stop button, approval gates, automation bias | EU AI Act Art. 14, 26; OWASP ASI09, ASI10 |
| 3 | **Tool / Permission Boundaries** | Least agency, scoped credentials, sandbox, output handling | OWASP LLM03, LLM10; ASI02, ASI03, ASI05 |
| 4 | **Prompt Injection & Supply Chain** | Untrusted input, injection tests, AI-BOM, MCP vetting, memory policy | OWASP LLM01, LLM04, LLM05, LLM09; ASI01, ASI04, ASI06, ASI07 |
| 5 | **Audit Logging & Data Privacy** | Tamper-evident logs, retention, minimisation, DPIA, breach clocks | EU AI Act Art. 12, 26(6), 73; GDPR Art. 5, 22, 33, 35 |
| 6 | **Disclosure & Transparency** | AI identity notice, synthetic-content marking, model card, uncertainty | EU AI Act Art. 50, 13; OWASP LLM07, LLM08 |

## How to use the checklist

1. Pick **one AI system or agent** (one checklist per system, not per company).
2. Work through the **P0 (ship-blocking)** items first — they are the minimum bar.
3. Tick `[ ]` → `[x]` as you verify each item, and note the evidence (file, ticket, link).
4. Record the result in the "Quick score" table at the end of the checklist.
5. Re-run the checklist whenever the model, tools, data, or use case changes.

Priority legend:

- **P0** — ship-blocking; do not expose to real users, data, or money without it.
- **P1** — production hygiene; close before production use or within 30 days of launch.
- **P2** — maturity and continuity; revisit quarterly.

## 2026 timeline in one table

Based on the AI Act as amended by the **Digital Omnibus on AI**
(Regulation (EU) 2026/1744, in force 27 July 2026):

| Date | Milestone |
| --- | --- |
| 1 Aug 2024 | AI Act enters into force |
| 2 Feb 2025 | Prohibited practices (Art. 5) and AI literacy (Art. 4) apply |
| 2 Aug 2025 | General-purpose AI (GPAI) model rules apply; governance in place |
| **2 Aug 2026** | Majority of rules apply — **transparency obligations (Art. 50) apply**; enforcement begins |
| **2 Dec 2026** | New Art. 5 prohibitions (non-consensual sexual deepfakes, child sexual abuse material) apply; end of the Art. 50(2) transition for synthetic-content systems already on the market before 2 Aug 2026 |
| 2 Aug 2027 | Member States should have an AI regulatory sandbox operational |
| **2 Dec 2027** | High-risk **Annex III** obligations (Chapter III, Sections 1–3) apply |
| **2 Aug 2028** | High-risk **Annex I** (AI embedded in regulated products) obligations apply |

Sources: [EU AI Act Service Desk — Implementation timeline](https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline),
[EUR-Lex — Regulation (EU) 2024/1689 (consolidated 27 July 2026)](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R1689),
[Regulation (EU) 2026/1744](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32026R1744).

## Roadmap for this track

- **v0.1** — Checklist (shipped): 52 items, 6 sections, references, priorities.
- **v0.2** — [`scanner/`](scanner/README.md) `ravis-scan` (shipped): a Python
  zero-dependency static CLI that scans a repository and reports heuristic findings
  mapped to checklist IDs (text + JSON + Markdown), P0 first, with `--fail-on` for CI.
- **v0.3** — CI integration (shipped, 2026-12-25): `--format sarif` (SARIF 2.1.0 for GitHub
  Code Scanning), `--output FILE`, and a copy-paste workflow example with `upload-sarif` in
  `scanner/examples/github-action-example.yml`.
- **v0.4** — Ignore suppression and new agentic security rules (shipped, 2026-12-28):
  `.ravisignore` (path globs with `!` negation, `rule:` repo-wide suppression), inline
  `# ravis-ignore: <RULE_ID>` comments, `--show-ignored` across text/JSON/Markdown/SARIF,
  suppressed-count summary, and four new rules (16 total): insecure deserialization
  (`RAVIS-EXE-013`), TLS verification disabled (`RAVIS-NET-014`), mutable remote
  model/prompt fetch or plain HTTP (`RAVIS-SUP-015`), and remote code loading
  (`RAVIS-SUP-016`). 29 unit tests.
- **v0.5** — Baseline regression gating and three new rules (shipped, 2026-12-30):
  deterministic content fingerprints, `--save-baseline FILE` (JSON manifest with
  `schema_version`, `tool_version`, `fingerprints`), `--baseline FILE` (suppresses known
  findings so CI gates only on new ones), `--show-baseline` audit output across
  text/JSON/Markdown/SARIF; new rules (19 total): wildcard MCP/tool server binding or
  wildcard CORS + credentials (`RAVIS-MCP-017`, P1), dynamic shell helper or wildcard
  tool approval in agent config (`RAVIS-AGT-018`, P0), and raw prompt/credential/PII log
  payload (`RAVIS-PII-019`, P0). 38 unit tests. Worked benchmark:
  [`examples/benchmark-01-mcp-and-agent/`](examples/benchmark-01-mcp-and-agent/README.md)
  — a vulnerable agent sample and its hardened twin.
- **v0.6** — EU AI Act article summary and three new rules (shipped, 2027-01-01):
  `--article-summary` (or `--format article-summary`) aggregates the active findings by
  EU AI Act article (`Art. 12`, `Art. 14`, `Art. 19`, `Art. 50`, …) × priority
  (`P0`/`P1`/`P2`) with a per-article table and a priority breakdown; new rules (22
  total): AI-generated content published without disclosure/provenance
  (`RAVIS-TRN-020`, P1, `EAS-47`, Art. 50), audit logging disabled or discarded
  (`RAVIS-LOG-021`, P1, `EAS-37`, Art. 12 / Art. 19), and human-oversight bypass flags
  (`RAVIS-OVR-022`, P0, `EAS-11`, Art. 14). 46 unit tests.

## Contributing

Corrections to citations, missing checklist items, and translations are welcome. Open an
issue with the article or OWASP ID you are referencing. Keep contributions general and
public-safe: no client data, no personal data, no confidential material.

## 한국어 요약

`eu-ai-security/`는 **EU AI Act(2026년 집행 기준, Digital Omnibus 반영)** 와 **OWASP GenAI
Top 10(LLM 2026 · Agentic 2026)** 같은 공개 표준을 실무자가 바로 점검할 수 있게 정리한
체크리스트 트랙입니다.

- **v0.1 체크리스트**: 위험 분류 · 인간 감독과 킬스위치 · 도구/권한 경계 · 프롬프트 인젝션과
  공급망 · 감사 로그와 데이터 프라이버시 · 공개와 투명성 — 6개 섹션 52개 항목, 항목마다
  점검 질문·관련 조항·우선순위(P0/P1/P2).
- **v0.2 스캐너**: `scanner/ravis_scan.py` — 설치 없는 Python 3 표준 라이브러리 CLI.
  12개 휴리스틱 규칙을 체크리스트 ID(EAS-xx)에 매핑해 text/JSON/Markdown으로 보고.
- **v0.3 (2026-12-25)**: `--format sarif`(SARIF 2.1.0, GitHub Code Scanning 연동)·`--output`
  옵션, 복붙용 `scanner/examples/github-action-example.yml`, 테스트 22개.
- **v0.4 (2026-12-28)**: 억제(ignore) 지원과 에이전트 보안 규칙 4개 추가(총 16개).
  - `.ravisignore`(경로 글롭 + `!` 재포함 + `rule:RAVIS-XXX-NNN` 규칙 단위 억제) 및 인라인
    `# ravis-ignore: <RULE_ID>` 주석.
  - `--show-ignored`로 억제된 항목까지 text/JSON/Markdown/SARIF에 표시, 요약에 `suppressed`
    건수 항상 표시.
  - 신규 규칙: 안전하지 않은 역직렬화(`EXE-013`), TLS 검증 비활성화(`NET-014`), 가변 원격
    참조·평문 HTTP(`SUP-015`), 원격 코드 로딩(`SUP-016`). 테스트 29개.
- **v0.5 (2026-12-30)**: 베이스라인 회귀 게이팅과 규칙 3개 추가(총 19개).
  - 결정적 지문(규칙 ID + 정규화 경로 + 줄 내용 해시 — 줄 번호 이동에 견딤),
    `--save-baseline FILE`(JSON 매니페스트: `schema_version`·`tool_version`·`fingerprints`),
    `--baseline FILE`(기존 발견 억제 — 새 발견만 `--fail-on`에 반영), `--show-baseline` 감사
    출력. 요약에 `baselined` 건수 항상 표시.
  - 신규 규칙: MCP·도구 서버 와일드카드 바인딩·CORS(`MCP-017`, P1), 동적 셸 헬퍼·에이전트
    설정 와일드카드 승인(`AGT-018`, P0), 민감 프롬프트·자격증명 로그 기록(`PII-019`, P0).
    테스트 38개.
- **v0.6 (2027-01-01)**: EU AI Act 조항별 요약 `--article-summary`와 규칙 3개 추가(총 22개).
  - `--article-summary`(=`--format article-summary`): 현재 활성 발견을 EU AI Act 조항별
    (`Art. 12`, `Art. 14`, `Art. 19`, `Art. 50` …) × 우선순위(`P0/P1/P2`)로 집계한 감사 준비도
    표를 출력. 기존 text/json/markdown/sarif 출력·베이스라인·`.ravisignore` 동작은 그대로.
  - 신규 규칙: AI 생성 콘텐츠 고지·출처 누락(`TRN-020`, P1, `EAS-47`, Art. 50), 감사 로그
    비활성화·즉시 폐기(`LOG-021`, P1, `EAS-37`, Art. 12/19), 인간 감독 우회 플래그
    (`OVR-022`, P0, `EAS-11`, Art. 14). 테스트 46개.
- **사용법**: AI 시스템(또는 에이전트) 1개당 체크리스트 1장. P0부터 확인하고, 변경 시 재점검.
- **로드맵**: v0.1 체크리스트 → v0.2 정적 CLI 스캐너 → v0.3 SARIF·GitHub Actions 예시 → v0.4
  억제·규칙 확장 → v0.5 베이스라인 게이팅·규칙 3개 → v0.6 조항별 요약·규칙 3개(공개) →
  v0.7 PR 어노테이션·규칙 확장(계획).
- **주의**: 일반 정보이며 법률 조언이 아닙니다. 공식 원문과 최신 시행 일정을 확인하세요.
