# RAVIS (Rafael-JAVIS)

**Open Knowledge & Agentic AI Governance**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Status: v0.6](https://img.shields.io/badge/status-v0.6-blue.svg)](https://github.com/Rafael-JaHoon-Kim/RAVIS_Rafael-JAVIS)

> A small public open-source workshop for people who build with AI and want to do it
> responsibly: practical **EU AI Act & agentic AI security checklists**, reusable
> **AI workflow playbooks**, and a bilingual **reading insight archive**.

RAVIS is a personal, hobby, **non-commercial** open-source project. Everything here is
shared as general information and open standards — not legal advice, and not a product.

---

## Why RAVIS?

Agentic AI is moving faster than the governance around it. A solo developer or a small team
can now ship an "agent" that reads email, calls tools, moves money, or writes to production
in a weekend — often without a risk inventory, a kill-switch, an audit log, or a permission
boundary.

RAVIS collects the minimum practical layer that closes that gap, week by week, in public:

- **Checklists** grounded in public regulation and open standards (EU AI Act, OWASP, GDPR).
- **Playbooks** that turn repeatable thinking into reusable prompts and AI OS workflows.
- **Insights** from reading classics, archived in both Korean and English.

## Philosophy

| Principle | What it means here |
| --- | --- |
| **Human Agency** | AI extends judgment; it never replaces human responsibility. A human stays accountable, can override, and can stop. |
| **Knowledge Sovereignty** | Knowledge should live in open, portable, forkable formats — Markdown, not lock-in. |
| **Open Standards** | Everything maps back to public standards (EU AI Act, OWASP GenAI Security Project, ISO/IEC, GDPR) so anyone can verify it. |
| **Non-commercial Hobby Open Source** | A personal weekend lab, published under MIT. Free to read, use, and improve. No vendor, no sponsorship, no company affiliation. |

## Three tracks & weekly publishing rhythm

New work is published in a weekly rotation (Asia/Seoul):

| Day | Track | What gets published |
| --- | --- | --- |
| **Mon · Wed · Fri** | [`eu-ai-security/`](eu-ai-security/) | EU AI Act & Agentic AI Security Checklist & Open-Source CLI |
| **Tue · Thu** | [`playbooks/`](playbooks/) | Practical Prompts & AI OS Workflow Playbooks |
| **Sat · Sun** | [`insights/`](insights/) | Bilingual Reading & Strategic Insight Archive (from *Sharing Insights*) |

## Repository map

```text
RAVIS_Rafael-JAVIS/
├── README.md                          ← you are here
├── LICENSE                            ← MIT License
├── eu-ai-security/                    ← Mon · Wed · Fri
│   ├── README.md
│   ├── checklist-v0.1.md              ← EU AI Act + OWASP checklist (v0.1)
│   ├── scanner/                       ← zero-dep static CLI scanner (v0.6)
│   │   ├── README.md                  ← quick start, 22 rules, article-summary, ignore/baseline, SARIF
│   │   ├── ravis_scan.py              ← ravis-scan CLI (stdlib only)
│   │   ├── test_ravis_scan.py         ← unittest suite (46 tests)
│   │   └── examples/
│   │       └── github-action-example.yml  ← copy-paste workflow with SARIF upload
│   └── examples/                      ← worked benchmarks for the scanner
│       └── benchmark-01-mcp-and-agent/  ← vulnerable vs hardened agent sample + walkthrough
├── playbooks/                         ← Tue · Thu
│   ├── README.md                      ← index & contribution rules
│   ├── 01-from-loop-to-spiral-review.md
│   ├── 02-epistemic-hygiene-protocol.md
│   ├── 03-agent-delegation-and-review-gate.md
│   └── 04-ai-data-minimization-and-3-gate-review.md
└── insights/                          ← Sat · Sun
    ├── README.md                      ← archive index
    ├── 01-faust-little-prince.md      ← Goethe's *Faust* × *The Little Prince*
    ├── 02-nexus-siddhartha.md         ← Harari's *Nexus* × Hesse's *Siddhartha*
    ├── 03-alchemist-lost-soul.md      ← Coelho's *The Alchemist* × *Lost Soul*
    └── 04-little-prince-i-love-you.md ← Saint-Exupéry's *The Little Prince* × *I Love You Through and Through*
```

## Roadmap

- **v0.1 — Foundations (Dec 2026)**
  - EU AI Act & Agentic AI Security Checklist v0.1
  - Playbook index and playbooks 01–04: *From Loop to Spiral Daily Review*, *Epistemic
    Hygiene & Blind-Spot Mirror Protocol*, *Agent Delegation & Human Review Gate
    Playbook*, and *AI Data Minimization & 3-Gate Pre-Flight Review Playbook*
  - Bilingual insight archive started (issues 01–04; new issue every weekend, Sat · Sun)
- **v0.2 — Open-source CLI scanner (shipped, Dec 2026)**
  - [`eu-ai-security/scanner/ravis_scan.py`](eu-ai-security/scanner/README.md) — a
    zero-dependency Python 3 static scanner with 12 heuristic rules mapped to the
    RAVIS checklist (text + JSON + Markdown, `--fail-on p0|p1|none` for CI).
- **v0.3 — SARIF output & CI example (shipped, 2026-12-25)**
  - `--format sarif` emits SARIF 2.1.0 for GitHub Code Scanning, plus `--output FILE`.
  - Copy-paste workflow with Code Scanning upload:
    [`eu-ai-security/scanner/examples/github-action-example.yml`](eu-ai-security/scanner/examples/github-action-example.yml)
    (copy it to `.github/workflows/ravis-scan.yml` in your repository; it runs the unit
    tests and a self-scan on push and pull requests).
- **v0.4 — Ignore support & new agentic security rules (shipped, 2026-12-28)**
  - `.ravisignore` + inline `# ravis-ignore: <RULE_ID>` suppression, `--show-ignored`,
    and a suppressed-count summary in every report.
  - Four new rules (16 total): insecure deserialization (`RAVIS-EXE-013`), TLS
    verification disabled (`RAVIS-NET-014`), mutable remote model/prompt fetch or
    plain HTTP (`RAVIS-SUP-015`), and remote code loading (`RAVIS-SUP-016`).
  - 29 unit tests; the repository self-scan stays clean.
- **v0.5 — Baseline regression gating & three new rules (shipped, 2026-12-30)**
  - Deterministic content fingerprints plus `--save-baseline FILE` / `--baseline FILE`
    (CI gates only on new findings) and `--show-baseline` audit output across text / JSON /
    Markdown / SARIF.
  - Three new rules (19 total): wildcard MCP/tool-server binding or wildcard CORS with
    credentials (`RAVIS-MCP-017`, P1), dynamic shell helper or wildcard tool approval in
    agent config (`RAVIS-AGT-018`, P0), and raw prompt/credential log payload
    (`RAVIS-PII-019`, P0).
  - 38 unit tests; the repository self-scan stays clean (0 active findings — the
    benchmark's intentionally vulnerable sample is excluded by the root `.ravisignore`).
  - Worked benchmark: [`eu-ai-security/examples/benchmark-01-mcp-and-agent/`](eu-ai-security/examples/benchmark-01-mcp-and-agent/README.md)
    — a vulnerable agent sample beside its hardened twin, with the real scan output.
- **v0.6 — EU AI Act article summary & three new rules (current, 2027-01-01)**
  - `--article-summary` (or `--format article-summary`): aggregates the active findings
    by EU AI Act article (`Art. 12`, `Art. 14`, `Art. 19`, `Art. 50`, …) × priority
    (`P0`/`P1`/`P2`) — a per-article table plus a priority breakdown for an at-a-glance
    audit readiness view. Existing text / JSON / Markdown / SARIF formats, baselines, and
    `.ravisignore` behaviour are unchanged.
  - Three new rules (22 total): AI-generated content published without a disclosure or
    provenance marker (`RAVIS-TRN-020`, P1, Art. 50), audit logging disabled or discarded
    immediately (`RAVIS-LOG-021`, P1, Art. 12 / Art. 19), and human-oversight
    (human-in-the-loop) bypass flags (`RAVIS-OVR-022`, P0, Art. 14).
  - 46 unit tests; the repository self-scan stays clean (0 active findings).
- **v0.7 (planned)**
  - Pull-request annotations, broader rule coverage, and a Markdown system-manifest input.

## How to use this repository

1. **Building an AI feature or agent?** Start with the P0 items in
   [`eu-ai-security/checklist-v0.1.md`](eu-ai-security/checklist-v0.1.md). They take minutes
   to answer and are the ones you should not ship without. Then run the static scanner:
   `python3 eu-ai-security/scanner/ravis_scan.py .` ([scanner README](eu-ai-security/scanner/README.md)).
   New here? Start from the worked example — a vulnerable agent sample beside its
   hardened twin: [`eu-ai-security/examples/benchmark-01-mcp-and-agent/`](eu-ai-security/examples/benchmark-01-mcp-and-agent/README.md).
2. **Want a repeatable thinking routine?** Copy a prompt from [`playbooks/`](playbooks/).
3. **Looking for a calm read?** Browse [`insights/`](insights/).
4. **Found a gap or a mistake?** Open an issue or send a pull request. Corrections are
   welcome — especially to citations.

## Disclaimer

- This repository is **informational only** and does **not** constitute legal, compliance,
  or security advice. For regulatory decisions, read the official texts and consult a
  qualified professional.
- EU AI Act references are based on Regulation (EU) 2024/1689 as amended by the
  **Digital Omnibus on AI** (Regulation (EU) 2026/1744, in force 27 July 2026). Application
  dates and legal text can change; always verify against the official sources:
  - [EUR-Lex — Regulation (EU) 2024/1689](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R1689)
  - [EU AI Act Service Desk — Implementation timeline](https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline)
- OWASP references follow the **OWASP GenAI LLM Top 10 (2026)** and the
  **OWASP Top 10 for Agentic Applications (2026)**. OWASP content is licensed under
  CC BY-SA 4.0; references are paraphrased and attributed.
- This is a personal hobby project. It is not affiliated with, endorsed by, or representing
  any employer or organization.

## License

[MIT](LICENSE) © 2026 Rafael JaHoon Kim

---

## 한국어 요약

**RAVIS (Rafael-JAVIS)** 는 AI를 다루는 개발자와 작은 팀이 실무에서 바로 쓸 수 있는
**EU AI Act · 에이전트 AI 보안 체크리스트**, **AI OS 워크플로우 플레이북**, **한·영 독서 통찰
아카이브**를 공개로 쌓아 가는 비영리 취미 오픈소스 저장소입니다.

- **철학**: 인간 주체성(Human Agency) · 지식 주권(Knowledge Sovereignty) · 공개 표준(Open
  Standards) · 비영리 취미 오픈소스(MIT).
- **주간 연재 리듬 (Asia/Seoul)**
  - **월 · 수 · 금** — `eu-ai-security/`: EU AI Act & 에이전트 AI 보안 체크리스트 · 오픈소스 CLI
  - **화 · 목** — `playbooks/`: 실전 프롬프트 · AI OS 워크플로우 플레이북 — 01(루프→나선), 02(인식론적 위생), 03(에이전트 위임·검토 게이트, 2026-12-29), 04(AI 데이터 최소화·3게이트 사전 검토, 2026-12-31)
  - **토 · 일** — `insights/`: 한·영 독서 통찰 아카이브 (*공유하는 통찰*) — 01(파우스트×어린 왕자), 02(넥서스×싯다르타, 2026-12-26), 03(연금술사×잃어버린 영혼, 2026-12-27), 04(어린 왕자×사랑해 사랑해 사랑해, 2027-01-02)
- **로드맵**: v0.1 체크리스트 → v0.2 정적 CLI 스캐너 → v0.3 SARIF 2.1.0 · CI 예시(2026-12-25) → v0.4 억제(.ravisignore·인라인 주석) + 에이전트 보안 규칙 4개(규칙 16개, 2026-12-28) → v0.5 베이스라인 게이팅 + 규칙 3개(규칙 19개, 2026-12-30) → v0.6 조항별 요약(`--article-summary`) + 규칙 3개(규칙 22개, 2027-01-01) → v0.7 PR 어노테이션·규칙 확장(계획)
- **면책**: 법률·컴플라이언스 조언이 아닙니다. 규정 판단은 공식 원문과 전문가를 확인하세요.
  개인의 취미 오픈소스 프로젝트이며 어떤 회사와도 무관합니다.
- **라이선스**: MIT License © 2026 Rafael JaHoon Kim
