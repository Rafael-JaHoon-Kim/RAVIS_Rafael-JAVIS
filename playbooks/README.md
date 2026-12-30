# playbooks — Practical Prompts & AI OS Workflow Playbooks

**Tue · Thu track** — small, copy-pasteable AI workflows that turn a fuzzy task into a
repeatable routine. Every playbook is written to be used in 5–15 minutes with any capable
chat model or agent, in English and Korean.

## Playbook index

| # | Playbook | Use it for | Time | Status |
| --- | --- | --- | --- | --- |
| 01 | [From Loop to Spiral — Daily Review](01-from-loop-to-spiral-review.md) | Turning a repetitive day into one concrete upward change | 10–15 min | Published (v0.1) |
| 02 | [Epistemic Hygiene & Blind-Spot Mirror Protocol](02-epistemic-hygiene-protocol.md) | Labeling fact / inference / hypothesis / interpretation / speculation and making the AI challenge you instead of flatter you | 5–15 min | Published (v0.1) |
| 03 | [Agent Delegation & Human Review Gate Playbook](03-agent-delegation-and-review-gate.md) | Briefing an AI agent so it knows its limits, then gating and auditing what it did | 10–20 min | Published (v0.1) |
| 04 | [AI Data Minimization & 3-Gate Pre-Flight Review Playbook](04-ai-data-minimization-and-3-gate-review.md) | Keeping personal data out of a model call unless the task needs it — data scope, human review, audit trail | 10–15 min | Published (v0.1) |
| 05 | Decision pre-mortem with an AI mirror | Stress-testing a decision before committing | — | Planned |
| 06 | Book × Life insight extractor | Turning one book into one question and one action | — | Planned |

*"Planned" items are ideas for upcoming Tue/Thu releases — they may change. The earlier
"Agent permission review" idea is now folded into playbook 03 (Pre-Action Gate), and
playbook 04 is its data-minimisation companion.*

## What counts as a playbook here

Each playbook is a single Markdown file with the same anatomy:

1. **When to use** — the trigger and the time budget.
2. **Inputs** — what you fill in before running it.
3. **Prompt — English** — copy-paste block with `{{PLACEHOLDERS}}`.
4. **Prompt — 한국어** — the same prompt, ready to paste.
5. **Example** — a short, fictional illustration of a good output.
6. **Variations** — smaller, weekly, or team versions.
7. **Guardrails** — privacy, limits, and what the AI must not decide for you.

## How to use a playbook

1. Open the playbook and read **When to use** and **Guardrails**.
2. Prepare the **Inputs**. Replace every `{{PLACEHOLDER}}` — do not leave one blank.
3. Copy the prompt block into your model or agent.
4. Read the answer as a mirror, not an oracle: keep the final judgment yourself.
5. If it helps, keep the output and re-run the same playbook next week to see the change.

## Contribution rules

- **One playbook per file** — name it `NN-kebab-case-title.md`, numbered in order.
- Follow the anatomy above (all seven sections).
- Keep prompts **model-agnostic**; no vendor-specific APIs.
- **No personal data, no customer data, no confidential or employer-specific material.**
  Examples must be clearly fictional.
- Everything is shared under the repository's [MIT License](../LICENSE). By contributing you
  agree your contribution is licensed under the same terms.
- Be honest about limits: a playbook is a thinking aid, not therapy, medical, legal, or
  financial advice.

## 한국어 요약

`playbooks/`는 프롬프트와 AI OS 워크플로우를 **한 편씩 공개로 쌓는 트랙**입니다(매주 화·목).

- **구성**: 언제 쓰는지 · 입력값 · 영문 프롬프트 · 한국어 프롬프트 · 예시 · 변형 · 가드레일.
- **01편** — *From Loop to Spiral Daily Review*: 반복적인 하루 회고를 상위 도약으로 바꾸는
  10분 프롬프트(영문·한국어 복붙 가능).
- **02편** — *Epistemic Hygiene & Blind-Spot Mirror Protocol*: 사실·추론·가설·해석·추측 5층
  라벨로 주장을 구분하고, AI가 아첨 대신 반론·맹점·반증 질문을 던지게 하는 5~15분 세션
  프롬프트(영문·한국어 핵심판 복붙 가능).
- **03편** — *Agent Delegation & Human Review Gate Playbook*: AI 에이전트에게 일을 맡기기 전
  위임 브리프(Tier 0 사람 전담 · Tier 1 초안+게이트 · Tier 2 가드레일 안 자율)와 사전 게이트·
  사후 감사 체크리스트(영문·한국어 복붙 가능).
- **04편** — *AI Data Minimization & 3-Gate Pre-Flight Review Playbook*: 모델 호출 전에 필요한
  필드만 남기고 사람이 정확한 페이로드를 승인하며 감사 기록을 남기는 **Gate 1 데이터 범위 ·
  Gate 2 사람 검토 · Gate 3 감사 추적** 사전 검토 프롬프트(영문·한국어 복붙 가능).
- **사용법**: `{{...}}` 자리표시자를 모두 채워 모델에 붙여넣고, 결과는 판단 재료로만 삼가
  최종 결정은 직접 합니다.
- **기여 규칙**: 파일 하나에 플레이북 하나, 개인정보·고객정보·회사 기밀 금지, 예시는 가상의
  내용으로, MIT 라이선스.
