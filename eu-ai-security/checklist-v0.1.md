---
title: "RAVIS EU AI Act & Agentic AI Security Checklist — v0.1"
version: "0.1 (2026 edition)"
updated: "2026-12-22"
license: "MIT"
language: "en (with Korean summaries)"
references:
  - "Regulation (EU) 2024/1689 (AI Act), consolidated version of 27 July 2026 as amended by Regulation (EU) 2026/1744 (Digital Omnibus on AI)"
  - "OWASP GenAI LLM Top 10 (2026)"
  - "OWASP Top 10 for Agentic Applications (2026)"
  - "Regulation (EU) 2016/679 (GDPR)"
---

# RAVIS EU AI Act & Agentic AI Security Checklist — v0.1

**Version 0.1 (2026 edition) · Updated 2026-12-22 · MIT License**

A practical, self-assessment checklist for developers, small teams, and indie builders who
are shipping LLM features and AI agents. It translates the **EU AI Act (2026 enforcement
baseline)** and the **OWASP GenAI security standards** into 52 checkable questions, each with
a reference and a priority.

> **Not legal advice.** This checklist is general information. Regulatory obligations depend
> on your role, use case, and jurisdiction — read the official texts and consult a qualified
> professional for decisions.

---

## How to use this checklist

- **One checklist per AI system or agent** (not per company).
- Work through **P0 (ship-blocking)** first. A system is not ready to touch real users, data,
  or money until every applicable P0 item is verified.
- Tick `[ ]` → `[x]` and note the evidence (file path, ticket, link, test name).
- Complete the **Quick score** at the end and re-run the checklist whenever the model, tools,
  data, or purpose changes.

### Priority legend

| Priority | Meaning | When to fix |
| --- | --- | --- |
| **P0** | Ship-blocking | Before public launch / before the agent touches real data, money, or external systems |
| **P1** | Production hygiene | Before production use, or within 30 days of launch |
| **P2** | Maturity & continuity | Governance work; revisit every quarter |

### Reading the references

- **EU AI Act** — Regulation (EU) 2024/1689, consolidated version of 27 July 2026 including
  amendments by Regulation (EU) 2026/1744 (**Digital Omnibus on AI**).
- **OWASP LLMxx** — OWASP GenAI **LLM Top 10 2026** (published 4 August 2026).
- **OWASP ASIxx** — OWASP **Top 10 for Agentic Applications 2026** (published December 2025).
- **GDPR Art. xx** — Regulation (EU) 2016/679.

### 2026 timeline snapshot

| Date | Milestone |
| --- | --- |
| 1 Aug 2024 | AI Act entered into force |
| 2 Feb 2025 | Prohibitions (Art. 5) and AI literacy (Art. 4) apply |
| 2 Aug 2025 | General-purpose AI (GPAI) model rules apply; governance in place |
| **2 Aug 2026** | Majority of rules apply — **transparency (Art. 50) applies**; enforcement begins |
| **2 Dec 2026** | New Art. 5 prohibitions (non-consensual sexual deepfakes, CSAM) apply; end of the Art. 50(2) transition for synthetic-content systems placed on the market before 2 Aug 2026 |
| 2 Aug 2027 | AI regulatory sandboxes in Member States |
| **2 Dec 2027** | High-risk **Annex III** obligations (Chapter III, Sections 1–3) apply |
| **2 Aug 2028** | High-risk **Annex I** (embedded in regulated products) obligations apply |

Penalty ceiling for reference (Art. 99): non-compliance with the Art. 5 prohibitions — up to
**€35M or 7%** of worldwide annual turnover; most other operator obligations — up to **€15M or
3%**; supplying incorrect information — up to **€7.5M or 1%** (whichever is higher; lower
caps apply to SMEs and start-ups).

---

## 1. Risk Classification

- [ ] **EAS-01 · Do you keep a written inventory of every AI feature and agent?** — **P0**
  - List purpose, model + provider, data touched, tools/actions, affected users, and an accountable owner.
  - **Refs**: EU AI Act Art. 6 + Annex III; ISO/IEC 42001 §6.1; NIST AI RMF (GOVERN / MAP)
  - **KR**: 모든 AI 기능·에이전트의 목적, 모델·제공자, 접근 데이터, 도구, 영향받는 사용자, 책임자를 목록으로 관리한다.

- [ ] **EAS-02 · Have you screened the use case against the prohibited practices?** — **P0**
  - Check Art. 5: social scoring, manipulative or deceptive techniques, exploiting vulnerabilities, biometric categorisation of sensitive attributes, untargeted facial scraping, emotion recognition in the workplace/education, profiling-based predictive policing; from 2 Dec 2026 also non-consensual sexual deepfakes and child sexual abuse material.
  - **Refs**: EU AI Act Art. 5
  - **KR**: 사회적 점수화, 조작·착취, 민감 속성 생체 분류, 얼굴 무차별 수집, 직장·교육 감정 인식 등 Art. 5 금지 관행에 해당하지 않는지 먼저 확인한다.

- [ ] **EAS-03 · Is the system mapped to the high-risk Annex III categories?** — **P1**
  - Annex III areas: biometrics, critical infrastructure, education, employment and worker management, access to essential public/private services (e.g. credit scoring, insurance pricing), law enforcement, migration/asylum/border, justice. If yes, plan for Chapter III, Sections 1–3 from **2 Dec 2027** (Annex I products: 2 Aug 2028).
  - **Refs**: EU AI Act Art. 6(2) + Annex III; Art. 10–15, 17, 43, 49
  - **KR**: 생체인식, 교육, 고용·근로자 관리, 신용·보험 등 필수 서비스, 법집행, 이민 등 고위험 부속서 III 영역에 해당하는지 매핑하고 2027-12-02 대비를 시작한다.

- [ ] **EAS-04 · If you claim an Annex III system is not high-risk, is the Art. 6(3) assessment documented?** — **P2**
  - Record the assessment, sign-off, and evidence; provide it to authorities on request. Re-assess when the purpose changes.
  - **Refs**: EU AI Act Art. 6(3)–(4)
  - **KR**: 부속서 III에 걸리지만 고위험이 아니라고 판단했다면 그 근거를 문서화해 두어야 한다.

- [ ] **EAS-05 · Is your role in the AI value chain clear (provider, deployer, importer, distributor)?** — **P1**
  - Rebranding, substantially modifying, or repurposing a third-party high-risk system can make you a provider (Art. 25). If you distribute a general-purpose AI model, GPAI obligations apply since 2 Aug 2025 (Chapter V).
  - **Refs**: EU AI Act Art. 25; Chapter V
  - **KR**: 제공자·배포자(deployer)·수입자·유통자 중 내 위치를 명확히 하고, 제3자 모델을 개조·재브랜딩할 때 제공자 의무가 생기는지 확인한다.

- [ ] **EAS-06 · Do the people operating the AI have sufficient AI literacy?** — **P1**
  - Basic training on capabilities, limits, hallucination, privacy, and when to escalate. Applies since 2 Feb 2025 to providers and deployers.
  - **Refs**: EU AI Act Art. 4
  - **KR**: AI를 운영·사용하는 사람에게 기능·한계·환각·프라이버시·에스컬레이션 기준에 대한 기본 교육을 제공한다.

- [ ] **EAS-07 · Is the territorial scope checked (EU users, EU market, output used in the EU)?** — **P1**
  - The Act applies to providers placing systems on the EU market and to deployers established in the EU, plus certain third-country providers whose output is used in the EU.
  - **Refs**: EU AI Act Art. 2
  - **KR**: EU 시장·EU 사용자·EU에서 사용되는 결과물이 있는지 역외 적용 범위를 확인한다.

- [ ] **EAS-08 · Do you re-classify when the use case, model, tools, or data change?** — **P2**
  - Add a classification review to your release checklist and change log.
  - **Refs**: ISO/IEC 42001; NIST AI RMF (MANAGE)
  - **KR**: 용도·모델·도구·데이터가 바뀔 때 위험 분류를 다시 검토하도록 릴리스 체크리스트에 넣는다.

---

## 2. Human Oversight & Kill-Switch

- [ ] **EAS-09 · Does every AI system or agent have a named, accountable human owner?** — **P0**
  - A role (with a backup) who understands the system, reviews alerts, and can stop it — not "the team".
  - **Refs**: EU AI Act Art. 14(1), Art. 26(2); ISO/IEC 42001 §5.3
  - **KR**: AI 시스템·에이전트마다 책임자(및 대리인)를 이름으로 지정한다.

- [ ] **EAS-10 · Is there a tested kill-switch that stops the agent within minutes?** — **P0**
  - Halt execution, revoke credentials/tokens, pause queues, and put the system into a safe state. Exercise it (game day) and record the result.
  - **Refs**: EU AI Act Art. 14(4)(e); OWASP ASI10 Rogue Agents
  - **KR**: 몇 분 안에 에이전트를 멈추고 토큰을 회수하며 안전 상태로 전환하는 킬스위치를 실제로 테스트한다.

- [ ] **EAS-11 · Do high-impact actions require explicit human approval?** — **P0**
  - Payments, publishing, deletions, outbound email/messages, access changes, production config changes, and anything irreversible.
  - **Refs**: EU AI Act Art. 14(4)(d); OWASP LLM03 Excessive Agency; ASI02 Tool Misuse
  - **KR**: 결제·게시·삭제·외부 메시지 발송·권한 변경 등 되돌리기 어려운 고영향 행동은 사람의 명시적 승인을 거친다.

- [ ] **EAS-12 · Is human oversight competent, trained, resourced, and authorized?** — **P1**
  - Name who monitors what, how often they look, how much time they have, and what they can decide.
  - **Refs**: EU AI Act Art. 14(4)(a), Art. 26(2)
  - **KR**: 감독 담당자에게 필요한 역량·시간·권한을 실제로 부여한다.

- [ ] **EAS-13 · Does the interface counter automation bias (previews, sources, uncertainty)?** — **P1**
  - Show diffs and source citations, separate model suggestion from human decision, and never let a blank confirmation screen act as "review".
  - **Refs**: EU AI Act Art. 14(4)(b); OWASP ASI09 Human-Agent Trust Exploitation
  - **KR**: 미리보기·출처·불확실성 표시로 자동화 편향을 막는다. 빈 확인 화면은 검토가 아니다.

- [ ] **EAS-14 · Can a human override or reverse the decision or action?** — **P1**
  - Document the rollback path for each action type (undo a tool call, recall a message, revert a commit, restore data) and test it.
  - **Refs**: EU AI Act Art. 14(4)(d)
  - **KR**: 사람이 결정·행동을 무시·덮어쓰기·되돌리기(override/reverse) 할 수 있고, 그 절차를 문서화·테스트한다.

- [ ] **EAS-15 · For remote biometric identification (Annex III 1(a)), are two persons separately verifying?** — **P2**
  - No action or decision may be based on the identification unless separately verified and confirmed by at least two competent natural persons (limited exceptions for law enforcement, migration, border control, asylum).
  - **Refs**: EU AI Act Art. 14(5), Art. 12(3)
  - **KR**: 원격 생체인식 식별(부속서 III 1(a)) 결과는 최소 2명이 별도로 검증·확인해야 한다.

- [ ] **EAS-16 · Does the agent auto-pause on anomalies (loops, spend spikes, unusual tool calls)?** — **P0**
  - Hard caps and circuit breakers on retries, token spend, API cost, and call rate; alert the owner and fail closed.
  - **Refs**: OWASP LLM06 Unbounded Consumption; OWASP ASI08 Cascading Failures
  - **KR**: 반복 루프·비용 급증·비정상 도구 호출이 감지되면 자동 일시정지하는 회로 차단기를 둔다.

- [ ] **EAS-17 · Is there an incident escalation runbook (who gets paged, who revokes keys)?** — **P2**
  - Include model-provider contacts, customer communication template, and evidence-preservation steps; test the runbook at least once a year.
  - **Refs**: EU AI Act Art. 26(5), Art. 73; ISO/IEC 42001 §8
  - **KR**: 누가 호출받고, 누가 키를 회수하고, 어떻게 공지·증거보전 하는지 비상 대응 런북을 두고 연 1회 테스트한다.

---

## 3. Tool / Permission Boundaries

- [ ] **EAS-18 · Is agency minimized (deny by default, read-only before write)?** — **P0**
  - Every tool needs a stated reason. If a task can be done with retrieval only, do not grant write tools.
  - **Refs**: OWASP LLM03 Excessive Agency; ASI02 Tool Misuse; ISO/IEC 27001 A.8.2
  - **KR**: 필요한 도구만 최소 권한으로 허용한다. 기본은 거부이고, 쓰기보다 읽기 전용부터 시작한다.

- [ ] **EAS-19 · Are credentials per-agent, per-task, short-lived, and least-privilege?** — **P0**
  - No shared admin keys; use scoped tokens with expiry, separate identities per agent or tenant, and rotate regularly.
  - **Refs**: OWASP ASI03 Identity & Privilege Abuse; ISO/IEC 27001 A.5.15–A.5.18
  - **KR**: 에이전트·작업별로 분리된 단기·최소 권한 자격증명을 쓴다. 공용 관리자 키는 금지.

- [ ] **EAS-20 · Is there a confirmation step before irreversible or external-effect actions?** — **P0**
  - Sending, paying, deleting, publishing, deploying, and posting to a third-party system should pause for a human decision when the recipient or effect leaves your boundary.
  - **Refs**: OWASP LLM03 Excessive Agency; ASI02; EU AI Act Art. 14
  - **KR**: 외부로 나가거나 되돌릴 수 없는 행동 전에는 사람의 확인 단계를 둔다.

- [ ] **EAS-21 · Do shell, file, and browser tools run in a sandbox with allow-lists?** — **P0**
  - Restrict domains, paths, commands, and network egress; run as an unprivileged user; isolate secrets from the tool runtime.
  - **Refs**: OWASP ASI05 Unexpected Code Execution; ASI02 Tool Misuse
  - **KR**: 셸·파일·브라우저 도구는 샌드박스에서 도메인·경로·명령·네트워크를 허용목록으로 제한해 실행한다.

- [ ] **EAS-22 · Are agent, MCP, and A2A trust boundaries authenticated and pinned?** — **P1**
  - Authenticate every MCP server / agent, pin tool schemas and versions, validate manifests, and limit delegation depth.
  - **Refs**: OWASP ASI04 Agentic Supply Chain Vulnerabilities; ASI07 Insecure Inter-Agent Communication
  - **KR**: MCP 서버·에이전트 간 통신을 인증하고, 도구 스키마·버전을 고정하며 위임 깊이를 제한한다.

- [ ] **EAS-23 · Does delegation never amplify privilege?** — **P1**
  - A sub-agent inherits a subset of its parent's permissions and cannot grant itself or its children more.
  - **Refs**: OWASP ASI03; ASI07
  - **KR**: 하위 에이전트는 상위 에이전트 권한의 부분집합만 상속하며 권한을 확대할 수 없다.

- [ ] **EAS-24 · Are vector stores and memory isolated per tenant/user, with egress DLP?** — **P1**
  - Per-tenant namespaces in RAG and memory; block secrets/PII from leaving to external endpoints; log which context was retrieved.
  - **Refs**: OWASP LLM02 Sensitive Information Disclosure; LLM09 Vector & Embedding Weaknesses; ASI06 Memory & Context Poisoning; GDPR Art. 5, 32
  - **KR**: 벡터 저장소·메모리를 테넌트·사용자별로 격리하고, 외부로 나가는 데이터의 DLP를 건다.

- [ ] **EAS-25 · Are secrets kept out of prompts, system prompts, repos, and logs?** — **P0**
  - Use a secret manager with runtime injection; scan commits for credentials; assume anything placed in a prompt can be extracted.
  - **Refs**: OWASP LLM08 Hidden Context Exposure; LLM02 Sensitive Information Disclosure
  - **KR**: 프롬프트·시스템 프롬프트·저장소·로그에 비밀값을 넣지 않고 런타임에 주입한다.

- [ ] **EAS-26 · Is model output treated as untrusted input downstream?** — **P0**
  - Validate, encode, and parameterize before passing output to shells, SQL, HTML, browsers, or APIs; never let the model generate raw commands that are executed unescaped.
  - **Refs**: OWASP LLM10 Improper Output Handling; ASI05 Unexpected Code Execution
  - **KR**: 모델 출력은 신뢰하지 않는 입력으로 취급해 셸·SQL·HTML·API로 넘기기 전에 검증·인코딩·매개변수화한다.

- [ ] **EAS-27 · Are per-run budgets enforced (tool calls, tokens, spend, wall-clock)?** — **P1**
  - Hard stop and alert on exceeding budget; separate budgets per user/tenant to contain cost attacks.
  - **Refs**: OWASP LLM06 Unbounded Consumption
  - **KR**: 실행당 도구 호출 수·토큰·비용·실행 시간에 상한을 두고 초과 시 중단·알림한다.

---

## 4. Prompt Injection & Supply Chain

- [ ] **EAS-28 · Do prompts keep instructions and data separate and mark untrusted sources?** — **P0**
  - Delimit untrusted content (retrieved pages, emails, documents, tool outputs, memory) and instruct the model not to execute instructions found inside it; remember that this is mitigation, not a guarantee.
  - **Refs**: OWASP LLM01 Prompt Injection; ASI01 Agent Goal Hijack
  - **KR**: 검색 문서·이메일·도구 출력·메모리 등 신뢰할 수 없는 내용을 구분하고, 그 안의 지시를 따르지 않도록 설계한다(완전 방어는 아님).

- [ ] **EAS-29 · Is there an injection regression suite in CI?** — **P1**
  - Test direct and indirect injection (hidden text, images, tool outputs, memory, multi-agent messages) on every prompt or model change.
  - **Refs**: OWASP LLM01; MITRE ATLAS; NIST AI 100-2
  - **KR**: 직접·간접 프롬프트 인젝션 회귀 테스트를 CI에 넣어 프롬프트·모델 변경마다 돌린다.

- [ ] **EAS-30 · Do you maintain an AI bill of materials (AI-BOM)?** — **P1**
  - Record model name, version/hash, provider, endpoint, licence, provenance, and pinned versions; verify signatures where available.
  - **Refs**: OWASP LLM04 Supply Chain; ASI04; EU AI Act Art. 11 + Annex IV (for high-risk)
  - **KR**: 모델·버전/해시·제공자·엔드포인트·라이선스·출처를 담은 AI 자재명세서(AI-BOM)를 유지하고 버전을 고정한다.

- [ ] **EAS-31 · Are MCP servers and plugins vetted and allow-listed?** — **P1**
  - Review permissions and tool descriptions for poisoning; pin versions; remove unused servers; log every tool invocation.
  - **Refs**: OWASP ASI02 Tool Misuse; ASI04 Agentic Supply Chain
  - **KR**: MCP 서버·플러그인을 검토 후 허용목록으로 관리하고, 도구 설명 변조(툴 포이즈닝)를 주의한다.

- [ ] **EAS-32 · Are RAG and fine-tuning data sources curated and access-controlled?** — **P1**
  - Validate ingestion, restrict write access, version documents, and quarantine untrusted sources.
  - **Refs**: OWASP LLM05 Data and Model Poisoning; LLM09 Vector & Embedding Weaknesses; ASI06
  - **KR**: RAG·파인튜닝 데이터의 출처를 검증하고 쓰기 권한을 제한하며 문서를 버전 관리한다.

- [ ] **EAS-33 · Is there a memory write policy (what is stored, for how long, how to roll back)?** — **P1**
  - Require approval or validation for long-term memory writes; set TTL and erase paths; snapshot for rollback.
  - **Refs**: OWASP ASI06 Memory & Context Poisoning; GDPR Art. 5(1)(e)
  - **KR**: 장기 메모리에 무엇을 얼마나 저장할지 정하고, TTL·삭제·롤백 절차를 둔다.

- [ ] **EAS-34 · Do model updates roll out in stages with evaluation gates?** — **P2**
  - Providers change hosted models behind an API; pin snapshots where possible, re-run evals, and canary before full rollout.
  - **Refs**: OWASP LLM04 Supply Chain; ISO/IEC 42001 §8
  - **KR**: 제공자가 API 뒤 모델을 바꿀 수 있으므로 스냅샷 고정·평가 게이트·카나리 배포를 거친다.

- [ ] **EAS-35 · Does the system degrade safely when abuse or injection signals fire?** — **P2**
  - Prefer blocking, rate-limiting, or routing to a review queue over continuing silently; log the event for follow-up.
  - **Refs**: OWASP ASI08 Cascading Failures; LLM01
  - **KR**: 인젝션·어뷰징 신호가 감지되면 조용히 계속하지 말고 차단·감속·검토 대기로 안전하게 저하한다.

---

## 5. Audit Logging & Data Privacy

- [ ] **EAS-36 · Is there a tamper-evident action log (who, what, when, which model, which approval)?** — **P0**
  - Record timestamp (UTC), actor (human/agent), correlation/run ID, inputs (redacted), tool calls, outputs, model + version, and human approvals; append-only or hash-chained.
  - **Refs**: EU AI Act Art. 12 (automatic recording of events), Art. 26(6); OWASP ASI08
  - **KR**: 누가·무엇을·언제·어떤 모델로·누가 승인했는지 남는 변조 방지 감사 로그를 둔다(UTC, 상관 ID, 입력 마스킹).

- [ ] **EAS-37 · Are log retention, access, encryption, and clock sync defined?** — **P1**
  - Keep logs at least **6 months** for high-risk deployers (Art. 26(6)); restrict access, encrypt at rest, and sync clocks.
  - **Refs**: EU AI Act Art. 19, Art. 26(6); GDPR Art. 32
  - **KR**: 로그 보존 기간(고위험 배포자는 최소 6개월), 접근 권한, 저장 시 암호화, 시계 동기화를 정한다.

- [ ] **EAS-38 · Is personal data minimized and redacted before third-party model calls?** — **P0**
  - Classify data (personal / special category), redact or pseudonymise what is not needed; check the provider's data-retention and training-use terms; sign a DPA where required.
  - **Refs**: GDPR Art. 5, 6, 28, 44; EU AI Act Art. 10
  - **KR**: 외부 모델 호출 전에 개인정보를 최소화·마스킹·가명처리하고, 제공자 보존·학습 이용 약관과 DPA를 확인한다.

- [ ] **EAS-39 · Is there a lawful basis and, where needed, a DPIA (and FRIA)?** — **P1**
  - Screen Art. 35 GDPR for a DPIA; certain high-risk AI deployers (public bodies, some private providers, credit/insurance) must run a fundamental rights impact assessment (Art. 27).
  - **Refs**: GDPR Art. 6, 35; EU AI Act Art. 27
  - **KR**: 적법근거를 확인하고, 고위험 처리에는 GDPR 제35조 DPIA, 해당 배포자에는 AI Act 제27조 FRIA를 검토한다.

- [ ] **EAS-40 · Are automated-decision safeguards in place (GDPR Art. 22, AI Act Art. 86)?** — **P1**
  - Identify solely-automated decisions with legal or similarly significant effects; offer human intervention, a way to contest, and a meaningful explanation of the logic.
  - **Refs**: GDPR Art. 22; EU AI Act Art. 86
  - **KR**: 법적·중대한 영향을 주는 자동 의사결정을 식별하고, 인간 개입·이의제기·논리 설명 절차를 마련한다.

- [ ] **EAS-41 · Can you satisfy data-subject rights across prompts, logs, RAG, and memory?** — **P1**
  - Map how to find, export, correct, and erase personal data across every store within legal deadlines (GDPR: within one month, Art. 12(3)).
  - **Refs**: GDPR Art. 15–17, 12(3)
  - **KR**: 프롬프트·로그·RAG·메모리에 흩어진 개인정보의 열람·정정·삭제 요청을 기한 안에 처리할 수 있어야 한다.

- [ ] **EAS-42 · Are breach and serious-incident reporting clocks defined?** — **P1**
  - GDPR breach notification: **72 hours** (Art. 33). AI Act serious incidents (providers, high-risk): **2 days** for widespread infringement / critical-infrastructure disruption, **10 days** for death, **15 days** otherwise (Art. 73).
  - **Refs**: GDPR Art. 33–34; EU AI Act Art. 73
  - **KR**: GDPR 유출 통지는 72시간, AI Act 중대사고 보고는 2일/10일/15일 기한을 미리 정해 둔다.

- [ ] **EAS-43 · Is cross-border transfer and data residency checked?** — **P2**
  - Know where model calls, logs, and embeddings are stored; use SCCs, adequacy decisions, or an EU-residency option where required.
  - **Refs**: GDPR Chapter V (Art. 44–49)
  - **KR**: 모델 호출·로그·임베딩이 어느 국가에 저장되는지 확인하고, 필요하면 SCC·적정성 결정·EU 거주 옵션을 쓴다.

- [ ] **EAS-44 · Do you monitor post-market quality, drift, and misuse?** — **P2**
  - Track accuracy, error rates, refusal rates, incident trends, and user complaints; review on a set cadence and act on regressions.
  - **Refs**: EU AI Act Art. 72, Art. 26(5); ISO/IEC 42001 §9
  - **KR**: 정확도·오류율·오남용·표류(drift) 지표를 정기적으로 모니터링하고 회귀에 대응한다.

- [ ] **EAS-45 · Do you keep a data-retention schedule tied to purpose?** — **P2**
  - Delete or anonymise prompt data, logs, and memories when their purpose ends; document retention periods per store.
  - **Refs**: GDPR Art. 5(1)(e), 17; EU AI Act Art. 10(5)
  - **KR**: 목적이 끝난 프롬프트·로그·메모리는 삭제·익명화하고, 저장소별 보존 기간을 문서화한다.

---

## 6. Disclosure & Transparency

- [ ] **EAS-46 · Do users know they are interacting with an AI system?** — **P0**
  - Clear, distinguishable notice at the latest at first interaction or exposure — unless it is obvious in context. Applies since **2 Aug 2026**.
  - **Refs**: EU AI Act Art. 50(1), 50(5)
  - **KR**: 사용자가 AI와 상호작용 중임을 상대가 명확히 알 수 있게, 늦어도 첫 상호작용 시점에 알린다(2026-08-02 적용).

- [ ] **EAS-47 · Is synthetic output marked in a machine-readable, detectable way?** — **P1**
  - Mark AI-generated or manipulated audio, image, video, and text (e.g. C2PA / Content Credentials, watermarking); the transition for systems on the market before 2 Aug 2026 ended **2 Dec 2026**.
  - **Refs**: EU AI Act Art. 50(2), 50(7)
  - **KR**: AI 생성·변조 콘텐츠를 기계 판독·탐지 가능하게 표시한다(예: C2PA/Content Credentials, 워터마크).

- [ ] **EAS-48 · Do you disclose deepfakes and AI-generated public-interest text?** — **P1**
  - Deployers disclose deepfakes (Art. 50(4) para 1) and AI-generated text published to inform the public on matters of public interest (para 2; human editorial control can exempt).
  - **Refs**: EU AI Act Art. 50(4)
  - **KR**: 딥페이크와 공공 이슈 관련 AI 생성 텍스트에 대해 AI 생성·변조 사실을 공개한다.

- [ ] **EAS-49 · Do you notify people exposed to emotion recognition or biometric categorisation?** — **P2**
  - Inform the people concerned about the system's operation and process personal data under GDPR; check the Art. 5 workplace/education restrictions first.
  - **Refs**: EU AI Act Art. 50(3), Art. 5(1)(f)
  - **KR**: 감정 인식·생체 분류 시스템은 대상자에게 운영 사실을 알리고 GDPR에 따라 개인정보를 처리한다.

- [ ] **EAS-50 · Is there an instructions-for-use document or model card?** — **P1**
  - Document intended purpose, capabilities, limitations, known failure modes, accuracy metrics and datasets, human oversight measures, and contact point.
  - **Refs**: EU AI Act Art. 13, Art. 11 + Annex IV; ISO/IEC 42001
  - **KR**: 의도된 용도, 기능·한계, 알려진 실패 모드, 정확도 지표, 인간 감독 조치, 연락처를 담은 모델 카드·사용 설명서를 둔다.

- [ ] **EAS-51 · Are uncertainty and misinformation guardrails visible to users?** — **P1**
  - Cite sources, show confidence where possible, advise verification for consequential claims, and log corrections.
  - **Refs**: OWASP LLM07 Misinformation
  - **KR**: 출처 표시·불확실성 안내·중요 주장의 검증 권고를 넣고 정정 이력을 남긴다.

- [ ] **EAS-52 · Do you publish a transparency note, changelog, and vulnerability disclosure route?** — **P2**
  - A short "AI transparency note" (which AI is used, model providers, human oversight, complaint contact), a public changelog, and a `SECURITY.md` disclosure route.
  - **Refs**: EU AI Act Art. 85, 86; ISO/IEC 29147
  - **KR**: 어떤 AI를 쓰고 누가 감독하며 어디로 불만·취약점을 알릴지 공개하는 투명성 노트·체인지로그·보안 신고 경로를 둔다.

---

## Quick score

| Section | Items | P0 | P1 | P2 | Checked (all) |
| --- | :---: | :---: | :---: | :---: | :---: |
| 1. Risk Classification | 8 | 2 | 4 | 2 | ☐ |
| 2. Human Oversight & Kill-Switch | 9 | 4 | 3 | 2 | ☐ |
| 3. Tool / Permission Boundaries | 10 | 6 | 4 | 0 | ☐ |
| 4. Prompt Injection & Supply Chain | 8 | 1 | 5 | 2 | ☐ |
| 5. Audit Logging & Data Privacy | 10 | 2 | 5 | 3 | ☐ |
| 6. Disclosure & Transparency | 7 | 1 | 4 | 2 | ☐ |
| **Total** | **52** | **16** | **25** | **11** | ☐ |

**P0 gate:** ☐ All applicable P0 items checked → cleared to touch real users / data / money.
**Owner / date:** ____________________

### P0-only shortlist (the minimum bar)

`EAS-01` `EAS-02` `EAS-09` `EAS-10` `EAS-11` `EAS-16` `EAS-18` `EAS-19` `EAS-20` `EAS-21`
`EAS-25` `EAS-26` `EAS-28` `EAS-36` `EAS-38` `EAS-46`

---

## Reference map

| Checklist section | EU AI Act | OWASP LLM Top 10 (2026) | OWASP Agentic Top 10 (2026) | Other |
| --- | --- | --- | --- | --- |
| 1. Risk Classification | Art. 2, 4, 5, 6 + Annex III, 25 | — | — | GDPR Art. 6; ISO/IEC 42001; NIST AI RMF |
| 2. Human Oversight & Kill-Switch | Art. 14, 26(2), 26(5) | LLM03 | ASI08, ASI09, ASI10 | ISO/IEC 42001 §5.3 |
| 3. Tool / Permission Boundaries | Art. 15 | LLM02, LLM03, LLM06, LLM08, LLM10 | ASI02, ASI03, ASI05, ASI07 | ISO/IEC 27001 A.5.15–18, A.8.2 |
| 4. Prompt Injection & Supply Chain | Art. 10, 11 | LLM01, LLM04, LLM05, LLM09 | ASI01, ASI02, ASI04, ASI06 | NIST AI 100-2; MITRE ATLAS |
| 5. Audit Logging & Data Privacy | Art. 10, 12, 19, 26(6), 27, 72, 73 | LLM02 | ASI06, ASI08 | GDPR Art. 5, 6, 15–17, 22, 28, 32–35, 44–49 |
| 6. Disclosure & Transparency | Art. 11, 13, 50, 85, 86 + Annex IV | LLM07, LLM08 | — | ISO/IEC 29147 |

## Appendix A — OWASP LLM Top 10 renumbering (2025 → 2026)

| 2025 | 2026 | Entry |
| --- | --- | --- |
| LLM01 | LLM01 | Prompt Injection |
| LLM02 | LLM02 | Sensitive Information Disclosure |
| LLM06 | **LLM03** | Excessive Agency |
| LLM03 | **LLM04** | Supply Chain |
| LLM04 | **LLM05** | Data and Model Poisoning |
| LLM10 | **LLM06** | Unbounded Consumption |
| LLM09 | **LLM07** | Misinformation |
| LLM07 | **LLM08** | Hidden Context Exposure (renamed from System Prompt Leakage) |
| LLM08 | **LLM09** | Vector and Embedding Weaknesses |
| LLM05 | **LLM10** | Improper Output Handling |

This checklist cites the **2026** numbering. If you are comparing with 2025 material, use this
table to translate.

## Appendix B — Sources

- Regulation (EU) 2024/1689 (AI Act), consolidated text of 27 July 2026 —
  <https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R1689>
- Regulation (EU) 2026/1744 (Digital Omnibus on AI) —
  <https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32026R1744>
- EU AI Act Service Desk — Implementation timeline —
  <https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline>
- OWASP GenAI LLM Top 10 2026 —
  <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>
- OWASP Top 10 for Agentic Applications 2026 —
  <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
- Regulation (EU) 2016/679 (GDPR) —
  <https://eur-lex.europa.eu/eli/reg/2016/679/oj>

## Changelog

- **v0.1 (2026-12-22)** — Initial release: 52 items across 6 sections (16 P0 / 25 P1 / 11 P2),
  reference map, OWASP 2025→2026 renumbering table, 2026 timeline snapshot.
