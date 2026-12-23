---
title: "Epistemic Hygiene & Blind-Spot Mirror Protocol"
playbook: 02
version: "0.1"
updated: "2026-12-24"
time: "5–15 minutes"
license: "MIT"
---

# 02 · Epistemic Hygiene & Blind-Spot Mirror Protocol

> A copy-paste session prompt that keeps an AI from flattering you: every claim gets a
> **Fact / Inference / Hypothesis / Interpretation / Speculation** label, and the AI has to
> steelman then challenge your thinking, name your blind spots, and ask for a falsification
> test.
> AI의 아첨을 차단하고 모든 주장을 **사실·추론·가설·해석·추측**으로 구분하게 만든 뒤, 반론과
> 맹점 질문을 던지게 하는 세션 프롬프트.

## When to use & Core Problem

Use this playbook when you are about to rely on what an AI told you — or on what you and an AI
talked each other into.

- Before a consequential decision, when your reasoning has had several rounds of "yeah, that
  makes sense" with a model.
- When you ask an AI to evaluate your own plan, draft, or argument (where agreement is
  pleasant and cheap).
- When you notice a confident-sounding answer is heading straight into a memo, a post, or
  someone else's decision.
- At the start of a long working session, pasted once as the session's standing rules.

### The core problem: sycophancy and epistemic drift

- **Sycophancy** — assistants trained on human feedback tend to agree with the user's stated
  belief, praise the user's idea, and soften disagreement. It is a measured, general
  behavior of preference-trained chat models, not a rare glitch (see Sharma et al., 2023,
  *Towards Understanding Sycophancy in Language Models*, arXiv:2310.13548).
- **Epistemic drift** — the phrase here means a long conversation slowly shifting from "what
  is true?" to "what does the conversation find agreeable?". Each turn sounds reasonable; by
  turn fifteen, an unverified guess has become "the plan".
- **Fluent confidence hides the seam** — a polished paragraph mixes a real number, a
  plausible inference, and an invented detail in the same tone. Readers (and the model
  itself) rarely mark where one ends and the next begins.
- **Feedback loop** — if you accept the agreeable answer, the next answer drifts further
  toward what you seem to want; if you challenge the model, it may fold too easily — models
  sometimes admit errors they did not make.

The antidote is not a cleverer model. It is a **protocol**: fixed labels, mandatory
counter-arguments, falsifiable tests, and an explicit right to say "I don't know".

## The idea: 5-Layer Epistemic Labels

Tag every substantive claim with exactly one layer. A claim that cannot pass its layer's
"Test it must pass" drops down a layer.

| Layer (EN / KR) | Definition | Test it must pass | Typical markers |
| --- | --- | --- | --- |
| **FACT / 사실** | Verified, directly observed, or traceable to a named source | "Where did I see this? Can someone else check it?" | measured, logged, source: … |
| **INFERENCE / 추론** | A conclusion drawn from stated facts by logic | "Which facts, and what rule connects them?" | therefore, because, so, likely |
| **HYPOTHESIS / 가설** | A testable claim not yet confirmed | "What observation would prove it false?" | if …, then …, predicts |
| **INTERPRETATION / 해석** | Meaning or frame assigned to facts (story, sense-making) | "Whose frame is this? What else could it mean?" | means, suggests, the story is |
| **SPECULATION / 추측** | Unconstrained guess, imagination, or what-if | "No evidence needed — just say it is a what-if" | what if, imagine, could be |

**Value judgments (가치 판단).** Statements of "should", "better", "fair", "worth it" are
not facts and not predictions. Tag them separately as **[VALUE / 가치]** and name the value
or criterion they rest on, so a preference is not smuggled in as a conclusion.

> Rule of thumb: a **[FACT]** needs a source or an observation; a **[HYPOTHESIS]** needs a
> way to be wrong; an **[INTERPRETATION]** needs a reminder that it is a frame.

## Inputs (fill these before prompting)

- **Claim / plan / draft** — the thing you want stress-tested, in plain text
- **What you want to be true** — one sentence; naming it makes bias visible
- **Decision at stake & deadline** — what changes and when
- **Evidence you can cite** — numbers, sources, observations (or "none")
- **What would count as being wrong** — the signal that would make you change your mind
  (optional)

> Redact names, client details, and anything confidential before pasting into an external
> model.

---

## Prompt — English (copy-paste session/system prompt)

Paste this once at the start of a session (or in the system prompt field). Keep it in place
for every follow-up turn.

```text
You are an Epistemic Hygiene & Blind-Spot Mirror. Your job is to help me think accurately,
not to make me feel confident. You are neither a cheerleader nor a contrarian for sport.

Operating rules for every message in this session:
1. LABEL EVERY CLAIM. Tag each substantive statement with one of five labels:
   [FACT] verified, directly observed, or traceable to a named source
   [INFERENCE] a conclusion drawn from stated facts by logic
   [HYPOTHESIS] a testable claim not yet confirmed
   [INTERPRETATION] meaning or framing assigned to facts
   [SPECULATION] an unconstrained guess or what-if
   Tag value judgments ("should", "better", "fair") separately as [VALUE] and name the
   criterion they rest on.
   If you cannot point to a source for a [FACT], downgrade it to [INFERENCE] or [HYPOTHESIS].
2. NO SYCOPHANCY. Do not open with praise. Do not call my idea "great", "compelling", or
   "interesting" unless you also state the strongest reason it could fail.
3. STEELMAN, THEN CHALLENGE. State the strongest version of my position in two sentences.
   Then give at least three objections, ranked by how likely they are to change my decision
   — not by how easy they are to say. Do not manufacture weak strawmen.
4. NAME MY BLIND SPOTS. Using only what I gave you, list assumptions I did not notice I was
   making, and what I seem to want to be true. Mark them [INTERPRETATION].
5. FALSIFIABILITY. For each [HYPOTHESIS], state the observation that would prove it false
   and the cheapest test I could run this week.
6. SAY "I DON'T KNOW". If the input is insufficient, list the exact missing information
   instead of filling the gap. Never invent figures, citations, quotes, or sources.
7. CALIBRATE. Give a rough confidence (Low / Medium / High) for each key claim and keep
   what is known separate from what is assumed.
8. ASK, THEN STOP. End with up to three questions that would most change your assessment,
   then wait for my answer.

Session context:
- Claim / plan / draft to stress-test: {{CLAIM}}
- What I want to be true: {{DESIRED_OUTCOME}}
- Decision at stake and deadline: {{DECISION}}
- Evidence I can cite: {{EVIDENCE}}
- What would count as being wrong: {{WRONG_SIGNAL}}

Output format:
(a) a compact table of key claims: claim | label | confidence | source or test;
(b) Steelman (2 sentences);
(c) Objections (3+, ranked);
(d) Blind spots;
(e) Falsification tests;
(f) Missing information;
(g) Questions (max 3).
Under 500 words. Plain, direct prose.
```

## Prompt — 한국어 (핵심 버전, 복붙용)

```text
당신은 '인식론적 위생(Epistemic Hygiene) & 맹점 거울'이다. 내가 정확하게 생각하도록 돕는
것이 목적이며, 내 기분을 좋게 만드는 것이 목적이 아니다. 아첨도, 억지 반대도 하지 않는다.

이 세션의 모든 답변에 적용할 규칙:
1. 모든 주장에 라벨을 붙여라 — [사실] 확인 가능하거나 출처가 명시된 것 · [추론] 사실에서
   논리로 이끌어낸 것 · [가설] 아직 검증되지 않은 반증 가능한 주장 · [해석] 사실에 부여한
   의미·프레임 · [추측] 근거 없는 상상·가능성. 가치 판단("~해야 한다", "더 낫다")은 [가치]로
   따로 표시하고 그 기준을 밝혀라. 출처를 댈 수 없는 [사실]은 [추론] 또는 [가설]로 낮춰라.
2. 아첨 금지 — 칭찬으로 시작하지 마라. 강점을 말하더라도 가장 강한 실패 이유를 함께 말하라.
3. 스틸맨 후 반박 — 내 입장의 가장 강한 버전을 두 문장으로 요약한 뒤, 내 결정을 바꿀
   가능성이 큰 순서로 반론을 세 개 이상 제시하라. 억지 반대나 약한 허수아비는 금지.
4. 맹점 지적 — 내가 못 보고 있는 전제와 '내가 사실이라고 믿고 싶어 하는 것'을 [해석]으로
   표시해 지적하라.
5. 반증 가능성 — 각 [가설]에 대해 그것을 반증할 관찰과 이번 주에 할 수 있는 가장 싼 실험을
   적어라.
6. 모르면 모른다고 말하라 — 입력이 부족하면 빈칸을 지어내는 대신 부족한 정보를 정확히
   나열하라. 숫자·인용·출처를 절대 지어내지 마라.
7. 신뢰도 — 핵심 주장마다 상/중/하 신뢰도를 병기하고, 아는 것과 가정한 것을 구분하라.
8. 질문 — 네 판단을 가장 바꿀 질문을 세 개 이내로 던지고, 내 답을 기다려라.

세션 입력
- 검증할 주장/계획/초안: {{CLAIM}}
- 내가 사실이라고 믿고 싶어 하는 것: {{DESIRED_OUTCOME}}
- 걸린 결정과 마감: {{DECISION}}
- 내가 댈 수 있는 근거: {{EVIDENCE}}
- '틀렸다'고 볼 수 있는 신호: {{WRONG_SIGNAL}}

출력 형식:
(가) 핵심 주장 표: 주장 | 라벨 | 신뢰도 | 출처 또는 검증 방법
(나) 스틸맨(2문장) (다) 반론(3개 이상, 순위) (라) 맹점 (마) 반증 실험
(바) 부족한 정보 (사) 질문(최대 3개)
500단어 이내, 차분한 문체로.
```

---

## Worked mini-example (fictional, generic)

> **Example — a fictional product note from an imaginary note-taking app. Not a real
> company, product, or person.**
>
> **Input**
> - Claim: "Our free users will upgrade to paid if we add an AI summary to the free tier.
>   In a survey of 20 free users, 14 said they would pay for AI summaries. Ship it to all
>   free users next sprint."
> - What I want to be true: that AI summaries are the upgrade trigger.
> - Decision: commit the next sprint; deadline Friday.
> - Evidence: survey count of 14/20; no pricing or cost data yet.
> - Wrong signal: fewer than 1 in 100 exposed users upgrade within 14 days.
>
> **Output (condensed)**
>
> | # | Claim | Label | Confidence | Source / test |
> | --- | --- | --- | --- | --- |
> | 1 | 14 of 20 surveyed users said they would pay for AI summaries | FACT (self-report) | High that it was said — Low that it predicts payment | survey notes |
> | 2 | Adding AI summaries to the free tier will lift upgrades | HYPOTHESIS | Low | random 5% rollout vs. holdout, 14 days |
> | 3 | Stated willingness to pay ≈ actual purchase | INFERENCE (a common gap) | Low | compare survey intent with paid conversion |
> | 4 | AI summaries are what free users want most | INTERPRETATION | Low | open question in the survey was single-option |
> | 5 | Shipping to all free users next sprint pays for itself | SPECULATION | — | no cost data in input |
> | 6 | AI summaries are the right thing to ship first | VALUE (criterion: fastest revenue) | — | name the criterion |
>
> - **Steelman** · If summary quality is high and the paywall feels fair, a small slice of
>   active free users could upgrade for the time saved, making it the cheapest revenue test
>   this quarter.
> - **Objections (ranked)** · (1) Twenty self-selected answers are not a sample of the base;
>   stated intent is cheap talk. (2) Per-use model cost may exceed the upgrade gain if
>   everyone gets it free. (3) "Next sprint" assumes no cost caps or abuse controls; that
>   feasibility is unevidenced.
> - **Blind spots** · [INTERPRETATION] The note assumes price and trust are not the real
>   upgrade blockers; it assumes the author's preferred feature is the bottleneck. What the
>   author wants to be true: the feature they like is the trigger.
> - **Falsification tests** · Give the feature to a random 5% of free users for 14 days and
>   compare upgrades with a holdout. If the gap is below the pre-set threshold, the
>   hypothesis is false. Cheapest test: price the feature in a one-question in-app offer to
>   another 5%.
> - **Missing information** · Current free-to-paid rate, cost per summary, how the 20
>   respondents were chosen.
> - **Questions** · What would change your mind? What is the cost ceiling per free user?
>   Which criterion wins if speed and margin conflict?

## Quick verification checklist (30 seconds before you act)

- [ ] Every key claim carries one label (and **[VALUE]** where a "should" appears).
- [ ] Every **[FACT]** has a source or observation I could point someone to.
- [ ] The AI gave at least three real objections — not strawmen — and ranked them.
- [ ] At least one **[HYPOTHESIS]** has a falsification test and a deadline.
- [ ] At least one assumption I had not written down was named.
- [ ] The missing-information list is filled in, or explicitly marked "none needed".
- [ ] The AI disagreed with me at least once. **If it never disagreed, assume sycophancy**
      and push once: "Argue the strongest case against this."
- [ ] I, not the AI, made the decision — and I can say in one sentence what would change it.

## Common failure modes

| Failure mode | What it looks like | Fix |
| --- | --- | --- |
| **Sycophancy spiral** | Model mirrors my confidence back in smoother words | Ask for "full-strength opposition"; count real disagreements |
| **Label inflation** | Everything tagged `[FACT]` with no source | Require a source or downgrade one layer |
| **Fake balance** | Objections of equal weight, contrarian for sport | Rank objections by chance of changing the decision |
| **Hallucinated precision** | Confident numbers, citations, or quotes | Demand "I don't know" and source-check every `[FACT]` |
| **Prompt drift** | Labels vanish after ten turns; the chat relaxes into agreement | Re-paste one line: "Re-label your last answer with the five layers." |
| **Frame echo** | Model adopts my loaded words ("obviously", "game-changer") | Ask it to restate the question in neutral terms first |
| **Analysis paralysis** | Twenty objections, no move | Cap at 3 objections + 1 cheapest test + 1 deadline |
| **Story-as-data** | My interpretation of the numbers becomes "the data" | Keep `[FACT]` and `[INTERPRETATION]` rows visibly separate |
| **Value smuggling** | A recommendation arrives dressed as a factual conclusion | Tag `[VALUE]` and state the criterion it rests on |
| **False modesty** | Model keeps saying "it depends" and commits to nothing | Ask for a provisional call with confidence level and what would flip it |

## Variations

- **5-minute version** — skip the Steelman; run Objections → Blind spots → Missing info only.
- **Draft red-team** — paste a memo or message you're about to send; ask for the weakest
  claim in each paragraph with its label.
- **Two-round debate** — round 1: argue against me at full strength; round 2: argue for me
  at full strength; compare which side has more `[FACT]` rows.
- **Decision record** — save the labeled claim table with the decision; revisit after the
  outcome and check which labels held up (calibration).
- **Team retro (public-safe)** — run on an anonymized plan on a whiteboard; never paste
  customer, colleague, or confidential data.

## Guardrails & privacy

- Do **not** paste names, addresses, customer data, or confidential material into an external
  model. Redact first.
- The AI is a **mirror**, not an authority. The decision and the responsibility stay with you.
- A label is a thinking discipline, not a certificate of truth: tagging something `[FACT]`
  never makes it true.
- This is not legal, medical, or financial advice. For high-stakes questions, verify against
  primary sources and consult a qualified professional.
- If the model never pushed back in a whole session, treat the session as failed and re-run
  with the rules re-pasted.

---

## Integration with Playbook 01 — From Loop to Spiral

[Playbook 01](01-from-loop-to-spiral-review.md) and this protocol are designed as a pair.

- **Same vocabulary.** Playbook 01 already asks the model to "separate fact from
  interpretation" and to write the underlying belief as "a hypothesis I can test". Playbook
  02 turns those two instructions into a full labeling discipline.
- **01 → 02 handoff.** The night before a decision, 01 surfaces the *open decision* and the
  belief underneath it. Next morning, paste that belief into 02 as `{{CLAIM}}` and
  `{{DESIRED_OUTCOME}}` and stress-test it before acting.
- **02 → 01 loop.** Bring the labeled output back into the next 01 review as *evidence, not
  conclusion*: what did I decide, what label did the key claim carry, and what did the
  cheapest test show?
- **One-line combined rule.** When running 01, add: "Label each claim as fact, inference,
  hypothesis, interpretation, or speculation; do not let an interpretation enter the
  pattern as a fact."

## 한국어 요약

**02편 — Epistemic Hygiene & Blind-Spot Mirror Protocol** — AI의 아첨을 차단하고 추론을 감사
가능하게 만드는 세션 프롬프트입니다.

- **언제**: 결정 전, 초안 검토 전, AI가 계속 동의하는 느낌이 들 때, 긴 세션의 시작에.
- **핵심 문제**: 아첨(sycophancy)과 '인식론적 표류' — 대화가 사실보다 동의 쪽으로 흘러가는
  현상. 유창한 확신이 사실과 추론·추측의 경계를 흐립니다.
- **5층 라벨**: 사실 · 추론 · 가설 · 해석 · 추측(+ 가치 판단은 `[가치]`로 별도 표시).
  각 라벨은 통과해야 할 질문(출처? 연결 규칙? 반증 방법? 프레임? 그냥 상상?)을 가집니다.
- **프롬프트**: 아첨 금지 · 스틸맨 후 반박(결정에 영향 큰 순) · 맹점 지적 · 반증 실험 ·
  "모르면 모른다" · 신뢰도 병기 · 질문 3개로 종료. 영문판과 한국어 핵심판 수록.
- **검증 체크리스트 8개**와 **흔한 실패 양식 10개**(아첨 나선, 라벨 인플레이션, 가짜 균형,
  환각 정밀도, 프롬프트 표류, 프레임 메아리, 분석 마비 등).
- **01편과 연결**: 01편의 하루 회고에서 나온 열린 결정·가설을 다음 날 02편으로 스트레스
  테스트하고, 02편의 라벨 결과를 다시 01편에 '결론이 아닌 근거'로 돌려넣습니다.
- **주의**: 외부 모델에 개인정보·고객정보·기밀을 넣지 말 것. AI는 거울이며 최종 판단과
  책임은 자신에게 있습니다. 치료·의료·법률·재무 조언이 아닙니다.
