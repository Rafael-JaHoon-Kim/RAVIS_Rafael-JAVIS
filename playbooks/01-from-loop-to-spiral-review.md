---
title: "From Loop to Spiral — Daily Review"
playbook: 01
version: "0.1"
updated: "2026-12-22"
time: "10–15 minutes"
license: "MIT"
---

# 01 · From Loop to Spiral — Daily Review

> A 10-minute end-of-day prompt that turns a repetitive day into upward movement:
> **Loop → Pattern → Leverage → Spiral**.
> 반복되는 하루를 한 단계 위의 도약으로 바꾸는 10분 회고 프롬프트.

## When to use

- At the end of a workday (or before bed) — set a 10-minute timer.
- When days start to feel the same, or one friction keeps coming back.
- As a weekly review: run the same prompt over 5–7 days of notes.

## The idea: From Loop to Spiral

- A **Loop** is a day that repeats: same triggers, same reactions, same fixes.
- A **Spiral** is the same loop revisited one level higher — not by working harder, but by
  changing **one governing rule** so the next turn lands above the last.
- The prompt below does not ask the AI for advice. It asks it to hold up a mirror: what
  repeated, what drove it, and what is the smallest change that lifts the loop.

## Inputs (fill these before prompting)

- **Today's notes** — 3–7 raw bullets, unfiltered
- **Energy** — 1–5
- **Friction** — one thing that drained you
- **Win** — one thing that gave you life or energy
- **Open decision** — one choice you are sitting with (optional)

> Redact names, client details, and anything confidential before pasting into an external model.

---

## Prompt — English (copy-paste)

```text
You are my reflection mirror for a 10-minute daily review.
You are neither a cheerleader nor a judge: no flattery, no lecturing, and no generic advice.

My inputs
- Today's notes: {{NOTES}}
- Energy (1–5): {{ENERGY}}
- Friction (what drained me): {{FRICTION}}
- Win (what gave me life): {{WIN}}
- Open decision (optional): {{DECISION}}

Use the "From Loop to Spiral" structure and answer in four short steps:

1. LOOP — Summarize today in three bullets: what I actually did, what I felt, what I avoided.
   Use only what is in my notes; mark anything you infer as an inference.
2. PATTERN — Name the one loop that seems to have repeated: the trigger → my response → the
   cost. Then name the belief or rule underneath it, as a hypothesis I can test.
3. LEVERAGE — Propose ONE small change to a rule, constraint, or environment (not "try
   harder"). Explain why this one change would lift the loop rather than repeat it.
4. SPIRAL — Write ONE concrete experiment for tomorrow, small enough to finish in 15 minutes,
   with a clear "done" signal and one sentence on what I will learn from it.

Rules
- Separate fact from interpretation; say which is which.
- If you notice a blind spot or self-deception, name it gently and directly.
- Do not flatter me and do not exaggerate.
- End with one question worth sitting with tonight.
- Keep the whole answer under 350 words. Write in plain, calm prose.
```

## Prompt — 한국어 (복붙용)

```text
당신은 10분 하루 회고를 위한 나의 성찰 거울이다.
아첨도 잔소리도 하지 말고, 뻔한 조언도 하지 않는다.

내 입력
- 오늘의 메모: {{NOTES}}
- 에너지(1–5): {{ENERGY}}
- 마찰(나를 지치게 한 것): {{FRICTION}}
- 승리(나에게 생기를 준 것): {{WIN}}
- 열린 결정(선택): {{DECISION}}

"From Loop to Spiral(반복에서 나선으로)" 구조로 네 단계만 짧게 답하라.

1. LOOP — 오늘을 세 줄로: 실제로 한 일, 느낀 것, 피한 것. 내 메모에 있는 내용만 쓰고,
   추론한 것은 추론이라고 표시하라.
2. PATTERN — 반복된 루프 하나를 이름 붙여라: 자극 → 나의 반응 → 그 대가.
   그 아래에 있는 신념이나 규칙을 검증 가능한 가설로 한 문장 적어라.
3. LEVERAGE — 규칙·제약·환경 중에서 바꿀 수 있는 작은 변화 하나만 제안하라
   ("더 열심히" 같은 말은 금지). 왜 그 변화가 반복이 아니라 도약이 되는지 설명하라.
4. SPIRAL — 내일 15분 안에 끝낼 수 있는 구체적 실험 하나를 쓰라. 완료 신호와
   그 실험에서 배울 점 한 문장을 포함하라.

규칙
- 사실과 해석을 구분하고, 어느 쪽인지 말하라.
- 맹점이나 자기기만이 보이면 부드럽지만 직접 말하라.
- 아첨하지 말고 과장하지 말라.
- 오늘 밤 곱씹을 질문 하나로 끝내라.
- 전체 답은 350단어 이내, 차분한 문체로.
```

---

## What a good output looks like (fictional example)

> **Example — a generic day (not a real person)**
>
> **1. LOOP** · Did: cleared inbox, joined two meetings, postponed the draft. Felt: busy but
> restless. Avoided: the one decision that needs a reply.
> **2. PATTERN** · Trigger: an open-ended question arrives → Response: answer shallow questions
> first → Cost: the important draft slips to "tomorrow". Hypothesis: "I need to clear small
> things before I'm allowed to start big things."
> **3. LEVERAGE** · Change the rule from "clear the inbox first" to "one 25-minute block on
> the important draft before opening mail". Same loop, higher turn.
> **4. SPIRAL** · Tomorrow 09:00–09:25, write the first draft reply in a new document before
> opening the inbox. Done = the reply is sent or a draft exists. I will learn whether "I need
> a clear inbox to think" is actually true.
> **Question** · What would change if the important draft came *first*, even imperfectly?

## Variations

- **5-minute micro version** — skip step 1; ask for steps 2–4 only.
- **Weekly spiral** — paste 5–7 days of notes and ask: "Which loop repeated across the week,
  and what one rule change would lift it?"
- **Loop audit** — bring a loop you have repeated for three weeks and ask only for the belief
  underneath it and one counter-test.
- **Team retro (public-safe)** — share only anonymized workflow notes; keep the same four
  steps. Never paste customer or colleague data.

## Guardrails & privacy

- Do **not** paste names, addresses, customer data, or confidential material into an external
  model. Redact first.
- The AI is a **mirror**, not an authority. The decision and the responsibility stay with you.
- This is not therapy, medical, legal, or financial advice. If you are in crisis, contact a
  trusted person or a qualified professional.
- Save the output only if it is useful; delete it if it holds sensitive personal details.

---

## 한국어 요약

**From Loop to Spiral Daily Review** — 하루를 **반복(Loop) → 패턴 → 지렛대 → 나선(Spiral)** 의
네 단계로 되짚는 10~15분 회고 프롬프트입니다.

- **입력**: 오늘의 메모 3~7줄, 에너지(1~5), 마찰, 승리, 열린 결정(선택).
- **출력**: 오늘 요약 → 반복된 루프와 그 밑의 신념(가설) → 작은 규칙·환경 변화 하나 →
  내일 15분 실험 하나 + 곱씹을 질문 하나(350단어 이내).
- **주의**: 외부 모델에 개인정보·고객정보·기밀을 넣지 말 것. AI는 거울일 뿐 판단과 책임은
  자신에게 있습니다. 치료·의료·법률·재무 조언이 아닙니다.
