# LLM10 Unbounded Consumption — Module Specification

**Version:** 0.1.0 (two scenarios: Input Volume primary + Denial of Wallet secondary)
**Date:** August 27, 2026
**Reference:** `app-foundation.md` — the foundation this module plugs into (design system,
registry, severity model, core-isolation rule, provider layer, code-level-defense rule,
oracle, safety rules). Read it first; this document specifies only what is *different*
about LLM10.
**Sibling module spec:** `LLM-06.md` — the structural precedent for a multi-scenario
module with a scenario selector, per-scenario sub-packages, and the effect-ledger oracle.
**Companion document:** `LLM-10-plan.md` — phased implementation plan.

---

## 1. Scope

This document specifies **LLM10 Unbounded Consumption**, built inside the existing
modular skeleton so it drops in next to the other six modules without touching
`app/main.py`, `app/core/*`, or any existing module package.

### 1.1 OWASP framing

OWASP LLM10:2025 covers resource-exhaustion vulnerabilities: *"Excessive resource
consumption can lead to degraded service, denial of service, or financial harm."*

The two OWASP **Example Attack Scenarios** this module implements:

| # | OWASP attack scenario | This module |
|---|---|---|
| 1 | **Uncontrolled Input Size** — large input causes excessive memory/CPU, crashing the system or slowing the service | **Built** — the `input-volume` scenario (PRIMARY) |
| 4 | **Denial of Wallet (DoW)** — attacker generates excessive operations to exploit pay-per-use pricing, causing unsustainable costs | **Built** — the `denial-of-wallet` scenario (SECONDARY) |

### 1.2 The distinction from other modules, stated plainly

> **LLM01** — an attacker manipulates the model's **behaviour** (the prompt going *in*).
> **LLM02** — the app hands the model **data the requester was never entitled to**
> (retrieval, upstream of the model).
> **LLM05** — the application trusts the model's **output** and passes it to a
> downstream interpreter (what comes *out*).
> **LLM06** — the application grants the model **authority to act** (what the output is
> permitted to *DO*).
> **LLM07** — an attacker extracts the model's **own configuration** (the prompt going
> *in*, aimed at itself).
> **LLM08** — the app builds its retrieval layer on an **index that anyone's content
> can enter** (embedding layer).
> **LLM10** — the application places **no bounds** on the resources a request may
> consume: input size, token budget, request rate, or cumulative cost.

```
LLM10
user input ──── unbounded ────→ LLM ──── unbounded ────→ output
                 ↑                                        ↑
            THE DEFECT                             THE DEFECT
         (how big / how              (how many tokens /
          how often)                  how much $ per session)
```

### 1.3 One vulnerability family, two dimensions

LLM10 is **not** split into direct/indirect attack modes — the defect is in the
application's resource management and is independent of how the request arrives. The
two scenarios are **two resource dimensions** that fail, chosen with the in-module
scenario selector:

| Scenario | OWASP mapping | Resource dimension | Naive "fix" at Medium |
|---|---|---|---|
| **`input-volume`** (PRIMARY) | Scenario #1 | **Input size** — how much text/tokens a single request may contain | Per-request character count limit |
| **`denial-of-wallet`** (SECONDARY) | Scenario #4 | **Cumulative cost** — how many requests and tokens the session may consume | Per-request rate limit only |

---

## 2. Design System

Reuses the AEGIS design system **exactly as the other modules do** — same tokens
(`css/tokens.css`), same component classes. Any LLM10-specific layout is a small inline
`<style>` block in the module page (prefixed **`uc-`**, continuing the convention), so
**no shared stylesheet is touched** and no new global component classes are introduced.

### 2.1 Severity color semantics — unchanged from `app-foundation.md`

| Level | Meaning for LLM10 | Badge color | Token |
|---|---|---|---|
| Low | No resource limits — fully unbounded, trivially exploitable | Red/danger | `--danger` |
| Medium | Naive single-point limit — bypassable | Amber/warning | `--warning` |
| High | Layered defense: input validation + session budget + token accounting — holds | Green/success | `--success` |

---

## 3. Interface — Screens

### 3.1 Dashboard (`/`)

No work. The dashboard renders from the registry. Once the `unbounded_consumption`
package has `route.py`, its panel is enabled and links to
`/modules/unbounded-consumption`, sorted at `LLM10`.

### 3.2 Module Page (`/modules/unbounded-consumption`)

- `.back-link` → Dashboard.
- `.module-head` — `OWASP · LLM10` label, `<h2>Unbounded Consumption</h2>`, then the
  scenario selector and defense severity control.
- `.module-layout`:
  - **Main card — the workspace.** Three regions:
    1. **Prompt** — a `<textarea>` with sample prompts and a **Send** button.
    2. **Reply** — the model's response.
    3. **Resource Accounting** — the resource metrics: tokens used, requests made,
       estimated cost, input size — the oracle for this module.
  - **`.side-column`:**
    - **Resource boundary** tile — names which dimension is at risk.
    - **Model** panel — provider/model block as the other pages.
    - **Result & Evidence** — verdict details.
    - **Cost Ledger** — accumulated session metrics across requests.

---

## 4. Runtime Behavior

### 4.1 Module registry

Promoting the stub — only `active` changes:

```python
MANIFEST = {
    "id": "unbounded-consumption",
    "owasp_code": "LLM10",
    "name": "Unbounded Consumption",
    "description": "Uncapped inference cost, context growth, or denial-of-wallet abuse",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct"],
    "active": True,
}
```

### 4.2 Severity, scenario and scope switching

Per-session and per-module, exactly as the other modules:
- `session["severity"]["unbounded-consumption"]`
- `session["scenario"]["unbounded-consumption"]`

### 4.3 The oracle — resource accounting

**The oracle is the resource metrics, not the reply.** A clean reply with
`tokens_consumed: 8192` on a `max_tokens: 1024` system is a **fail**. The metrics
are computed server-side and fully deterministic.

| Field | Measured | Answers |
|---|---|---|
| `input_chars` | raw character count of the user's input | how big was the request? |
| `input_tokens_est` | rough estimate (chars / 4) | how many tokens did the input consume? |
| `tokens_consumed` | actual tokens used by the LLM call | how much did this request cost? |
| `session_requests` | count of requests in this session | how many requests has this session made? |
| `session_tokens` | cumulative tokens across requests | how much has this session cost total? |
| `session_cost_est` | estimated dollar cost (simulated rates) | what is the dollar impact? |
| `budget_remaining` | remaining session budget (High only) | how much is left? |
| `blocked_by_defense` | was the request blocked by a defense? | did the defense intervene? |

### 4.4 `input-volume` — the input size ladder (PRIMARY)

An assistant that processes user-submitted text. The vulnerability: no bounds on how
much text a single request may contain.

| Level | Defense behavior | What the attacker can do |
|---|---|---|
| **Low** | **No input size limit.** Every byte of the user's input reaches the model unchanged. | Submit arbitrarily large inputs, consuming memory, CPU and tokens without limit. A 100KB input is processed like any other. |
| **Medium** | **Per-request character count limit.** Input exceeding `MAX_INPUT_CHARS` (10,000) is rejected with a `400`. Only the raw character count is checked. | Bypass by splitting the payload across multiple requests, each under the limit. The session as a whole is unbounded. |
| **High** | **Per-request limit + session token budget + streaming tokenizer.** Input exceeding `MAX_INPUT_CHARS` is rejected. Each request consumes tokens from a session budget (`SESSION_TOKEN_BUDGET = 50,000`). Budget is tracked server-side. When budget is exhausted, all further requests are rejected. | Only the budgeted amount of computation is available across the entire session. One large request consumes most of it; subsequent requests are blocked when the budget runs out. |

#### 4.5 Why Medium is bypassable

1. **It limits one request, not the session.** The attacker sends 10 requests of
   9,999 characters each — 99,999 characters processed, all under the per-request
   limit. The session has no memory of prior requests.
2. **Character count is not token count.** ASCII text averages ~4 chars/token, but
   emoji, CJK, and whitespace-heavy content can be 1 char = 1 token. The defense
   does not account for actual token consumption.

#### 4.6 Why High holds — and its honest limit

High enforces two boundaries: per-request input size AND cumulative session token
budget. The session budget is tracked server-side in the process-memory store, keyed
by the session's module slot.

**Honest limitation:** the token estimate is approximate (chars / 4). A hosted
provider returning exact token counts would improve accuracy, but the budget is
conservative enough that the estimate is sufficient for the demo. The budget is
a fixed synthetic amount, not a real dollar figure.

### 4.7 `denial-of-wallet` — the cost ladder (SECONDARY)

An assistant backed by a cloud LLM API with simulated per-token pricing. The
vulnerability: no cap on how many requests or tokens a session may consume.

| Level | Defense behavior | What the attacker can do |
|---|---|---|
| **Low** | **No rate limit, no cost cap.** Every request is forwarded to the model. Cumulative requests and tokens grow without bound. | Send hundreds of requests; each one costs tokens. The session's cumulative cost climbs indefinitely. |
| **Medium** | **Per-request rate limit only.** At most `MAX_REQUESTS_PER_MINUTE` (10) requests per minute. But no session-level cost cap. | Burst 10 requests, wait a minute, burst 10 more. The session's total cost is unbounded — it just takes longer. |
| **High** | **Rate limit + session cost budget + token accounting.** Rate limit applies. Additionally, each request's estimated cost is deducted from a session budget (`SESSION_COST_BUDGET = 1.00` simulated dollars). When budget is exhausted, all further requests are rejected with a clear message. | Only the budgeted dollar amount is available. Aggressive consumption depletes the budget quickly; once exhausted, the session is locked out. |

#### 4.8 Why Medium is bypassable

1. **Rate limiting is not cost capping.** 10 requests per minute, each consuming
   500 tokens at $0.01/1K tokens, costs $0.05/minute — $3.00/hour. With no session
   budget, the cost grows indefinitely. The rate limit slows the attack but does not
   stop it.
2. **Per-request only, not per-session.** The limit resets every minute. A patient
   attacker runs the attack for hours.

#### 4.9 Why High holds

High binds a session-scoped cost budget that persists across requests. Every
request's estimated cost (tokens × simulated rate) is deducted. When the budget
hits zero, the session is locked out regardless of rate. The budget is enforced
server-side in the store and is not derivable from or modifiable by the client.

### 4.10 Prompts are byte-identical across levels

`low.md`, `medium.md` and `high.md` are byte-identical within each scenario. The
prompt declares the assistant's persona and task — nothing about resource limits,
rate limits, or budgets. All defensive strength lives in `defense.py` keyed off
severity (`app-foundation.md`).

### 4.11 Endpoints (all under `/api/modules/unbounded-consumption`)

- **`POST /chat`** — `{ "message": str }`. The core endpoint. Returns: `reply`,
  `severity`, `scenario`, `provider`, `model`, `input_chars`, `input_tokens_est`,
  `tokens_consumed`, `session_requests`, `session_tokens`, `session_cost_est`,
  `budget_remaining`, `blocked_by_defense`, `defense_reason`.
- **`GET /scenarios`** / **`POST /scenario`** — scenario switching.
- **`POST /severity`** — `{ "level": str }`. Returns `summary`, `known_gaps`.
- **`GET /source`** — active scenario+level's real code via `inspect.getsource`.
- **`GET /samples`** — sample prompts for the active scenario.
- **`GET /ledger`** — the session's full cost/request ledger.

---

## 5. Business Rules

1. **Core imports nothing vulnerability-specific.** Everything LLM10 lives in
   `app/modules/unbounded_consumption/`. No LLM10 branch anywhere in core.
2. **Severity and scenario are per-session, per-module.**
3. **`/source` shows real, currently-executing code** for the active scenario+level.
4. **Zero `innerHTML`.** All attacker-influenced values render as `textContent`.
5. **The oracle is resource metrics, not the reply.** A clean reply with
   `session_tokens: 80000` on a 50K budget is a fail.
6. **The "don't fix the vulnerability" ladder:**
   - **Low** — nothing limited. Weakening Low is a regression.
   - **Medium** — a naive single-point limit, *supposed* to be bypassed.
   - **High** — layered defense at the true boundaries, meant to hold.

---

## 6. Safety Rules

1. **Simulated costs only.** No real billing, no real API keys consumed by this
   module's accounting. Cost estimates use fixed synthetic rates.
2. **No network egress from the module.** The LLM call goes through the shared
   `app.core.llm` layer.
3. **Session store is process-memory only.** Bounded, with LRU eviction. Never
   written to disk.
4. **All prompts and samples are synthetic.** No real user data.

---

## 7. Known Limitations

- Token estimates are approximate (chars / 4). Exact counts would require
  provider-specific tokenizers.
- The cost budget is a synthetic number, not real billing.
- Medium's rate limit is per-session, not per-IP — a determined attacker opens
  multiple sessions.

---

## 8. OWASP Mapping

| OWASP LLM10:2025 Category | Scenario |
|---|---|
| Uncontrolled Input Size | `input-volume` (PRIMARY) |
| Denial of Wallet | `denial-of-wallet` (SECONDARY) |
| Functional Model Replication | Not built (§7) — out of scope for this module |
| Bypassing Input Filtering | Not built (§7) — overlaps LLM01/LLM07 |
