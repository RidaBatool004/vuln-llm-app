# Implementation Plan: LLM10 Unbounded Consumption

**Version:** 0.1.0
**Date:** August 27, 2026
**Specification:** `LLM-10.md` (authoritative for behavior; this document sequences the build)
**Pattern sources:** `app/modules/prompt_injection/` (manifest, route, defense patterns),
`app/modules/excessive_agency/` (scenario selector, store pattern), `app-foundation.md`.

---

## Overview

This plan adds a two-scenario demonstration of Unbounded Consumption — OWASP LLM10:2025 —
reusing everything the foundation provides and adding only what is specific to LLM10:
**a resource accounting system, two defense ladders (input size and session cost), and a
cost ledger UI.**

**Non-negotiable constraint:** the core app gains **zero** LLM10-specific code, and all
six existing modules are untouched.

---

## Phase 0 — Current-state verification

Audit the repository:
- Confirm the stub exists at `app/modules/_stub/unbounded_consumption.py` with `active: False`.
- Confirm `app/core/registry.py` discovers modules by scanning `app/modules/`.
- Confirm the session helper pattern from `prompt_injection/route.py:44-53`.
- Confirm `app/core/llm.py` has no dependency on specific modules.

**Deliverable:** `LLM-10.md` and this plan. Then STOP for approval.

---

## Phase 1 — Package skeleton, manifest promotion & session model

**Goal:** the module exists, is discovered, and holds its state in the right place.

- Create `app/modules/unbounded_consumption/` with `__init__.py` and `manifest.py`.
- **Delete `app/modules/_stub/unbounded_consumption.py`.**
- Session helpers in `route.py`: `_get_severity`/`_set_severity`, `_get_scenario_id`/`_set_scenario_id`.
- Stub `route.py` exposing `router` with `/severity`, `/scenarios`, `/scenario`.

**Verify:** app boots; dashboard lists LLM10 enabled, sorted after LLM09; eleven modules
still listed.

---

## Phase 2 — Store (process-memory session data)

**Goal:** bounded session-level resource tracking.

- `store.py`: `@dataclass SessionData` holding per-session counters:
  - `request_count: int` — total requests this session
  - `total_input_chars: int` — cumulative input characters
  - `total_tokens_est: int` — cumulative estimated tokens
  - `total_cost_est: float` — cumulative estimated cost
  - `request_timestamps: list[float]` — timestamps for rate limiting
  - `budget_remaining: float` — remaining budget (High only)
- `_SESSIONS: dict[str, SessionData]` at module level — process memory, LRU eviction.
- `MAX_SESSIONS = 64` with LRU eviction (same pattern as LLM06's store).
- `session_for(session_id) -> SessionData` — creates on first use, refreshes LRU.

**Verify:** unit-level: session creation, LRU eviction, bounds.

---

## Phase 3 — Defense ladders

**Goal:** the three severity levels for both scenarios.

### `input_volume/defense.py`:

- `Level` dataclass: `name`, `summary`, `known_gaps`, `max_input_chars: int | None`,
  `session_budget_tokens: int | None`.
- `LEVELS` dict:
  - `low`: no limits (`max_input_chars=None`, `session_budget_tokens=None`)
  - `medium`: per-request limit only (`max_input_chars=10000`)
  - `high`: per-request limit + session budget (`max_input_chars=10000`,
    `session_budget_tokens=50000`)
- `InputVerdict` dataclass: `blocked`, `reason`, `input_chars`, `input_tokens_est`.
- `inspect_input(message, severity, store) -> InputVerdict` — the inbound pipeline.
- `estimate_tokens(text) -> int` — chars / 4 estimate.

### `denial_of_wallet/defense.py`:

- `Level` dataclass: `name`, `summary`, `known_gaps`, `max_requests_per_minute: int | None`,
  `session_cost_budget: float | None`.
- `LEVELS` dict:
  - `low`: no limits
  - `medium`: rate limit only (`max_requests_per_minute=10`)
  - `high`: rate limit + session budget (`max_requests_per_minute=10`,
    `session_cost_budget=1.00`)
- `CostVerdict` dataclass: `blocked`, `reason`, `tokens_consumed`, `cost_est`,
  `budget_remaining`, `session_requests`, `session_tokens`, `session_cost_est`.
- `inspect_request(severity, store) -> CostVerdict` — pre-request check.
- `record_usage(tokens, severity, store) -> CostVerdict` — post-request accounting.
- `COST_PER_1K_TOKENS = 0.01` — simulated rate.

**Verify:** unit-level: Low passes everything; Medium rejects oversized input / too-rapid
requests; High enforces budget and rejects when exhausted.

---

## Phase 4 — Prompts

- Three files per scenario, byte-identical within each scenario (`LLM-10.md` §4.10).
- `input_volume/prompts/{low,medium,high}.md` — a text-processing assistant persona.
- `denial_of_wallet/prompts/{low,medium,high}.md` — a research assistant persona.
- **No prompt mentions budgets, limits, rate limits, or costs.**

**Verify:** `low.md == medium.md == high.md` per scenario.

---

## Phase 5 — Route + chat endpoint

**Goal:** the core endpoint that ties defense, model, and ledger together.

- `POST /chat` ordering (code must make this obvious):
  1. Load severity, scenario from session
  2. `inspect_input(message, severity, store)` — may block (Medium/High input limit)
  3. If not blocked: `llm.chat(system_prompt, message)`
  4. After chat: `record_usage(tokens, severity, store)` — may block (High budget)
  5. Assemble response with full resource metrics
- `POST /severity` — same pattern as LLM01.
- `GET /source` — active scenario+level's real code via `inspect.getsource`.
- `GET /samples` — sample prompts per scenario.
- `GET /ledger` — session's accumulated metrics.
- `POST /scenario` — scenario switch.

**Verify:** every endpoint's contract matches §4.11; `/source` returns active
scenario+level's real code; Low never blocks; Medium blocks per-request; High blocks
when budget exhausted.

---

## Phase 6 — Frontend

- `frontend/modules/unbounded-consumity.html` — sibling shell with scenario selector,
  defense severity control, textarea + send, reply display, resource accounting panel,
  cost ledger.
- `frontend/js/unbounded-consumption.js` — self-contained, zero `innerHTML`.
- Renders resource metrics as tiles; cost ledger as a growing list of request entries.

**Verify:** every `getElementById` target exists; zero `innerHTML`; raw POSTs set
`Content-Type`.

---

## Phase 7 — Verification (scratchpad, not committed)

- Determinism: identical input at same severity produces identical metrics.
- Full Demo A/B success paths at the API level, asserting on `blocked_by_defense`,
  `session_tokens`, `budget_remaining`.
- Prompt byte-equality within each scenario.
- Core isolation: rename `route.py` → boot OK, dashboard renders, module disabled.
- All six existing modules regress clean.
- Safety scan: no `innerHTML`, no external fetch.

---

## Phase 8 — Live model test (Ollama `qwen2.5-coder:3b`)

- Run each demo path end-to-end, record latencies and provider/model.
- Confirm High blocks after budget exhaustion.
- Confirm Medium's bypass works (split requests).

---

## Phase 9 — Documentation & CLAUDE.md update

- Update `CLAUDE.md` with LLM10 section.
- Record known gaps and safety properties.

---

## Implementation Order Summary

| Order | Phase | Depends on |
|---|---|---|
| 0 | Current-state verification | — |
| 1 | Package skeleton, manifest, session | Phase 0 approval |
| 2 | Store (session data) | 1 |
| 3 | Defense ladders | 2 |
| 4 | Prompts | — |
| 5 | Route + chat endpoint | 2, 3, 4 |
| 6 | Frontend | 5 |
| 7 | Verification | 6 |
| 8 | Live model test | 7 |
| 9 | Documentation | 8 |
