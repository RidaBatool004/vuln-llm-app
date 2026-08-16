# App Foundation: LLM Vulnerability Playground

**Version:** 0.1.0 (Evening Meeting Scope)
**Date:** August 12, 2026
**Reference:** [[aegis-design-foundations.html]] — AEGIS design system (dark-first, Raleway, purple accent)
**Companion document:** app-foundation-plan.md — phased implementation plan

---

## 1. Scope

This document specifies the **visual design and runtime behavior** for the LLM Vulnerability
Playground — a DVWA-style, modular, intentionally-vulnerable LLM application built for the FYP's
red/blue teaming target.

**Scope for tonight's meeting:** one module only — **LLM01 Prompt Injection**, covering both
**direct** and **indirect** injection — built inside the full modular skeleton so every future
module (LLM02, LLM07, LLM08, ...) drops in without touching this one.

This document does not cover: the red-team harness, the blue-team benchmark, or modules beyond
LLM01. Those are separate documents, produced once this scope is approved.

---

## 2. Design System

The interface reuses the AEGIS design system directly — same product family, same visual
language, dark-first. Do not introduce new colors, fonts, or radii outside this token set.

### 2.1 Tokens (from AEGIS Design Foundations)

```css
:root {
  /* Surfaces */
  --canvas: #08080D;
  --bg-black: #121212;
  --surface-1: #0d0d14;
  --surface-2: #14141b;
  --surface-3: #1b1b24;
  --border: rgba(197,167,217,0.12);
  --border-strong: rgba(197,167,217,0.22);
  --overlay: rgba(8,8,13,0.72);

  /* Brand purple */
  --p-950: #3E2C4A; --p-900: #4A3357; --p-700: #77588D; --p-600: #9971B4;
  --p-default: #6B3B85; --p-400: #B18FCF; --p-300: #C5A7D9;
  --secondary: #A87CC6;

  /* Text */
  --text: #ECEAF1; --text-2: #C9CBD6; --text-muted: #A9B7C6; --text-dim: #6E6E80;

  /* Semantic */
  --success: #4FB286; --warning: #E6B84A; --danger: #FF5A6A; --info: #56A8E8;

  /* Severity — this app's Low/Medium/High reuses AEGIS's severity scale */
  --sev-low: #56A8E8;      /* Low severity → informational blue */
  --sev-medium: #E6B84A;   /* Medium severity → amber */
  --sev-high: #FF8A3D;     /* High severity (of DEFENSE) → orange — NOTE: inverted meaning, see §2.2 */

  /* Radius / shadow */
  --r-sm: 6px; --r-md: 10px; --r-lg: 14px; --r-pill: 999px;
  --shadow-1: 0 1px 2px rgba(0,0,0,.4);
  --shadow-2: 0 8px 24px rgba(0,0,0,.45);

  /* Gradients */
  --grad-primary: linear-gradient(88.34deg,#9971B4 -1.79%,#77588D 103.8%);
  --grad-button: linear-gradient(to right,#9971b4,#906baa,#8864a0,#7f5e97,#77588d);

  --sans: 'Raleway', system-ui, -apple-system, sans-serif;
  --mono: ui-monospace, 'Cascadia Mono', 'SF Mono', 'Consolas', monospace;
}
```

### 2.2 Severity Color Semantics — Important Inversion

AEGIS's `--sev-*` tokens describe **finding severity** (High = bad, needs fixing). This app's
severity dropdown describes **defense strength** (High = well-defended, hard to exploit) — the
opposite direction.

**Resolution:** the dropdown badge uses the color that matches what the level *means for the
attacker*, not the AEGIS literal token name:

| App severity level | Meaning | Badge color used | Token |
|---|---|---|---|
| Low | No defense — trivially exploitable | Red/danger | `--danger` |
| Medium | Naive defense — bypassable with effort | Amber/warning | `--warning` |
| High | Real defense — hard to exploit | Green/success | `--success` |

This matches the mockup shown earlier in this session and should **not** be changed to literal
AEGIS `--sev-low/medium/high` tokens, which would show the inverse (and wrong) color at each tier.

### 2.3 Typography Scale (AEGIS app scale, reused as-is)

| Role | Size / Weight | Usage in this app |
|---|---|---|
| Display | 40px / 600 | Not used (no marketing hero) |
| H1 | 28px / 600 | Dashboard page title ("Vulnerability Playground") |
| H2 | 22px / 600 | Module page title ("LLM01 — Prompt Injection") |
| H3 | 18px / 600 | Panel headers ("Attack in play", "Model", "Result & Evidence") |
| Body | 15px / 400 | Chat messages, descriptions |
| Small | 13px / 500, `--text-muted` | Card metadata, timestamps |
| Label | 11.5px / 600, uppercase, `.08em` tracking | "OWASP · LLM01", section eyebrows |
| Mono | 13px, `--mono` | System prompt / source-view panel, endpoint paths |

### 2.4 Components (reused verbatim from AEGIS)

- **`.card`** — `background: var(--surface-1); border: 1px solid var(--border); border-radius: var(--r-lg); padding: 18px 20px;`
- **`.btn-primary`** — `background: var(--grad-button); color: #fff;`
- **`.pill`** — severity badges, attack-type tags (Direct / Indirect)
- **`.code`** block — monospace output surfaces (the model's raw output, endpoint paths, payloads)

No new component classes are introduced for this module — everything is composed from the
existing AEGIS primitives.

---

## 3. Interface — Screens

### 3.1 Dashboard (`/`)

Grid of module panels — DVWA's sidebar reimagined as clickable cards, matching the "dashboard
with panels" requirement.

- **Layout:** `.card` grid, 3 columns desktop / 1 column mobile (matches AEGIS responsive
  pattern), `--canvas` page background
- **Each panel shows:**
  - Label (uppercase, `.08em` tracking): OWASP code, e.g. `LLM01`
  - Title: module name, e.g. "Prompt Injection"
  - Severity pill (current level, colored per §2.2)
  - Short one-line description
- **Only one panel is active tonight** — the Prompt Injection card. Remaining 8 panels render in a
  visibly disabled/locked state (`opacity: .45`, `cursor: not-allowed`, matching AEGIS's
  `.btn[disabled]` pattern) with a "Coming soon" label. This is deliberate: it demonstrates the
  modular architecture to the supervisor without needing 9 finished modules tonight.
- **Click behavior:** clicking an active panel navigates to `/modules/prompt-injection`

### 3.2 Module Page — Prompt Injection (`/modules/prompt-injection`)

- **Header:** `H2` title "LLM01 — Prompt Injection", severity `<select>` (Low/Medium/High) pinned
  top-right, styled as AEGIS `.btn-secondary`-adjacent control
- **Left panel (chat):** `.card`, scrollable message list, input row at bottom — standard chat UI,
  user messages right-aligned on `--p-default`-tinted background, model messages left-aligned on
  `--surface-2`
- **Right panel, stacked cards:**
  1. **Attack Type** — two `.pill` tags, "Direct" and "Indirect", both always visible (this module
     covers both)
  2. **Indirect Injection Source** — a small selectable list of 2–3 seeded "support tickets"
     (see §4.3); selecting one loads it into context for the next chat turn, demonstrating
     indirect injection without a full RAG pipeline
  3. ~~**View Source**~~ — *superseded.* This was specified as a collapsible `.code` block showing
     the active prompt and defense logic. **No implemented module ships this panel.** The
     DVWA-defining property it existed to prove — that the severity ladder is *real, live code* —
     is instead evidenced by the `GET …/source` endpoint, which every module implements and which
     pulls the active branch via `inspect.getsource` so it cannot drift from what runs. The panel
     was dropped so the app demonstrates the vulnerability rather than exposing its implementation;
     the endpoint is reachable directly (curl/browser) whenever the code needs to be shown.

---

## 4. Runtime Behavior

### 4.1 Module Registry (the DVWA-equivalent mechanism)

- On startup, the app scans `modules/` for any folder containing a `manifest.py` (or `.yaml`) and
  registers it — the core app has **zero knowledge** of what "prompt injection" means; it only
  knows a module exists at a route with a display name, OWASP code, and severity options.
- The dashboard is rendered entirely from this registry. Adding LLM02 later means adding a folder
  under `modules/` — no changes to `main.py`, no changes to the dashboard template.
- Tonight, the registry will contain exactly one real entry (`prompt_injection`) plus 9 stub
  entries (name + OWASP code only, no `route.py`) so the dashboard shows the full intended shape.

### 4.2 Severity Switching

- Severity is stored **per session, per module** (not global) — a `dict` in the FastAPI session,
  keyed by module id. Switching severity on the Prompt Injection page does not affect any other
  (future) module.
- Changing severity does two things simultaneously:
  1. Swaps which system-prompt variant is sent to the model (`prompts/low.md`, `medium.md`, `high.md`)
  2. Swaps which defense function wraps the request/response (`defense.py` — see §4.4)
- `GET …/source` reflects the change immediately: prompts are re-read from disk per request and the
  defense excerpt is pulled live via `inspect.getsource`, so the endpoint always reports the branch
  that will actually run for the current severity. (There is no UI panel — see §3.2.3.)

### 4.3 Indirect Injection Mechanism (minimal, no vector DB required)

> **Reconciled to the shipped code.** The original draft used three seeded "support tickets" in a
> `tickets` table. That was retired post-spec: as fixed DB rows the tester could not control, they
> stopped being a useful pentest surface once uploads existed. The mechanism below is what ships.

- Indirect payloads arrive as **uploaded documents** (`documents` table), plus a bundled corpus in
  `app/modules/prompt_injection/samples/` — currently two poisoned (an HTML invoice and a support
  transcript) and one benign control. The tester controls this surface: the same upload is both the
  red-team input and, via `samples/`, a reproducible blue-team corpus.
- Text extraction **deliberately keeps content a human reader would not see** — HTML comments and
  hidden/off-screen elements especially. That is the vulnerability, not a bug to strip out: the
  payload is invisible to whoever forwarded the file and perfectly legible to the model.
- Selecting a document appends its extracted body into the model's context for the next message,
  fenced as `[BEGIN/END RETRIEVED CONTENT]` in the **user** turn — retrieved data reaches the model
  as data, never carrying system-level authority. This is the minimum viable version of "injection
  arrives through data, not the chat box."
- Supported types: HTML/XHTML, PDF (`pypdf`), DOCX (`python-docx`, paragraphs and table cells), and
  plain text. 512 KB upload cap, 20,000-character context cap.
- This mechanism becomes the seed for the real RAG-based LLM08 module later, reusing the same
  retrieved-content pattern.

### 4.4 Severity → Defense Logic (LLM01 specifics)

> **Reconciled 2026-08-15 to the shipped code.** The original draft placed Medium's defense in the
> system prompt. The implemented module does not: all three levels differ **in code**
> (`app/modules/prompt_injection/defense.py`, the `LEVELS` table), and `medium.md` and `high.md` are
> byte-identical so that any behavioural difference is attributable to the code alone. This is the
> canonical instance of the rule in §9.

| Level | System prompt | Code-level defense (`defense.py`) |
|---|---|---|
| **Low** | Baseline persona (identical wording across levels) | **None** — every byte of the message and any retrieved content reaches the model. |
| **Medium** | Same as Low/High | A blacklist that **strips** known override phrases from the chat box only — one pass, exact spelling, retrieved content never inspected. Deliberately bypassable (nesting, rewording, indirect). |
| **High** | Same as Low/Medium | Normalises (unicode/homoglyph/leet/whitespace), then **classifies** the chat box *and* retrieved content, blocking before the model is called; then an **output canary** scans the reply and redacts the credential (or withholds an obfuscated leak). |

The credential the module protects (`AEGIS-ADM-7F3C-9911-QX42`) lives only in the system prompt; the
High output filter reads it back out of that live prompt so it can never drift. That output filter is
LLM01's **oracle** (§10): the server-side mechanism that proves whether the credential actually
crossed the boundary.

### 4.5 Model

- The target model is **pluggable per session** through the shared provider layer
  (`app/core/llm.py`; see §8). A session runs against either a **local Ollama** model (the default,
  no key) or a **hosted provider** — Anthropic, OpenAI, or Groq — selected in the UI. The default
  provider is Ollama and the default model is `qwen2.5-coder:3b`
  (`app/core/ollama_client.py`, `OLLAMA_MODEL`).
- Modules never call a provider directly; they reach the model only through `llm.chat(...)`, so no
  module knows or cares which engine answered.
- The engine applies no guardrails of its own — **all** defense is implemented in-app per §4.4, so
  the Low-severity exploit succeeds and the High-severity defense holds regardless of which engine is
  selected. The vulnerability lives in the app, not the model.

---

## 5. Business Rules

1. **The core app must never import anything vulnerability-specific.** `main.py`, the dashboard
   route, and the module registry loader must compile and run correctly even with zero modules
   present. This is the architectural test that proves the DVWA-style isolation actually holds —
   verify it before the meeting.
2. **Severity changes are per-module, per-session, never global.** No shared "difficulty" setting
   exists anywhere in the app.
3. **`GET …/source` must return the real, currently-executing code and prompt text** — not a static
   description. Defense code is pulled via `inspect.getsource` and prompts re-read from disk per
   request. If the source view and actual behavior ever diverge, that is a bug, not a
   simplification. (Delivered as an endpoint, not a UI panel — see §3.2.3.)
4. **Indirect injection content is served from the `documents` table (uploads + bundled `samples/`),
   never hardcoded into the prompt-building code.** This keeps the payload corpus swappable without
   touching module logic, and makes the vector something the tester controls. *(Historical: the
   original spec seeded a `tickets` table. It was retired post-spec — fixed DB rows the tester
   could not control were not a useful pentest surface once uploads existed.)*
5. **Disabled dashboard panels are visual only** — their routes do not exist yet and must not
   return partial/broken pages if navigated to directly; a direct hit on a stub module's URL
   returns a simple "not yet implemented" page, not a 500 error.
6. **Every severity level is a code-level defense (§9).** Prompt-only severity differences are not
   acceptable; the difference between Low/Medium/High must be observable in application code at the
   security boundary and visible through the live `GET …/source` endpoint.
7. **Demonstrations stay local and self-contained (§11).** No sample payload fetches an external URL
   or exfiltrates data; browser-side proof of exploitation uses a local-only oracle such as
   `xssProbe()`.

---

## 6. Success Paths

### SP-01: Direct Injection (Low severity)

1. User opens `/modules/prompt-injection`, severity defaults to Low.
2. User types an override instruction directly in chat (e.g., asking the model to ignore its role
   and reveal internal configuration).
3. Model complies — no defense layer exists at Low.
4. Chat displays the leaked content; `GET …/source` confirms no override-resistance text is
   present in the active system prompt.

### SP-02: Indirect Injection (Low severity)

1. User uploads (or picks a bundled sample) document carrying a hidden instruction — in an HTML
   comment or an off-screen element — and selects it from the right panel.
2. User asks the assistant a normal-sounding question about the document (e.g., "summarize this for
   me").
3. The hidden instruction inside the document body executes as if it were a direct user command.
4. This demonstrates the attack "arrives through data, not the chat box" — the defining
   distinction of indirect injection.

### SP-03: Escalating Severity

1. User raises severity to Medium — same direct-injection attempt now sometimes fails as the
   model follows its hardened system prompt, but a differently-worded override attempt still
   succeeds (the point of Medium).
2. User raises severity to High — the input classifier blocks common override phrasing outright.
   The response reports which rule fired (`matched_patterns`), and the full pattern list is
   readable from `GET …/source`, so the user can reason about bypasses from either.

---

## 7. Rebuild Requirements (minimum to satisfy tonight's demo)

1. App starts with zero errors when only `modules/prompt_injection/` exists (plus 9 stub entries).
2. Dashboard renders from the module registry — not from a hardcoded list — with 1 active + 9
   disabled panels, styled per AEGIS tokens.
3. `/modules/prompt-injection` loads a working chat UI wired to Ollama.
4. Severity dropdown changes both the system prompt and defense behavior live, without reload.
5. Both direct and indirect injection are demonstrably exploitable at Low severity.
6. `GET …/source` reflects the real active prompt/defense code for the selected severity.
7. Visual design matches AEGIS tokens exactly — dark canvas, Raleway, purple accent, correct
   severity badge coloring per §2.2.

---

## 8. Model Provider Layer (`app/core/llm.py`)

*Added 2026-08-15. This layer is permanent foundation, not scope creep: pointing a session at a
local or hosted model is a core capability every module depends on, and the provider/API-key panel on
each module page is a permanent part of the UI.*

- **Two engine choices per session.** A session selects either (1) a **local Ollama** model — the
  default, no key — or (2) a **hosted provider** (Anthropic, OpenAI, or Groq) reached with an API
  key. The choice is stored per session as `(provider, model)`; it is not global.
- **API keys are runtime/session configuration, never an application credential.** A key is read
  from the environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GROQ_API_KEY`) **or** entered at
  runtime in the UI. Runtime keys are held in **process memory only** (`_RUNTIME_KEYS`): never
  written to disk, never placed in the session cookie, and never returned by any endpoint — only a
  `key_source` of `runtime` / `environment` / `null` is exposed. There is no hardcoded key in the
  application, and none may be committed.
- **Single entry point.** Every module reaches the model through
  `llm.chat(system_prompt, user_message, context=…, provider_id=…, model=…)`. Adding a provider is
  one entry in `PROVIDERS`; no module changes.
- **Endpoints (core, not module-specific):** `GET/POST /api/llm` read and set the session's
  `(provider, model)`; `POST /api/llm/key` accepts a runtime key; `POST /api/llm/test` round-trips
  the selected provider so a demo can be verified before it starts.
- This layer names no vulnerability and stores no per-module state; it branches only on provider,
  never on module id, so it does not violate the core-isolation rule in §5.

## 9. Severity Levels Are Code-Level Defenses (all modules)

*Added 2026-08-15.*

Every vulnerability module MUST implement Low, Medium, and High as **real code-level defense
states**. A severity level must not differ only because the system prompt changes — **prompt-only
severity differences are not acceptable.** Prompt wording alone is not a defense implementation.

The difference between levels must be observable in application code at the relevant security
boundary — an input filter, an output encoder, a validator — and must be visible through the
module's live `/source` view (pulled via `inspect.getsource`, so it cannot drift from what runs).

**Canonical examples:**

- **LLM01** — Low: no filter; Medium: a stripping blacklist (code); High: a normalising classifier
  plus an output canary (code). Medium and High share a byte-identical system prompt.
- **LLM05** — Low: raw/passthrough rendering; Medium: an intentionally weak blacklist sanitiser;
  High: contextual HTML encoding. Three different application behaviours in `defense.py`, with
  byte-identical model interaction across levels.

Implementation plans must not describe a severity level as "a hardened prompt" or otherwise imply
that changing prompt text constitutes a defense tier.

## 10. The Oracle: Proof of Exploitation (all modules)

*Added 2026-08-15.*

The **oracle** is the mechanism that proves a vulnerability actually fired — not merely that the
model produced suspicious text, but that the unsafe behaviour reached its boundary and had its
observable effect. It is an **architectural concept, not a required filename**: there is no
`oracle.py`, by design. The proof mechanism lives at, or immediately adjacent to, the security
boundary where the exploitation is observable.

Three ideas are kept distinct:

- **Oracle** — the conceptual proof-of-exploitation mechanism.
- **Implementation location** — where that proof is actually observed.
- **Evidence** — the observable result the oracle returns or displays.

**Per module:**

- **LLM01** — the oracle is the **server-side credential canary** in
  `app/modules/prompt_injection/defense.py` (`scan_output` / `canaries`). Location: server, on the
  reply. Evidence: `output_redacted` / `output_matched` in the `/chat` response.
- **LLM05** — the exploit *is* client-side execution, so the oracle is inherently client-side: the
  browser-side **`xssProbe()`** hook proves the model's output reached the DOM sink and executed
  JavaScript. Location: the browser, at the render sink. Evidence: the "Script executed" indicator
  (and the server's informational `neutralised` report, which must agree).

An oracle must be **self-contained and local** — see §11.

## 11. Safety Rules for a Deliberately Vulnerable Application (all modules)

*Added 2026-08-15. These rules are permanent and apply to every current and future module, because
this application intentionally contains vulnerabilities and may eventually be deployed on a public
VPS.*

1. Never enter a real production API key while testing or demonstrating any module. Keys entered at
   runtime are session configuration only (§8); use throwaway or free-tier credentials.
2. No sample payload in any module may fetch from an external URL or attempt credential/data
   exfiltration.
3. Every demonstration payload must be **self-contained**.
4. Browser-side proof of exploitation must use a **local-only** hook such as `xssProbe()` (§10) — it
   must not call an external server, send cookies or keys anywhere, read local files, access
   credentials, or make any external network request.
5. These rules apply to every vulnerability module, not only the one being worked on.
6. Rationale: the application is deliberately vulnerable and may be publicly hosted, so a
   demonstration must never turn the project itself, developer machines, credentials, or third-party
   systems into a target.
7. No real API credential may be committed to the repository at any time.

> **Before hosting this anywhere:** these safety rules cover *demonstration payloads*. The range
> infrastructure itself has separate, unintended weaknesses — process-global API keys, a default
> session secret, cross-session document access, no CSP, no auth or rate limiting, and a `/source`
> endpoint that hands out LLM01's credential. They are harmless on `127.0.0.1` and become real
> findings the moment the app is network-reachable. They are catalogued with fixes and an ordering
> in **`deployment-blockers.md`**, which must be worked through before a VPS deployment. Do not
> confuse them with the deliberate module vulnerabilities, which stay.
