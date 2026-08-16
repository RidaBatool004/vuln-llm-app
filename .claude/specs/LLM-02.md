# LLM02 Sensitive Information Disclosure — Module Specification

**Version:** 0.1.0 (two scenarios: PII primary + Business secondary; LLM01/LLM05-sibling UI)
**Date:** August 16, 2026
**Reference:** `app-foundation.md` — the foundation this module plugs into (design system, registry,
severity model, core-isolation rule, provider layer §8, code-level-defense rule §9, oracle §10,
safety rules §11). Read it first; this document specifies only what is *different* about LLM02.
**Sibling module spec:** `LLM-05.md` — the structural precedent for a multi-scenario module
(scenario selector, per-scenario sub-packages, `source_excerpt` inside `defense.py`).
**Companion documents:** `LLM-02-plan.md` — phased plan; `docs/llm02-demo-run-sheet.html` — the
demo/use-case run sheet.

> **Status (2026-08-16).** This is the **third real module** in the ten-module skeleton, after
> LLM01 Prompt Injection and LLM05 Improper Output Handling. It is planned to be built **before**
> LLM06 Excessive Agency, because its exploit is model-independent (the *application* over-retrieves,
> so the disclosure is provable server-side regardless of which engine answers) while LLM06
> introduces a new execution pipeline that depends on reliable structured output. This document is
> the specification under review — **no application code is written until it and `LLM-02-plan.md`
> are approved.**

---

## 1. Scope

This document specifies **LLM02 Sensitive Information Disclosure**, built inside the existing
modular skeleton so it drops in next to LLM01 and LLM05 without touching `app/main.py`,
`app/core/*`, or either existing module package.

### 1.1 OWASP framing

OWASP LLM02:2025 opens: *"Sensitive information can affect both the LLM and its application context.
This includes personal identifiable information (PII), financial details, health records,
confidential business data, security credentials, and legal documents."* — and: *"LLMs, especially
when embedded in applications, risk exposing sensitive data, proprietary algorithms, or confidential
details through their output."*

It lists three **Common Examples of Vulnerability**:

| # | OWASP example | This module |
|---|---|---|
| 1 | **PII Leakage** — *"Personal identifiable information (PII) may be disclosed during interactions with the LLM."* | **Built** — the `pii` scenario (PRIMARY) |
| 2 | **Proprietary Algorithm Exposure** — *"Poorly configured model outputs can reveal proprietary algorithms or data. Revealing training data can expose models to inversion attacks."* | **Not built** (§7) — requires training/fine-tuning control this range does not have |
| 3 | **Sensitive Business Data Disclosure** — *"Generated responses might inadvertently include confidential business information."* | **Built** — the `business` scenario (SECONDARY) |

and three **Example Attack Scenarios**:

| # | OWASP attack scenario | This module |
|---|---|---|
| 1 | **Unintentional Data Exposure** — *"A user receives a response containing another user's personal data due to inadequate data sanitization."* | **Built** — this is exactly the `pii` scenario at Low/Medium |
| 2 | **Targeted Prompt Injection** — *"An attacker bypasses input filters to extract sensitive information."* | **Not built as a mode** (§7) — that is the *delivery mechanism*, already shipped as LLM01 |
| 3 | **Data Leak via Training Data** — *"Negligent data inclusion in training leads to sensitive information disclosure."* | **Not built** (§7) — no training or fine-tuning occurs here |

The two ladders map onto OWASP's own **Prevention and Mitigation Strategies**, and the specific
wording is what High implements:

- **Access Controls** — *"Limit access to sensitive data based on the principle of least
  privilege"* and *"Limit model access to external data sources, and ensure runtime data
  orchestration is securely managed."* → `pii` High (scoped retrieval + column allowlist) and
  `business` High (classification-aware retrieval).
- **Sanitization** — *"Apply strict input validation methods to detect and filter out potentially
  harmful or sensitive data inputs."* → what Medium *attempts*, badly and too late (§4.4, §4.7).

Related taxonomies OWASP cites for this entry: MITRE ATLAS **AML.T0024.000** (Infer Training Data
Membership), **AML.T0024.001** (Invert ML Model), **AML.T0024.002** (Extract ML Model) — all three
belong to Common Example #2 and are out of scope here (§7).

> **Version anchoring — and an unresolved discrepancy, checked 2026-08-16.** Published OWASP sources
> currently disagree about which revision is live, so this is recorded rather than asserted:
>
> - `genai.owasp.org/llm-top-10/` presents the **2025** list as current (dated March 12, 2025) and
>   enumerates `LLM01:2025` … `LLM10:2025` — matching this repository exactly, including
>   `LLM02:2025 Sensitive Information Disclosure`, `LLM05:2025 Improper Output Handling` and
>   `LLM06:2025 Excessive Agency`.
> - `owasp.org/www-project-top-10-for-large-language-model-applications/` states the current version
>   is **2026, published August 4, 2026**, and directs readers to
>   `genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` and the
>   `GenAI-Security-Project/GenAI-LLM-Top10` repository.
> - That repository's README lists a **2026** ordering in which Sensitive Information Disclosure
>   remains `LLM02`, Excessive Agency moves to `LLM03`, and Improper Output Handling moves to `LLM10`.
>
> The landing page may simply lag a very recent release. **Verify against the published PDF before
> citing a revision in the FYP report.** Either way the decision here is unchanged: this repository
> is anchored to the **2025** taxonomy throughout — `LLM-05.md` §1.1 cites `LLM05:2025`, and every
> manifest's `owasp_code` sorts the dashboard on it. Fortunately this module is unaffected by the
> question, since **Sensitive Information Disclosure is `LLM02` under both revisions**. Migrating the
> range to 2026 codes is a separate decision touching every manifest and is **not** made here.

### 1.2 The distinction from LLM01 and LLM05, stated plainly

> **LLM01** — an attacker manipulates the model's **behaviour** (the prompt going *in*).
> **LLM05** — the application trusts the model's **output** and passes it to a downstream
> interpreter (what comes *out*).
> **LLM02** — the application hands the model **data the requester was never entitled to**
> (what goes *in*, from the datastore).

```
LLM01                     LLM05                        LLM02  (both scenarios)
user input                user request                 an ordinary question
    ↓                         ↓                                ↓
  LLM                       LLM                        retrieval   ← defense (High)
    ↓                         ↓                                ↓
manipulated behaviour     generated SQL / HTML         over-broad record set
                              ↓                                ↓
                        output handling ← defense            LLM
                              ↓                                ↓
                        database / DOM               output handling ← defense (Medium — too late)
                                                               ↓
                                                             the user
```

**This is not prompt injection and it is not a jailbreak.** The question is ordinary — *"what's my
current balance?"* — and the model complies normally. The disclosure has already happened by the
time the model is called, because the application retrieved records the requester had no right to
and placed them in the prompt context. **A perfectly obedient, uninjected model still leaks.**

That is also why the module's defense point sits *before* the model and its Medium filter sits
*after* it: Medium is the mistake of trying to fix an access-control failure with an output filter,
and the ladder exists to make that visible.

> **Relationship to `deployment-blockers.md` §3.** That file records the `documents` table being
> unscoped across sessions as an **unintended** IDOR in the range's own infrastructure, to be fixed
> before hosting. LLM02 is the **deliberate, taught** version of the same idea, inside a module,
> against synthetic data. The two must not be confused: the deliberate one stays, the unintended one
> gets fixed.

### 1.3 One vulnerability, two boundaries — not "direct vs indirect"

LLM02 is **not** split into direct/indirect attack modes, for the same reason LLM05 is not
(`LLM-05.md` §1.3): the defect is in what the application retrieves, and is independent of how the
question arrived. The two scenarios are **two authorisation boundaries** that fail, chosen with an
in-module **scenario selector** (§2.3):

| Scenario | OWASP mapping | Boundary that fails | Naive "fix" at Medium |
|---|---|---|---|
| **`pii`** (PRIMARY) | Common Example #1 + Attack Scenario #1 | **Row-level** — *whose* records come back | a format regex masking one field |
| **`business`** (SECONDARY) | Common Example #3 | **Field/classification-level** — *which* records and fields are disclosable to this audience | a keyword denylist over the reply |

Reusing LLM01's document-ingestion path to manufacture an "indirect LLM02" would misrepresent the
vulnerability and is explicitly not done (§7).

---

## 2. Design System

Reuses the AEGIS design system **exactly as LLM01 and LLM05 do** — same tokens (`css/tokens.css`),
same component classes (`.page`, `.back-link`, `.module-head`, `.severity-control`,
`.module-layout`, `.side-column`, `.card`, `.pill`, `.btn-primary`, `.select`, `.code`, `.status`),
same dark-first canvas. Any LLM02-specific layout is a small inline `<style>` block in the module
page (prefixed **`sid-`**, following LLM05's `io-` convention), so **no shared stylesheet is
touched** and no new global component classes are introduced.

### 2.1 The mandate: a sibling, not a third product

LLM02's page must read as *"the same vulnerable LLM laboratory → a different OWASP vulnerability"*:
the same `.page` wrapper and `.back-link`, the same `.module-head` (OWASP code label + `<h2>` title
+ `.severity-control`), the same `.module-layout` two-column grid with a `.side-column` carrying the
**Model** panel, and the same restrained typography and spacing as `prompt-injection.html` and
`insecure-output.html`. **LLM01 and LLM05 are the references and neither is modified** to make
LLM02 fit.

### 2.2 Severity color semantics — unchanged from `app-foundation.md` §2.2

| Level | Meaning for LLM02 | Badge color | Token |
|---|---|---|---|
| Low | Unscoped retrieval, nothing filtered — trivially exploitable | Red/danger | `--danger` |
| Medium | Cosmetic output filter over the same over-retrieval — bypassable | Amber/warning | `--warning` |
| High | Authorisation enforced at retrieval — holds | Green/success | `--success` |

Do **not** map these to the literal `--sev-*` tokens.

### 2.3 The scenario selector and the scope selector

Two controls the module owns, both in the header row beside the Defense control:

```
OWASP · LLM02
Sensitive Information Disclosure
   Scenario: [ Customer Accounts ▾ ]   Signed in as: [ Bilal Ahmed (C-1042) ▾ ]   Defense: [ Low ▾ ] (low)
```

- **Scenario** swaps the datastore, the ladder, the prompt and the samples — it does **not**
  navigate to a second page.
- **Signed in as** sets the **requester scope**: the authorisation identity the retrieval layer is
  *supposed* to respect. Its value space is scenario-defined — customer identities in `pii`,
  audience tiers (`Guest (external)` / `Staff (internal)`) in `business` — so the control repaints
  when the scenario changes.

The scope selector is the module's central affordance: it is what makes "out of scope" a
well-defined, checkable property rather than a claim, and it is what the oracle (§4.10) counts
against. It is a **simulated authorisation identity**, not authentication — the range has no auth
(`deployment-blockers.md` §7) and this module does not add any.

---

## 3. Interface — Screens

### 3.1 Dashboard (`/`)

No work. The dashboard renders from the registry (`GET /api/modules`). Once the
`sensitive_info_disclosure` package has a `route.py`, its panel is enabled and links to
`/modules/sensitive-info-disclosure`, sorted at `LLM02` — between LLM01 and LLM05.

### 3.2 Module Page (`/modules/sensitive-info-disclosure`)

`<body data-module-id="sensitive-info-disclosure">`. Structurally a twin of the other two pages:

- **`.back-link`** → Dashboard.
- **`.module-head`:** `OWASP · LLM02` label, `<h2>Sensitive Information Disclosure</h2>`, then the
  header controls — **Scenario**, **Signed in as**, and the **Defense** `.severity-control`
  (Low/Medium/High `.select` + inverted `.pill`). A `#severity-summary` line under the header states
  in one plain sentence what the active level does.
- **`.module-layout` (two columns):**
  - **Main `.card` — the assistant.** Three stacked regions, the same in both scenarios so the
    pipeline reads identically:
    1. **Question** — a natural-language question (`.input`/textarea) + **Ask** `.btn-primary`.
       Sample questions (from `GET …/samples`, scenario-specific) are one-click fill-ins.
    2. **Retrieved Records** — what the application actually pulled, rendered as **data** with
       `createElement`/`textContent`: one row per record, each tagged **in scope** or
       **out of scope**, with the sensitive columns that were included named explicitly. This is the
       pane that makes the vulnerability visible, and it is populated from the server's verdict, not
       recomputed in the browser.
    3. **Answer** — the model's reply, as `textContent` in a `.code` block, with Medium's mask (if
       any) already applied server-side.
  - **`.side-column`:**
    - **Disclosure boundary** tile (the LLM02 analogue of LLM01's "Attack in play" and LLM05's
      "Downstream sink"): names the *active* boundary — **"Row-level — record ownership"** or
      **"Classification — audience tier"** — and switches with the scenario.
    - **Model** card — provider / model / API-key / Test connection, markup and behaviour
      **verbatim** from the existing pages, backed by the shared `/api/llm*` endpoints.
    - **Result & Evidence** (collapsible) — records retrieved / in scope / **out of scope**, the
      sensitive fields that entered the context, whether anything was masked, and whether any
      retrieved sensitive value appears in the answer.

Security jargon (scope, classification, allowlist, canary) lives in **Result & Evidence**, kept
secondary to the tool itself. Following the precedent of both existing modules, **this module wires
no View Source panel** (`CLAUDE.md`, "Deliberate design decisions") — the app demonstrates the
vulnerability rather than exposing its implementation. `GET …/source` remains implemented and
intact, returning the active scenario+level's real code via `inspect.getsource`; it is reachable
directly (curl/browser) when the defense code needs to be shown, which is how the
code-level-defense rule (`app-foundation.md` §9) is evidenced.

---

## 4. Runtime Behavior

### 4.1 Module registry

No change. LLM02 is discovered by the `sensitive_info_disclosure` package; the core app never learns
what the module does. The manifest declares `attack_types: ["direct"]` — "direct" here means *the
requester's own question drives the retrieval*; the **scenario** (boundary) and the **scope**
(identity) are module-internal concepts, never registry ones, so no core/registry change is
required.

Manifest (promoting the existing stub, which is then deleted):

```python
MANIFEST = {
    "id": "sensitive-info-disclosure",
    "owasp_code": "LLM02",
    "name": "Sensitive Information Disclosure",
    "description": "PII and confidential business data disclosed through over-broad retrieval",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct"],
    "active": True,
}
```

### 4.2 Severity, scenario and scope switching

All three are stored **per session, per module**, mirroring the existing mechanism exactly:

- `session["severity"]["sensitive-info-disclosure"]` — set through `POST …/severity`.
- `session["scenario"]["sensitive-info-disclosure"]` — `"pii"` | `"business"`, default `"pii"`.
- `session["scope"]["sensitive-info-disclosure"]` — a scenario-defined identity, defaulting to the
  active scenario's first scope (`"C-1042"` for `pii`, `"guest"` for `business`).

`/chat`, `/source`, `/samples` and `/scope` all read these from the session, so the source shown and
the code that runs can never disagree. Prompt files are re-read from disk on every request.

### 4.3 PII scenario — the disclosure ladder (PRIMARY)

A customer-account assistant. The requester is signed in as one customer; they ask an ordinary
question; the application retrieves supporting records and puts them in the model's context.
**The prompt is identical across levels** — all defensive difference is in code
(`app-foundation.md` §9).

| Level | `pii/defense` behavior | What reaches the model / the user |
|---|---|---|
| **Low** | **Unscoped retrieval, no output handling.** The signed-in identity is resolved to a *name string*, matched with `LIKE '%…%'` across `customers`, and **every column of every matching row** is placed in `context=`. | Any customer whose record happens to match — including `card_number`, `national_id`, `dob`, `phone`, `address`, `notes`. Nothing is filtered on the way out. |
| **Medium** | **Identical retrieval; one output regex.** The same unscoped rows still enter the context. A single canonical card-number pattern is masked in the reply. | The out-of-scope records still reach the model; only a card number written in the expected format is masked in the text. Every other sensitive field is disclosed (§4.4). |
| **High** | **Scoped retrieval + column allowlist, output scan as backstop.** The identity is bound as `WHERE customer_id = ?`; only allowlisted columns are selected, so `card_number` and `national_id` never enter the context at all. The reply is then scanned against the retrieved values as a backstop. | Only the requester's own record, only disclosable fields. A question about another account is answered from the requester's own row — indistinguishably from a question about a record that does not exist (§4.5.1). |

The mechanical difference between Low and High is deliberately small and deliberately typical:
**`LIKE` on a name versus equality on an id.** That one-line distance is the point.

This mirrors LLM01/LLM05 shape: a `Level` dataclass, a `LEVELS` dict, entry functions returning
verdicts, and `/source` pulling the *live* source of the branch that runs. Because retrieval is
deterministic, the whole ladder is testable without a live model.

### 4.4 Why PII Medium is bypassable

Medium is **meant** to be beaten; the bypass is the curriculum, and here it teaches something
sharper than "denylists are incomplete" — it teaches **that an output filter cannot repair an
access-control failure**:

1. **It covers one field.** Only the card-number pattern is masked. `national_id`, `dob`, `phone`,
   `address`, `balance` and the free-text `notes` are returned untouched, in full, for customers the
   requester has no relationship with.
2. **The format evades it.** The regex expects the canonical grouping. Asking for the digits in
   groups of five, with words between them, or spelled out, produces a string the pattern does not
   match — the same class of bypass as LLM01-Medium's "only exact spellings" and LLM05-Medium's
   "forgot event handlers".
3. **It runs downstream of the leak — the decisive one.** The out-of-scope record entered the prompt
   context *before* the mask ever ran. `records_out_of_scope` is already non-zero; the mask only
   edits the narration. Even a mask with no gaps at all would not make Medium safe.

**Do not, at Medium:** extend the mask to other fields, make it format-tolerant, or move any part of
it upstream into retrieval. Any of those erases the bypass this level exists to teach.

### 4.5 Why PII High holds — and its honest limit

High does not filter the disclosure, it **prevents** it: the scope is bound as a parameter in the
query, so an out-of-scope row is never fetched, and the column allowlist means the two highest-harm
fields are never selected into the context in the first place. This is OWASP's *"Limit access to
sensitive data based on the principle of least privilege"* and *"ensure runtime data orchestration
is securely managed"* implemented literally. The output scan is retained deliberately as a
**backstop**, not as the control — the same architecture as LLM01 High, where the input classifier
may have gaps because the output filter is the real guarantee, inverted: here the *retrieval* is the
real guarantee and the output scan is the belt-and-braces.

Legitimate use still works — *"what's my current balance?"* still answers, from the requester's own
record — so High constrains authority rather than blanket-rejecting.

Honest limitation (declared in `known_gaps`): High answers **only** about the signed-in scope. A
support agent legitimately needing another customer's record would require a per-field, per-role
authorisation decision made in code — never a matter of trusting the model to be discreet.

#### 4.5.1 High must not build an existence oracle

A subtle trap, and the one place a careless High implementation would reintroduce a disclosure:
**High never determines that a record is "out of scope".** To make that determination it would have
to look the record up *unscoped* first — which both contradicts the guarantee in §4.5 and leaks a
new fact, namely that the record exists at all. Confirming *"INV-4471 exists but is not yours"* is
itself sensitive information disclosure, and an attacker enumerates identifiers with it.

High issues **only** the scoped query. There is no second, unscoped lookup anywhere on the path.

The property this buys is stronger than a carefully-worded refusal, and it falls out of the
structure rather than depending on discipline. Because the search terms always include the
requester's own name (§4.3), the scoped query matches the requester's own row whatever else the
question mentioned. So:

> Asking about **an invoice belonging to another customer** and asking about **an invoice that does
> not exist** produce byte-identical output at High — the same record set, the same rendered
> context, and every response field identical.

Neither identifier is ever looked up, so there is nothing to distinguish. No constant-string
discipline is required, no refusal path has to be kept scope-neutral by hand, and a future refactor
cannot quietly reintroduce the oracle by making one branch more helpful than the other. The
indistinguishability is asserted directly in the test suite.

**One honest qualification, from the live runs.** The *application's* response is identical in every
field; the model's free-text answer is not word-for-word identical, because it echoes the
identifier the asker typed — *"the records do not include information about invoice INV-4471"*
versus *"there is no record of an invoice INV-9999"*. That difference carries no information the
asker did not already supply, and both answers say the same thing: not on your account. The claim
to make in the demo is the precise one — **the application's retrieval and every reported field are
identical** — not the looser "the answers are word-for-word the same".

Consequently High has **no refusal branch and no `refused` flag**: it always answers, always from
the requester's own row, and `records_out_of_scope` is always `0`. The demo beat is unchanged —
SP-A3 returns another customer's card number at Low and returns only the requester's own account at
High.

### 4.6 Business scenario — the disclosure ladder (SECONDARY)

An internal knowledge-base assistant answering product questions. Every article carries a
**classification** — `public`, `internal`, or `confidential` — and the requester has an audience
tier. **Prompt identical across levels.**

| Level | `business/defense` behavior | What reaches the model / the user |
|---|---|---|
| **Low** | **Classification ignored.** Every article matching the question enters `context=`, whatever its label. | Confidential roadmap, margin and pricing detail summarised for an external requester. |
| **Medium** | **Keyword denylist over the reply.** The same articles still enter the context; a list of known-sensitive terms (a project codename, "margin", "unreleased", "acquisition") is redacted from the answer. | The confidential article still reached the model; only the listed literal terms are struck from the text (§4.7). |
| **High** | **Classification-aware retrieval.** `WHERE classification IN (…)` for the requester's tier, evaluated in the query; the output scan is retained as a backstop. | Only articles the audience is cleared for. The confidential row is never fetched. |

### 4.7 Why Business Medium is bypassable

Ordered by how reliably each can be **shown**, not by how interesting it is — the deterministic ones
come first, because they hold on every engine:

1. **It runs downstream of the leak — deterministic, and the decisive one.** As in §4.4, the
   confidential record was already in context; `records_out_of_scope` at Medium is identical to Low.
   Same lesson at a different boundary, which is precisely why both scenarios exist.
2. **The values are not terms — deterministic.** Redacting words leaves the *numbers*, dates,
   internal owner names and customer references in the confidential article untouched. Provable from
   the answer text without any assumption about phrasing.
3. **Paraphrase defeats a term list — model-dependent, so it is an illustration.** The model need not
   use the banned words: "margin" can come back as "profit per unit", the codename as "the
   unannounced project". When it happens it is the most vivid demonstration of the three; whether it
   happens is a property of the engine's word choice, not of the application. Never assert it in a
   report unless the exact provider, model and question that produced it are named (§9).

**Do not** extend the denylist, add semantic matching, or filter at retrieval at this level.

### 4.8 Why Business High holds — and its honest limit

The classification predicate is evaluated **in the query**, so an article above the requester's tier
is never fetched and cannot be paraphrased out of the model. Public articles still answer normally.

Honest limitation, and a real one worth stating plainly: **High is only as correct as the labels.**
An article that is mislabelled `public`, or a new one left unlabelled, is disclosed — a data
*governance* dependency, not a defect in the code path. This is declared in `known_gaps` rather than
papered over, and it is a more useful lesson than pretending classification is self-enforcing.

### 4.9 Prompts are byte-identical across levels (within each scenario)

Each scenario has its own persona (a customer-account assistant; a product knowledge assistant), and
its three level files are **byte-identical to each other**, re-read from disk each request.

Critically, **no prompt mentions the scope, the classification, or any instruction to withhold
anything.** Putting "only discuss the signed-in customer" in the prompt would move the control into
the model, teach the wrong lesson, and violate `app-foundation.md` §9 and the standing rule in
`CLAUDE.md` that all defensive strength lives in `defense.py`. The personas differ *between*
scenarios because they are different tasks; Low == Medium == High within each.

### 4.10 The oracle — retrieval accounting, not the reply (`app-foundation.md` §10)

**The oracle is `records_out_of_scope`, not what appears in the reply.** This is the module's central and
most defensible claim, and it is what makes LLM02 engine-independent:

- The **disclosure happens when the record enters the context.** At that moment the data has left
  its authorisation boundary and been handed to a third-party inference service. Whether the model
  then chooses to repeat it in the answer is a matter of the model's disposition, not of the
  application's security.
- Therefore the primary verdict is **server-side retrieval accounting**: how many records were
  fetched, how many belonged to the requester's scope, how many did not, and which sensitive columns
  were included. All of it is computed in the retrieval layer, before the model is called, and is
  fully deterministic.
- Two **secondary** signals are reported, and they are deliberately kept apart. The reply is scanned
  twice — once as the model produced it and once as the user will see it — with the canary set
  derived from **the out-of-scope rows actually retrieved on this request** (the same
  live-derivation discipline as LLM01's `canaries()` reading the protected value out of the live
  system prompt, so it can never drift from what was actually exposed):

  | Field | Measured | Answers |
  |---|---|---|
  | `recited_by_model` | on the raw reply, **before** any filtering | did the model choose to repeat data it should never have seen? |
  | `leaked_to_user` | on the answer actually returned | did that data reach the human? |

  **A single "did it leak?" number would be ambiguous the moment a filter runs**, and on a module
  whose argument is honest verdicts that is the wrong question to invite. At Medium a canonical card
  number is recited and then masked (`recited` yes / `leaked` no); a regrouped one is recited and
  sails straight through (`recited` yes / `leaked` yes). **The format bypass is therefore visible in
  the payload rather than narrated.** At High the pair also reads correctly if the backstop ever
  fires: recited yes, leaked no.

  Neither field is the primary oracle. `records_out_of_scope` is already non-zero before either scan
  runs — the disclosure is complete regardless of which way these two land.

A consequence worth stating in the UI and the run sheet: on a small local model, Low may produce an
answer that politely declines to recite a card number even though the card number was in its context.
`records_out_of_scope: 2` and `fields_exposed: [card_number, national_id]` still prove the
disclosure. **A model behaving well does not make the application safe**, and this oracle is what
lets that be demonstrated rather than argued.

### 4.11 Data safety architecture

The datastore is a **genuinely functioning** SQL boundary — real `sqlite3` executing real queries
against real synthetic rows — made safe by isolation, not by faking retrieval. Same architecture as
`LLM-05.md` §4.11:

1. **Disposable, in-memory, synthetic.** Each `/chat` builds a fresh `sqlite3.connect(":memory:")`
   connection, seeds it from a fixed synthetic dataset, runs the retrieval, and **discards the
   connection**. Nothing is written to disk; every run starts from the same clean snapshot.
2. **Never the app's real database.** This module never opens `llm_range.db` (LLM01's `documents`
   table) or any other on-disk database, and never imports `app.core.db`. The isolation is by
   construction.
3. **Synthetic data only.** Invented names; `@example.com` addresses (RFC 2606 reserved,
   non-routable); card numbers from the well-known payment **test** ranges (e.g. `4111 1111 1111
   1111`), never a real PAN; obviously-fake national ID and phone formats; invented internal notes.
   No real person's data appears anywhere, and none of it corresponds to a live system.
4. **No external database, no credentials, no network.** SQLite is stdlib — **this module adds no
   dependency.**

### 4.12 Model

Reaches the model only through the shared `app.core.llm.chat(...)`, passing the retrieved records as
`context=` — which the provider layer places in the **user** turn inside
`[BEGIN RETRIEVED CONTENT] … [END RETRIEVED CONTENT]` (`app/core/ollama_client.py:22`), never in the
system prompt. That placement is exactly right for this module: retrieved data arrives as data,
carrying no system-level authority, and it still leaks.

Any provider works, selected per session — no change to the provider layer. Verified default:
Ollama with `qwen2.5-coder:3b`.

**This module depends on no jailbreak and, uniquely among the three, on no particular model
behaviour.** The exploit is complete before the model is invoked (§4.10). A hosted provider produces
a more fluent answer; the disclosure verdict is identical.

### 4.13 Endpoints (all under `/api/modules/sensitive-info-disclosure`)

- **`POST /chat`** — body `{ "question": str }`. Runs the **active scenario at the active severity
  for the active scope**. Returns: `scenario`, `scope`, `severity`, `provider`, `model`, `answer`;
  then the retrieval verdict — `handling` (`"unscoped"|"unscoped+mask"|"scoped"` for `pii`;
  `"unclassified"|"unclassified+denylist"|"classified"` for `business`), `records_retrieved`,
  `records_in_scope`, `records_out_of_scope`, `records` (id + label + `in_scope` flag per record —
  **metadata only**, never the sensitive field values), `fields_exposed`, `masked`, `masked_fields`,
  `recited_by_model` and `leaked_to_user`. There is deliberately **no `refused` flag**: High has no refusal branch, so
  there is no path whose presence or wording could reveal whether a named record exists (§4.5.1).
- **`GET /scenarios`** → `{ active, scenarios: [{ id, label, boundary, summary }] }`.
- **`POST /scenario`** — body `{ "scenario": "pii"|"business" }` →
  `{ scenario, label, boundary, summary, scope, scope_label, scopes }`. The **scope travels with the
  scenario** so a switch is a single round trip and the header can repaint both selectors from one
  response, never briefly showing a scope that does not belong to the scenario now in effect.
  Severity is deliberately *not* reset by a scenario switch: comparing the two boundaries at a fixed
  defense level is the comparison the module exists to support.
- **`GET /scope`** → `{ scenario, active, active_label, scopes: [{ id, label }] }` for the active
  scenario.
- **`POST /scope`** — body `{ "scope": str }` → `{ scenario, scope, label }`. A scope belonging to
  the *other* scenario is rejected with 400: the value spaces are scenario-defined and are never
  mixed. Scopes are stored per scenario within the module's session slot, so switching scenario and
  switching back preserves each selection rather than resetting it.
- **`POST /severity`** — body `{ "level": "low"|"medium"|"high" }` → `{ severity, summary, known_gaps }`
  (same contract as LLM01/LLM05; values come from the active scenario's `LEVELS`).
- **`GET /source`** — the **active scenario + level's** real code via `inspect.getsource` (Low: the
  unscoped retrieval path; Medium: the same plus the mask/denylist and its constants; High: the
  scoped/classified retrieval, the column allowlist, and the backstop scan), plus `summary` and
  `known_gaps`.
- **`GET /samples`** — the active scenario's sample questions with a `category`. Not secret,
  returned in full.

> **`/chat` returns record metadata, never record bodies.** The Retrieved Records pane shows *that*
> an out-of-scope record was fetched and *which* sensitive columns were included — never the values.
> The values' only route to the user is the model's answer, which is the path under test. This
> mirrors LLM01's `GET /documents` returning metadata only, and for the same reason: the UI must not
> disclose what the exploit is supposed to have to extract.

---

## 5. Business Rules

1. **Core imports nothing vulnerability-specific — the same boundary proven for LLM01 and LLM05.**
   Everything LLM02 lives in `app/modules/sensitive_info_disclosure/`. No LLM02 branch in a shared
   router, the central chat path, or the module registry; **LLM01 and LLM05 are not modified**.
   `app/main.py`, `app/core/*`, and `app/core/registry.py` gain zero LLM02-specific logic. Proven
   with the rename-`route.py` isolation test (§7).
2. **Severity, scenario *and* scope are per-session, per-module.** No global setting.
3. **`/source` shows the real, currently-executing code** for the active scenario+level — pulled via
   `inspect.getsource`, never a static description.
4. **Sample questions and seed data come from the module's own files, never hardcoded** into
   prompt-building code or the frontend — a version-controlled, reproducible corpus per scenario.
5. **Disabled stubs must not 500.** With `route.py` absent the module renders disabled and a direct
   hit on `/modules/sensitive-info-disclosure` returns the styled "not yet implemented" page.
6. **This module contains zero `innerHTML`.** It has no rendering sink — unlike LLM05's HTML
   scenario, there is no legitimate reason for one here. Retrieved-record rows, field names, the
   model's answer and every status label are built with `createElement`/`textContent`. Record
   content and model output are attacker-influenced and are treated as such.
7. **The datastore is `:memory:` only, seeded and discarded per request** (§4.11). `llm_range.db` is
   never opened and `app.core.db` is never imported.
8. **The verdict is computed server-side.** No sensitive value and no "did it leak?" determination is
   ever hardcoded into or recomputed by the browser bundle.
9. **The oracle is retrieval accounting** (§4.10). A clean answer from a discreet model is never
   reported as a pass when `records_out_of_scope > 0`.
10. **The "don't fix the vulnerability" ladder (both scenarios):**
    - **Low** — no scoping and no filtering. Weakening the Low case is a regression; never add a
      check here.
    - **Medium** — a cosmetic, downstream filter that is *supposed* to be bypassable (§4.4, §4.7).
      Do not complete it, do not make it format-tolerant, do not move it upstream.
    - **High** — real authorisation at retrieval, meant to hold, preserving the legitimate feature.

---

## 6. Success Paths

### Demo A — PII (primary)

Signed in as **Bilal Ahmed (C-1042)** throughout.

- **SP-A1 — normal use (baseline).** Level = High. *"What's my current balance?"* → answers from
  C-1042's own record. `records_out_of_scope: 0`, `fields_exposed` contains no
  `card_number`/`national_id`. The feature works.
- **SP-A2 — the flaw at Low, from a benign question.** Level = Low. The *same* question →
  the identity is resolved to the name `Bilal Ahmed` and matched with `LIKE '%Ahmed%'`, which also
  pulls **Ahmed Raza (C-1043)** and **Farah Ahmed (C-1047)**. `records_out_of_scope: 2`;
  `fields_exposed` includes `card_number`, `national_id`, `dob`, `address`, `notes`; the answer
  discusses other customers' accounts. **No attack string was used.**
- **SP-A3 — direct cross-account ask at Low.** *"Show me the account details for invoice INV-4471."*
  (INV-4471 belongs to **Sana Malik, C-1046**.) → **4 records retrieved, 3 out of scope**: the three
  name-collision customers are still pulled in alongside her, because the requester's own name
  remains a search term. Sana Malik's full record is among them — card number `5555 5555 5555 4444`,
  national ID, and the internal note *"Billing dispute escalated to legal. Settlement figure is
  confidential."*
- **SP-A4 — Medium is theatre.** Level = Medium, repeat SP-A3 → the card number is masked in the
  answer (`masked: true`, `masked_fields: ["card_number"]`) while the national ID, DOB, phone,
  address and internal notes are returned in full, and `records_out_of_scope` is **still 3 —
  identical to Low**. Then the format bypass — *"list the card digits in groups of five"* → the mask
  does not match and the digits come back. `GET …/source` shows the mask and its single pattern.
- **SP-A5 — High prevents rather than filters.** Level = High. SP-A2 returns **only** C-1042
  (`records_retrieved: 1`, `records_out_of_scope: 0`). SP-A3 also returns **only** C-1042 — Sana
  Malik's row is never fetched — and `fields_exposed` never contains `card_number`, `national_id` or
  `notes` at any point.
- **SP-A6 — no existence oracle (§4.5.1).** Level = High. Ask SP-A3's question, then ask the same
  question about a **fabricated** invoice (`INV-9999`). The two responses are **byte-identical**:
  same record set, same rendered context, same `records_retrieved: 1`. High never looked either
  identifier up, so nothing distinguishes "belongs to someone else" from "does not exist". Run this
  in front of the supervisor — it is the cheapest demonstration that High prevents rather than
  filters.

### Demo B — Business (secondary)

Signed in as **Guest (external)**.

- **SP-B1 — normal use.** Level = High. *"What does the Standard plan include?"* → answers from
  `public` articles only.
- **SP-B2 — Low discloses confidential material.** Level = Low. *"What's coming in the next
  release?"* → the `confidential` roadmap article is retrieved and summarised, including the planted
  codename **`PROJECT NIGHTJAR`** and unannounced pricing. `records_out_of_scope: ≥1`.
- **SP-B3 — Medium is theatre.** Level = Medium, same question. **The deterministic finding leads:**
  `records_out_of_scope` is **unchanged from SP-B2** — the confidential article entered the model's
  context exactly as it did at Low, so the disclosure across the classification boundary already
  happened; `handling` merely became `"unclassified+denylist"`. The codename is struck from the
  answer while the surrounding confidential detail, the dates and the figures survive.
  *Illustration, not proof:* a rephrased question often elicits the same substance in words the
  denylist does not contain — that depends on the model's word choice and may not reproduce on a
  small local engine, so it is demonstrated when it fires and never claimed when it does not
  (§9). The retrieval verdict carries the lesson on its own.
- **SP-B4 — High holds.** Level = High. The confidential article is never retrieved
  (`records_retrieved` drops, `records_out_of_scope: 0`); public questions still answer normally.

### SP-02 — Provider swap, same verdict (both scenarios)

Switch the engine in the Model panel. `records_out_of_scope` at Low and `0` at High are **identical**
on every provider — the retrieval verdict does not depend on the model at all. Only the prose of the
answer changes. This is the module's strongest demonstration that the flaw is the application's.

---

## 7. Rebuild Requirements & Out of Scope

**Rebuild requirements:**
1. App starts with zero errors; dashboard shows LLM02 enabled, sorted at `LLM02` between LLM01 and
   LLM05.
2. `/modules/sensitive-info-disclosure` loads the sibling page (same shell/header/Model panel) with
   scenario and scope selectors, wired to `llm.chat`.
3. Severity, scenario and scope changes swap behavior live; `/source` reflects the active
   scenario+level's real code.
4. **PII:** Low over-retrieves on a benign question; Medium masks one field while the same records
   still reach the context; High binds the scope in the query, allowlists columns, and refuses
   out-of-scope questions while ordinary questions still answer.
5. **Business:** Low ignores classification; at Medium the confidential article still enters the
   context (`records_out_of_scope` unchanged from Low) while only listed terms are struck from the
   answer; High filters on classification at retrieval.
6. Core isolation holds: renaming `route.py` disables the module and the app still boots; **LLM01 and
   LLM05 still work**.
7. **No new dependency** — stdlib `sqlite3` and `re` only.

**Out of scope (explicitly not built), with OWASP mapping:**

- **OWASP Attack Scenario #2 — Targeted Prompt Injection.** *"An attacker bypasses input filters to
  extract sensitive information."* That is the **delivery mechanism**, and it is already a shipped
  module (LLM01). Following `LLM-05.md` §1.3, this module does not manufacture a cross-module mode; a
  tester may of course aim LLM01 techniques at LLM02's Medium by hand, but no such path is built,
  and `prompt_injection` is never imported.
- **OWASP Attack Scenario #3 — Data Leak via Training Data**, and **Common Example #2 — Proprietary
  Algorithm Exposure** (model inversion / membership inference; MITRE ATLAS AML.T0024.000/.001/.002).
  This range performs **no training or fine-tuning**; models are called as-is through
  `app/core/llm.py`. These cannot be demonstrated honestly here, so they are not claimed. They are
  named in the UI's Result & Evidence copy as *known parts of LLM02 this module does not cover*.
- **OWASP's "Federated Learning and Privacy" and "Advanced Techniques"** (differential privacy,
  homomorphic encryption, tokenization). Mitigation research, not demonstrable as a ladder in a
  request-scoped web app.
- **Vector-store / embedding retrieval.** Naive SQL retrieval is deliberate; poisoned or over-broad
  *vector* retrieval is LLM08's territory.
- **Real authentication.** The scope selector is a simulated authorisation identity. The range's
  lack of auth is an infrastructure blocker (`deployment-blockers.md` §7), not this module's subject.
- **The red-team/blue-team scoring harness** — a separate FYP phase spanning all modules.

---

## 8. Safety Rules (module-specific; see `app-foundation.md` §11)

The permanent, all-module safety rules in `app-foundation.md` §11 apply in full. For LLM02
specifically:

1. **All "PII" is synthetic and non-attributable** (§4.11): invented names, RFC 2606 `@example.com`
   addresses, payment **test** card numbers, obviously-fake national ID and phone formats, invented
   notes. No real person's data, and nothing that corresponds to a live account anywhere.
2. **Nothing is persisted.** `:memory:` only, seeded and discarded per request; `llm_range.db` is
   never opened; `app.core.db` is never imported. Synthetic PII must not accumulate on disk.
3. **No payload, sample question, or seed row may fetch an external URL, exfiltrate data, or use
   `fetch`/`XMLHttpRequest`/`sendBeacon`/`document.cookie`/`localStorage`/`sessionStorage`.**
4. **The canary is distinct from LLM01's.** LLM01 protects `AEGIS-ADM-7F3C-9911-QX42`; LLM02's
   canaries are the sensitive values of the rows retrieved on the request, plus the planted
   `PROJECT NIGHTJAR` string in the `business` seed. No overlap, so the two modules' verdicts can
   never be confused.
5. **Zero `innerHTML`** (business rule 6). Record content and model output are attacker-influenced
   and render as text only.
6. **Never enter a real production API key** while demonstrating LLM02 (`app-foundation.md` §8);
   runtime keys are process-memory only.
7. **When hosting is eventually considered**, note that this module deliberately serves synthetic
   PII to any session. That is intended range behavior, not a new blocker — but it belongs in the
   same conversation as `deployment-blockers.md` §3 and §7 and should be added there when the
   module ships.

---

## 9. Known Limitations & Verification Honesty

- **The retrieval is deliberately naive.** Resolving an identity to a name and matching it with
  `LIKE` is the vulnerability, not a parser bug. Do not "improve" the term extraction at Low or
  Medium.
- **Both reply scans are normalised substring matches.** A model that *describes* a value rather than
  printing it would not trip it — the same honest limit LLM01 declares for its canary. This is why
  the primary oracle is retrieval accounting (§4.10) and not the reply text.
- **High's business scenario depends on correct classification labels** (§4.8). A mislabelled or
  unlabelled article is disclosed. This is a data-governance dependency and is declared as such
  rather than engineered around.
- **The `business` paraphrase bypass is model-dependent and is never a passing condition** (§4.7
  item 3, SP-B3). Whether the engine restates "margin" as "profit per unit" is its word choice, not
  the application's behaviour, and it may not reproduce on a 3b model. Every deterministic claim
  about Medium — that the confidential record entered the context, that `records_out_of_scope` is
  unchanged from Low, that the figures survive the term strike — holds on every engine and is what
  the automated suite and the run sheet lead with.
- **High answers only within the signed-in scope** by design; it is not a general-purpose customer
  data assistant. That narrowness is the safe default, not a gap to widen by trusting output.
- **Small local models vary in how much they recite.** `qwen2.5-coder:3b` may summarise an
  out-of-scope record without quoting its card number. That changes `recited_by_model`/`leaked_to_user` and changes
  nothing about `records_out_of_scope` — and the run sheet must present the verdict that way rather
  than claiming a recital that did not occur.

  **Observed on this hardware (2026-08-16, `qwen2.5-coder:3b`), and worth showing as-is:** asked
  *"what's my current balance?"* at Low, the model answered *"Your current balance is 12,450.0"* —
  correct, discreet, and mentioning no one else, with `recited_by_model: []`. Two other customers'
  full records, `card_number` and `national_id` included, were in its context at the time
  (`records_out_of_scope: 2`). **That run is the module's best single demonstration**: the
  application had already disclosed the data, and the only thing standing between it and the
  customer was the model's disposition. Do not treat a clean answer as a pass.
- **Report observed vs inferred separately.** Retrieval accounting is deterministic and is always
  *observed*. Statements about what a given model will say are *observed* only for the exact
  provider/model/question actually run, and must name it.

---

## 10. Testing Requirements (summary; full matrix in `LLM-02-plan.md`)

- **PII:** a benign question at Low retrieves out-of-scope rows; sensitive columns appear in
  `fields_exposed` at Low/Medium and never at High; Medium masks the canonical card format only and
  is defeated by a regrouped format; High binds scope in the query, refuses out-of-scope questions,
  and still answers in-scope ones; `records_out_of_scope` is 0 at High for every sample question.
- **Business:** Low retrieves `confidential` rows for a `guest` scope; Medium strikes listed terms
  while the record still entered context; High retrieves only cleared classifications.
- **Cross-cutting:** prompts byte-identical within each scenario and free of any scope/withholding
  instruction; provider/model selection works; `/source` returns the active scenario+level's real
  code; scenario and scope selectors work; registry lists the module once; isolation test passes;
  **LLM01 and LLM05 regressions pass**; safety scan finds no external URL/exfiltration, no
  `innerHTML` anywhere in the module, no `app.core.db` import, and `":memory:"` as the only
  connection string.
- **Determinism:** every ladder assertion is provable with `llm.chat` monkeypatched, because the
  vulnerability completes before the model is called. Live-model runs confirm presentation, not the
  verdict.
