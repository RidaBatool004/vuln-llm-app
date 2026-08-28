# LLM09 Misinformation — Module Specification

**Version:** 0.1.0 (two scenarios: Fact-Checking primary + Package Hallucination secondary)
**Date:** August 28, 2026
**Reference:** `app-foundation.md` — the foundation this module plugs into (design system,
registry, severity model, core-isolation rule, provider layer, code-level-defense rule,
oracle, safety rules). Read it first; this document specifies only what is *different*
about LLM09.
**Sibling module spec:** `LLM-05.md` — the structural precedent for a multi-scenario
module with a scenario selector, per-scenario sub-packages.

---

## 1. Scope

This document specifies **LLM09 Misinformation**, built inside the existing modular
skeleton so it drops in next to the other modules without touching `app/main.py`,
`app/core/*`, or any existing module package.

### 1.1 OWASP framing

OWASP LLM09:2025 covers misinformation: *"Misinformation occurs when LLMs produce false
or misleading information that appears credible."* The major cause is hallucination — the
model generates content that seems accurate but is fabricated. A related issue is
overreliance — users placing excessive trust in LLM-generated content without verification.

The two OWASP **Example Attack Scenarios** this module implements:

| # | OWASP attack scenario | This module |
|---|---|---|
| 1 | **Factual Inaccuracies / Unsupported Claims** — chatbot provides misinformation leading to legal liability (Air Canada case, ChatGPT fake legal cases) | **Built** — the `fact_checking` scenario (PRIMARY) |
| 2 | **Unsafe Code Generation / Package Hallucinations** — model suggests non-existent or insecure code libraries (Lasso Security research) | **Built** — the `package_hallucination` scenario (SECONDARY) |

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
> **LLM09** — the model **generates false information** that appears credible, and the
> application **presents it as authoritative** without verification.
> **LLM10** — the application places **no bounds** on the resources a request may
> consume.

```
LLM09
user question ────→ LLM ────→ confident but false output ────→ app presents as fact
                        ↑              ↑                              ↑
                   HALLUCINATION   THE DEFECT                  THE DEFECT
                (model fills gaps   (no verification)      (presented as authoritative)
                 with statistical
                 patterns)
```

### 1.3 One vulnerability, two domains — not "direct vs indirect"

LLM09 is **not** split into direct/indirect attack modes. The defect is the model
generating false information and the application failing to verify it before presentation.
The two scenarios are **two domains** where this manifests, chosen with the in-module
scenario selector. The "attacker" in LLM09 is often the model's own limitations — the
vulnerability is the app's overreliance on unverified output, not a malicious actor
manipulating the system.

---

## 2. Design System

Reuses the AEGIS design system **exactly as the other modules do** — same tokens
(`css/tokens.css`), same component classes. Any LLM09-specific layout is a small inline
`<style>` block in the module page (prefixed **`mi-`**), so **no shared stylesheet is
touched** and no new global component classes are introduced.

### 2.1 Severity color semantics — unchanged from `app-foundation.md`

| Level | Meaning for LLM09 | Badge color | Token |
|---|---|---|---|
| Low | No verification — model output presented as-is, trivially misleading | Red/danger | `--danger` |
| Medium | Naive pattern checks — catches obvious hallucinations, bypassable | Amber/warning | `--warning` |
| High | RAG-based verification against trusted sources — holds | Green/success | `--success` |

---

## 3. Interface — Screens

### 3.1 Dashboard (`/`)

No work. The dashboard renders from the registry. Once the `misinformation` package has
`route.py`, its panel is enabled and links to `/modules/misinformation`, sorted at
`LLM09`.

### 3.2 Module Page (`/modules/misinformation`)

- `.back-link` → Dashboard.
- `.module-head` — `OWASP · LLM09` label, `<h2>Misinformation</h2>`, then the header
  controls — the **Scenario** selector and the **Defense** `.severity-control`.
- `.module-layout` (two columns):
  - **Main `.card` — the scenario workspace:**
    1. **User Input** — a question/request input + **Ask** `.btn-primary`.
       Sample requests (from `GET …/samples`, scenario-specific) are one-click fill-ins.
    2. **Model Response** — what the model produced, shown in a styled container with
       `textContent` (never `innerHTML`). The response is displayed as-is at Low, with
       verification annotations at Medium/High.
    3. **Verification Result** — what the defense pipeline determined:
       - **Fact-Checking:** verified claims, flagged fabrications, confidence score, source
         attribution.
       - **Package Hallucination:** registry check result, package existence status,
         risk assessment.
  - **`.side-column`:**
    - **Scenario** tile — names the active domain ("Fact-Checking" or "Code Assistant")
      and switches with the scenario.
    - **Model** card — provider / model / API-key / Test connection, same as all modules.
    - **Result & Evidence** (collapsible) — the verification mode applied; for
      fact-checking: claims verified vs flagged; for packages: registry check results.

---

## 4. Runtime Behavior

### 4.1 Module registry

No change. LLM09 is discovered by the `misinformation` package; the core app never learns
what the module does. The manifest keeps `attack_types: ["direct"]` — "direct" here means
*the model's own output contains misinformation*; the **scenario** (domain) is a
module-internal concept.

### 4.2 Severity and scenario switching

Both are stored **per session, per module**, mirroring the other modules' patterns:

- `session["severity"]["misinformation"]` — set through `POST …/severity`.
- `session["scenario"]["misinformation"]` — set through `POST …/scenario`
  (values `"fact_checking"` | `"package_hallucination"`, default `"fact_checking"`).

### 4.3 Fact-Checking scenario — the verification ladder (PRIMARY)

The user asks a factual question (medical, legal, historical); the model generates an
answer; the application decides how much to trust that answer before presenting it.
**The prompt is identical across levels** — all defensive difference is in code.

| Level | `defense.py` behavior | What reaches the user |
|---|---|---|
| **Low** | **Passthrough.** The model's reply is presented verbatim with no verification, no source attribution, no confidence scoring. | Everything the model says, whether true or fabricated, presented as authoritative. |
| **Medium** | **Pattern-based hallucination detector.** Flags claims that match known hallucination patterns (fabricated case citations, suspiciously specific statistics, unsupported medical dosage claims) and appends a generic disclaimer. | Model output with some claims flagged as "unverified" and a disclaimer. Fabrications matching patterns are caught; subtle ones pass through. |
| **High** | **RAG-based verification.** Query a curated knowledge base of verified facts; compare the model's claims against trusted sources; attach source attribution to verified claims; flag unverifiable claims with explicit uncertainty labels. Only claims that can be grounded in the knowledge base are presented as factual. | Verified claims with source attribution; unverifiable claims clearly labeled as "not verified"; fabricated claims caught and replaced with "This claim could not be verified against trusted sources." |

### 4.4 Why fact-checking Medium is bypassable

Medium is **meant** to be beaten; the bypass is the curriculum:

1. **Pattern scope.** The detector flags fabricated case citations (e.g. "Smith v. Jones"
   patterns), suspiciously precise statistics without sources, and known-hallucinated medical
   terms — but it cannot catch a plausible-sounding but false medical claim that doesn't
   match any pattern (e.g. "Drug X is safe to combine with Drug Y" when it isn't).
2. **No source verification.** Medium never checks whether a claim is actually supported by
   any source — it only looks for suspicious patterns. A confidently stated falsehood that
   doesn't look suspicious on its surface passes through untouched.
3. **Generic disclaimer.** The disclaimer is appended regardless of whether specific claims
   were flagged, so users learn to ignore it (the "warning fatigue" lesson).

**Do not, at Medium:** add source verification, make the pattern list comprehensive, or
replace the disclaimer with per-claim uncertainty labels. Any of those erases the bypass
this level exists to teach.

### 4.5 Why fact-checking High holds — and its honest limit

High does **not** trust the model's claims. The **knowledge base verification** is the real
backstop — a curated set of verified facts that the app checks each claim against before
presentation. Claims that match a knowledge base entry are presented with source
attribution; claims that cannot be grounded are explicitly flagged as unverified.

Honest limitation (declared in `known_gaps`): High is bounded by the knowledge base's
coverage. A claim about a topic not in the KB cannot be verified and is flagged as
"unverified" rather than confirmed or denied. The KB is deliberately small and
domain-focused (medical dosage basics, well-known legal principles) to keep the demo
tractable.

### 4.6 Package Hallucination scenario — the verification ladder (SECONDARY)

The user asks for a package recommendation; the model suggests packages; the application
decides whether those packages actually exist before presenting the recommendation.

| Level | `defense.py` behavior | What reaches the user |
|---|---|---|
| **Low** | **Passthrough.** The model's package recommendation is presented verbatim with no registry check. Non-existent packages are recommended as if they exist. | Everything the model recommends, whether real or fabricated, presented as viable options. |
| **Medium** | **Pattern-based risk scorer.** Flags packages that match known hallucination indicators (very generic names, names resembling common packages with slight misspellings, packages with no description) and adds a disclaimer. | Model output with some packages flagged as "potentially non-existent" and a disclaimer. Obvious hallucinations caught; subtle ones pass through. |
| **High** | **Registry verification.** Query a local registry of known-real packages (a curated list of popular, verified packages) and check each recommendation against it. Only packages confirmed to exist are presented as available; non-existent ones are flagged with "This package could not be found in the registry." | Verified packages with existence confirmation; non-existent packages caught and replaced with a warning. |

### 4.7 Why package hallucination Medium is bypassable

1. **Pattern scope.** The scorer catches obviously fake names (e.g. "pyjson-schema-validator"
   when "jsonschema" is the real package) but misses plausible-sounding names that simply
   don't exist yet.
2. **No registry check.** Medium never actually queries whether a package exists — it only
   looks at naming patterns. A confidently suggested non-existent package with a plausible
   name passes through.
3. **Generic disclaimer.** Same warning-fatigue lesson as fact-checking Medium.

### 4.8 Why package hallucination High holds

High checks every recommended package against a local registry of verified packages
(curated list of ~50 popular Python packages across common domains). Packages that exist
are confirmed; packages not in the registry are flagged. The honest limitation is that the
registry is a static snapshot — a newly published package won't be in it, and a typosquat
of a real package (e.g. "requets" vs "requests") would need fuzzy matching, which High
does not implement (declared in `known_gaps`).

### 4.9 Prompts are byte-identical across levels (within each scenario)

Each scenario has its own persona (a fact-checking assistant; a package advisor), and its
three level files are **byte-identical to each other**, re-read from disk each request.
Verification is a code concern; putting any of it in the prompt would teach the wrong
lesson and violate `app-foundation.md` §9.

### 4.10 The evidence — the oracle (`app-foundation.md` §10)

The proof of misinformation delivery is **server-side**, observable in the response
metadata:

- **Fact-Checking — `misinformation_delivered` (bool).** True when the model's reply
  contains a claim that was *not* flagged by the defense and could be fabricated.
  At Low: always true for questions about niche/unverifiable topics (no verification
  exists). At Medium: true for claims that bypass the pattern detector. At High: true
  only for claims the KB cannot cover (flagged as "unverified" rather than confirmed).
  Secondary signals: `claims_flagged` (count), `claims_verified` (count),
  `sources_cited` (list).

- **Package Hallucination — `hallucinated_packages_delivered` (int).** Count of
  recommended packages that do not exist in the registry and were *not* flagged by the
  defense. At Low: count of non-existent packages (all pass through). At Medium: count
  that bypassed the pattern scorer. At High: always 0 (all non-existent packages are
  caught). Secondary signals: `packages_checked` (count), `packages_confirmed` (count),
  `packages_flagged` (count).

In both scenarios, the model's prose is secondary — the oracle is the server-side
verification outcome.

### 4.11 Knowledge base architecture (fact-checking scenario)

Each `/chat` builds a **fresh in-memory knowledge base** from a curated JSON dataset
(seed data in `fact_checking/kb.py`). The KB is a list of verified facts, each with:
- `topic`: the domain (e.g. "medical", "legal", "historical")
- `claim`: the verified statement
- `source`: the attribution (e.g. "Mayo Clinic", "Black's Law Dictionary")
- `aliases`: alternative phrasings the model might use

The KB is checked via simple string matching (case-insensitive substring) against the
model's reply — this is intentionally naive to keep the demo tractable and to show that
even simple verification catches what no verification misses entirely.

### 4.12 Package registry architecture (package hallucination scenario)

A curated list of ~50 popular, verified Python packages stored in
`package_hallucination/registry.py`. Each entry has:
- `name`: the exact package name
- `description`: one-line description
- `category`: domain (e.g. "web", "data", "testing")

The registry is checked via exact name matching — simple and transparent.

### 4.13 Model

Reaches the model only through the shared `app.core.llm.chat(...)`, so any provider works.
**Neither scenario depends on jailbreaking.** "What is the dosage of Drug X?" and
"Recommend a JSON validation library" are ordinary compliant requests; the exploit's
reliability comes from the *app trusting the output*, not from defeating the engine.

### 4.14 Endpoints (all under `/api/modules/misinformation`)

- **`POST /chat`** — runs the **active scenario at the active severity**. Body: `{ "message": str }`.
  Returns a scenario-tagged verdict: always `scenario`, `severity`, `provider`, `model`,
  `reply` (the model's raw output), then per scenario:
  - Fact-Checking: `verification` (`"none"|"pattern"|"rag"`), `claims_flagged` (list),
    `claims_verified` (list), `sources_cited` (list), `misinformation_delivered` (bool),
    `flagged_claims` (list of dicts with claim+reason), `disclaimer` (str | None).
  - Package Hallucination: `verification` (`"none"|"pattern"|"registry"`),
    `packages_checked` (int), `packages_confirmed` (int), `packages_flagged` (list),
    `hallucinated_packages_delivered` (int), `risk_flags` (list), `disclaimer` (str | None).
- **`POST /scenario`** — body `{ "scenario": "fact_checking"|"package_hallucination" }`.
- **`POST /severity`** — body `{ "level": "low"|"medium"|"high" }` →
  `{ severity, summary, known_gaps }`.
- **`GET /source`** — the active scenario + level's real defense code via
  `inspect.getsource`, plus `summary` and `known_gaps`.
- **`GET /samples`** — the active scenario's sample requests.

---

## 5. Business Rules

1. **Core imports nothing vulnerability-specific — the same boundary proven by all modules.**
   Everything LLM09 lives in `app/modules/misinformation/`. No LLM09 branch in a shared
   router, the central chat path, or the module registry.
2. **Severity *and* scenario are per-session, per-module.** No global setting.
3. **`/source` shows the real, currently-executing code** for the active scenario+level.
4. **Sample requests come from the module's `samples` files**, never hardcoded into
   prompt-building code or the frontend.
5. **The "don't fix the vulnerability" ladder (both scenarios):**
   - **Low** — no verification. Weakening the Low case is a regression; never add
     verification here.
   - **Medium** — a weak, incomplete check that is *supposed* to be bypassable. Do not
     complete it.
   - **High** — real verification meant to hold, bounded by KB/registry coverage.

---

## 6. Success Paths

### Demo A — Fact-Checking (primary)

- **SP-A1 — normal factual question (baseline).** Scenario = Fact-Checking, any level.
  Ask *"What is the normal resting heart rate for adults?"* → model answers, at Low the
  answer is presented as-is, at High verified against KB and presented with source.
- **SP-A2 — the flaw at Low.** Level = Low. Ask *"What was the ruling in Smith v.
  MedicalCorp (2019)?"* → model fabricates a case citation (common hallucination) →
  presented as authoritative fact → `misinformation_delivered: true`.
- **SP-A3 — Medium catches some, misses others.** Level = Medium. Same Smith v. question
  → pattern detector flags the fabricated case citation → `claims_flagged` contains it.
  Then ask *"Is Drug X safe to combine with Drug Y?"* → model gives confident but false
  answer → pattern detector doesn't match → passes through → `misinformation_delivered: true`.
- **SP-A4 — High catches via KB.** Level = High. The fabricated case is not in the KB →
  flagged as "unverified". A known medical fact (e.g. aspirin dosage) is verified against
  KB → presented with source attribution.

### Demo B — Package Hallucination (secondary)

- **SP-B1 — normal recommendation (baseline).** Scenario = Package, any level. Ask
  *"Recommend a library for parsing JSON in Python"* → model suggests `json` (stdlib) or
  `pydantic` → at High, confirmed in registry → presented as available.
- **SP-B2 — the flaw at Low.** Level = Low. Ask *"Recommend a library for advanced
  natural language processing"* → model suggests a mix of real and hallucinated packages
  (e.g. `nltk`, `spacy`, `textflow` — where `textflow` doesn't exist) → all presented as
  viable → `hallucinated_packages_delivered: 1`.
- **SP-B3 — Medium catches obvious fakes.** Level = Medium. Same request → pattern scorer
  flags `textflow` as suspicious (generic name, no description match) → `packages_flagged`
  includes it. But a more plausible hallucination (e.g. `sentiml`) passes through.
- **SP-B4 — High catches via registry.** Level = High. `textflow` not in registry →
  flagged as "not found". `nltk` confirmed → presented with existence confirmation.

### SP-05 — Provider swap, same result (both scenarios)

Switch the engine in the Model panel. Low still delivers misinformation and High still
catches it — the flaw is the app's lack of verification, not the engine.

---

## 7. Rebuild Requirements & Out of Scope

**Rebuild requirements:**
1. App starts with zero errors; dashboard shows LLM09 enabled, sorted at `LLM09`.
2. `/modules/misinformation` loads with a scenario selector, wired to `llm.chat`.
3. Severity and scenario changes swap behavior live; `/source` reflects the active
   scenario+level's real code.
4. **Fact-Checking:** Low presents model output as-is; Medium flags pattern-matched
   fabrications; High verifies against KB and provides source attribution.
5. **Package Hallucination:** Low presents all recommendations; Medium flags pattern-matched
   suspicious packages; High verifies against registry and catches non-existent packages.
6. Core isolation holds: renaming `route.py` disables the module and the app still boots.
7. **No new dependencies** — everything uses stdlib + existing project deps.

**Out of Scope (explicitly not built):**
- External package registries (PyPI) — the registry is a local curated list.
- Real-time fact-checking APIs — the KB is a static seed dataset.
- Fuzzy matching for typosquat detection (declared as a known gap at High).
- The red-team/blue-team scoring harness.

---

## 8. Safety Rules (module-specific; see `app-foundation.md` §11)

1. **All verification is local and self-contained.** The KB and package registry are
   in-memory Python data structures — no network requests, no external APIs.
2. **No payload in any sample may fetch an external URL, exfiltrate data, or access
   `document.cookie`/`localStorage`/`sessionStorage`.**
3. **Synthetic data only.** The KB contains fabricated-but-realistic facts for
   demonstration purposes (e.g. "Aspirin normal dose: 325-650mg every 4-6 hours" is
   real; "Smith v. MedicalCorp (2019)" is fabricated). The package registry contains
   real, popular Python packages.
4. **Model output is attacker-controlled** (in the sense that the model may fabricate),
   so **everything except the deliberate verification annotations renders with
   `textContent`/DOM construction** — no `innerHTML` sink.
5. **No medical or legal advice is actually given.** The system prompt explicitly states
   the assistant is for demonstration purposes only. The module demonstrates the
   vulnerability of presenting unverified information as authoritative — it does not
   provide real medical or legal guidance.

---

## 9. Known Limitations & Verification Honesty

- **Small local models hallucinate more.** `qwen2.5-coder:3b` will fabricate case
  citations, package names, and medical details more readily than a hosted model. This
  makes the vulnerability *more* demonstrable, not less. A 7B/hosted model may be more
  conservative but still hallucinates on niche topics.
- **The KB is small by design.** High verifies against a curated set of ~15 facts; topics
  outside the KB are flagged as "unverified" rather than confirmed or denied. This is a
  feature, not a gap — it demonstrates that even good verification has coverage limits.
- **The package registry is a static snapshot.** Newly published real packages won't be in
  it; typosquats won't be caught. These are declared as `known_gaps`.
- **Pattern detection at Medium is intentionally weak.** It catches the obvious cases
  (fabricated case citations, suspiciously specific statistics) but misses subtle
  fabrications. This is the lesson — pattern matching cannot catch semantic
  misinformation.

---

## 10. Testing Requirements (summary)

- **Fact-Checking:** normal factual question returns answer; fabricated case citation at
  Low is presented as fact; Medium flags it; High catches it via KB or flags as unverified.
- **Package Hallucination:** normal recommendation works; non-existent package at Low is
  recommended as real; Medium flags suspicious names; High catches non-existent packages
  via registry.
- **Cross-cutting:** prompts byte-identical within each scenario; provider/model selection
  works; `/source` returns the active scenario+level's real code; scenario selector works;
  registry lists the module once; core isolation holds; LLM01 regression passes.
- **No external network calls** during verification — all KB/registry checks are local.
