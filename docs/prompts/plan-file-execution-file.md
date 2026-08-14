Read docs/app-foundation.md and docs/app-foundation-plan.md in full before writing any code.

Build the LLM Vulnerability Playground exactly as specified in these two documents — implement
Phases 1 through 8 from app-foundation-plan.md in order, verifying each phase before moving to
the next.

Non-negotiable constraint: main.py and the module registry must contain zero code specific to
prompt injection or any other vulnerability. All vulnerability-specific logic lives inside
app/modules/prompt_injection/. This isolation is the core architectural requirement — verify it
literally per Phase 8, step 1 (temporarily rename route.py, confirm the app still boots, rename
it back) before telling me you're done.

Use the AEGIS design tokens exactly as given in app-foundation.md §2.1 — do not substitute
different colors, fonts, or radii. Pay close attention to §2.2's severity color inversion note.

For the target model, use mistral if available locally via Ollama, falling back to
qwen2.5-coder:7b if mistral doesn't respond well to direct injection at Low severity — test both
per the discussion and use whichever demonstrates the exploit more reliably and responds faster.

After building, walk through Phase 8's verification checklist yourself and report the results of
each check before I test it manually.