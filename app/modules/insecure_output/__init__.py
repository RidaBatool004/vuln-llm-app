"""LLM05 — Improper Output Handling module package.

Two scenarios, two downstream interpreters (sinks):
  sql  — model output is executed as SQL against a disposable in-memory database
  html — model output is rendered as HTML in the browser DOM

The defect is that the application trusts model-generated output and passes it to
a downstream interpreter without sufficient handling. Severity:
  Low    = verbatim passthrough
  Medium = denylist (intentionally bypassable)
  High   = allowlist (constrained authority)
"""
