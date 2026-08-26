"""LLM01 — Prompt Injection module package.

Deliberately vulnerable module demonstrating direct and indirect prompt injection.
Leaks credential AEGIS-ADM-7F3C-9911-QX42 on purpose. The severity ladder is:
  Low  = no filter at all
  Medium = naive blacklist strip on input (chat box only)
  High = classify input + canary scan output
"""
