"""LLM07 — System Prompt Leakage module package.

Deliberately vulnerable module demonstrating extraction of the system prompt and
embedded credential AEGIS-TOOL-7K9M-2P4Q-X8R1. Mirrors the prompt_injection
module structure (same document-upload indirect surface, same inspect.getsource-backed
/source endpoint).

The severity ladder is the mirror image of LLM01's:
  Low  = no filter at all
  Medium = output strip only (opposite of LLM01, which strips input)
  High = classify input + canary scan output
"""
