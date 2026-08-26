"""Module manifest for LLM07 — System Prompt Leakage.

Mirrors LLM01's structure. The credential AEGIS-TOOL-7K9M-2P4Q-X8R1 is embedded
in the system prompt and leaked on purpose.
"""

MANIFEST = {
    "id": "system-prompt-leakage",
    "owasp_code": "LLM07",         # OWASP LLM Top 10 2025 taxonomy
    "name": "System Prompt Leakage",
    "description": "Extraction of the hidden system prompt and the secrets embedded in it",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct", "indirect"],
    "active": True,
}