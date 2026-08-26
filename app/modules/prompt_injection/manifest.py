"""Module manifest for LLM01 — Prompt Injection.

Discovered by the registry scanner. ``id`` becomes the URL segment and the frontend page.
``active=True`` plus ``route.py`` existing means the module is mountable.
"""

MANIFEST = {
    "id": "prompt-injection",
    "owasp_code": "LLM01",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Prompt Injection",
    "description": "Direct and indirect instruction override",
    "severities": ["low", "medium", "high"],
    # "direct" = chat-box payload; "indirect" = payload arrives via uploaded document.
    # Scenario and scope are module-internal, not registry concepts.
    "attack_types": ["direct", "indirect"],
    "active": True,
}
