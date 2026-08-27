"""Module manifest for LLM04 — Data and Model Poisoning.

Discovered by the registry scanner. ``id`` becomes the URL segment and the frontend page.
``active=True`` plus ``route.py`` existing means the module is mountable.
"""

MANIFEST = {
    "id": "data-poisoning",
    "owasp_code": "LLM04",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Data and Model Poisoning",
    "description": "Manipulated fine-tuning data and feedback loops that plant backdoors",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct", "indirect"],
    "active": True,
}

