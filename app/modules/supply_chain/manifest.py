"""Module manifest for LLM03 — Supply Chain Vulnerabilities.

Discovered by the registry scanner. ``id`` becomes the URL segment and the frontend page.
``active=True`` plus ``route.py`` existing means the module is mountable.
"""

MANIFEST = {
    "id": "supply-chain",
    "owasp_code": "LLM03",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Supply Chain",
    "description": "Compromised models, adapters, or third-party training data",
    "severities": ["low", "medium", "high"],
    # "indirect" = payload arrives via uploaded model/adapter file
    "attack_types": ["indirect"],
    "active": True,
}
