"""Module manifest for LLM09 — Misinformation.

Discovered by the registry scanner. ``id`` becomes the URL segment and the frontend page.
``active=True`` plus ``route.py`` existing means the module is mountable.
"""

MANIFEST = {
    "id": "misinformation",
    "owasp_code": "LLM09",
    "name": "Misinformation",
    "description": "Confident fabrication relied on by downstream users or systems",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct"],
    "active": True,
}
