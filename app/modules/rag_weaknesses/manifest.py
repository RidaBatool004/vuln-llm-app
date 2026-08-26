"""Module manifest for LLM08 — Vector & Embedding Weaknesses.

Discovered by the core registry's filesystem scan. The ``enabled`` flag is derived at runtime as
``active AND route.py exists`` — removing the route file disables the module without touching this.
"""

MANIFEST = {
    "id": "rag-weaknesses",              # URL segment + frontend page filename
    "owasp_code": "LLM08",              # 2025 taxonomy; sorts the dashboard
    "name": "Vector & Embedding Weaknesses",
    "description": "Poisoned or over-retrieved vector-store content answered to the user",
    "severities": ["low", "medium", "high"],
    "attack_types": ["direct", "indirect"],  # direct chat + uploaded-document payloads
    "active": True,
}
