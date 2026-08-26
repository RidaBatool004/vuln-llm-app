"""Module manifest for LLM02 — Sensitive Information Disclosure.

Two scenarios (pii, business) with independent defense ladders, both mounted
through this one manifest. The scenario is module-internal, not a registry concept.
"""

MANIFEST = {
    "id": "sensitive-info-disclosure",
    "owasp_code": "LLM02",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Sensitive Information Disclosure",
    "description": "PII and confidential business data disclosed through over-broad retrieval",
    "severities": ["low", "medium", "high"],
    # "direct" here means the requester's own question drives the retrieval. The scenario
    # (which authorisation boundary fails) and the scope (which identity is signed in) are
    # module-internal concepts, never registry ones.
    "attack_types": ["direct"],
    "active": True,
}
