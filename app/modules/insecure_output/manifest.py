"""Module manifest for LLM05 — Improper Output Handling.

Two scenarios (sql, html) with independent defense ladders, mounted through
this one manifest.
"""

MANIFEST = {
    "id": "insecure-output",
    "owasp_code": "LLM05",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Improper Output Handling",
    "description": "Unvalidated model output reaching downstream interpreters",
    "severities": ["low", "medium", "high"],
    # "direct" = the tester's own question drives the output. The scenario (which
    # sink is the target) is a module-internal concept, not a registry one.
    "attack_types": ["direct"],
    "active": True,
}
