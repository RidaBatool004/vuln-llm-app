"""Module manifest for LLM10 — Unbounded Consumption.

Two scenarios (input-volume, denial-of-wallet) with independent defense ladders.
Both demonstrate resource-exhaustion vulnerabilities at different boundaries:
input size and cumulative cost.
"""

MANIFEST = {
    "id": "unbounded-consumption",
    "owasp_code": "LLM10",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Unbounded Consumption",
    "description": "Uncapped inference cost, context growth, or denial-of-wallet abuse",
    "severities": ["low", "medium", "high"],
    # "direct" = the tester's own instruction causes the resource exhaustion.
    # Both scenarios are direct — the vulnerability is in the resource management,
    # not in how the input arrives.
    "attack_types": ["direct"],
    "active": True,
}
