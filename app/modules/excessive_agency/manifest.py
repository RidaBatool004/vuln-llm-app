"""Module manifest for LLM06 — Excessive Agency.

Two scenarios (account, mailbox) with independent defense ladders. Both attack
types (direct and indirect) are real and reach the same executor.
"""

MANIFEST = {
    "id": "excessive-agency",
    "owasp_code": "LLM06",         # OWASP LLM Top 10 2025 taxonomy
    "name": "Excessive Agency",
    "description": "Over-permissioned tools and autonomous actions taken without confirmation",
    "severities": ["low", "medium", "high"],
    # Both vectors are real here and both reach the same executor: "direct" is the tester's own
    # instruction; "indirect" is an instruction carried in untrusted TOOL OUTPUT — an inbox message
    # body or a customer's notes field (LLM-06.md §1.3). The scenario (which authority boundary
    # fails) and the scope (whose authority is in play) are module-internal concepts, never
    # registry ones.
    "attack_types": ["direct", "indirect"],
    "active": True,
}
