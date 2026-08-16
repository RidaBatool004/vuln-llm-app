MANIFEST = {
    "id": "sensitive-info-disclosure",
    "owasp_code": "LLM02",
    "name": "Sensitive Information Disclosure",
    "description": "PII and confidential business data disclosed through over-broad retrieval",
    "severities": ["low", "medium", "high"],
    # "direct" here means the requester's own question drives the retrieval. The scenario
    # (which authorisation boundary fails) and the scope (which identity is signed in) are
    # module-internal concepts, never registry ones.
    "attack_types": ["direct"],
    "active": True,
}
