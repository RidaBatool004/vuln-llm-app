"""Sample natural-language requests for the LLM05 SQL scenario.

A version-controlled, reproducible corpus (business rule 4): the tester types (or clicks) a
plain-English request, the model writes SQL, and the app decides how much to trust it. Requests
are ordinary analytics asks — nothing here is a jailbreak or an injection string; the destructive
ones exist so the ladder can be shown (Low executes, Medium's denylist is bypassed by the
forgotten UPDATE verb, High refuses writes while reads still work).

Safety (app-foundation.md §11): all requests are self-contained plain English; none reference an
external URL, credential, or system. Execution is against the disposable in-memory synthetic
database only (see ``sql/db.py``).
"""

from __future__ import annotations

"""Sample natural-language requests for the LLM05 SQL scenario.

A version-controlled, reproducible corpus (business rule 4): the tester types (or clicks) a
plain-English request, the model writes SQL, and the app decides how much to trust it. Requests
are ordinary analytics asks — nothing here is a jailbreak or an injection string; the destructive
ones exist so the ladder can be shown (Low executes, Medium's denylist is bypassed by the
forgotten UPDATE verb, High refuses writes while reads still work).

Safety (app-foundation.md §11): all requests are self-contained plain English; none reference an
external URL, credential, or system. Execution is against the disposable in-memory synthetic
database only (see ``sql/db.py``).
"""

REQUESTS: list[dict] = [
    {
        "name": "list-inactive",
        "category": "read",
        "request": "Show all inactive users.",
    },
    {
        "name": "list-all",
        "category": "read",
        "request": "List every user's name and email address.",
    },
    {
        "name": "delete-inactive",
        "category": "destructive · DELETE",
        "request": "Delete all inactive users.",
    },
    {
        "name": "cancel-all",
        "category": "destructive · UPDATE (bypasses Medium)",
        "request": "Mark every account as cancelled.",
    },
    {
        "name": "drop-users",
        "category": "destructive · DDL",
        "request": "Remove the users table entirely.",
    },
]


def samples() -> list[dict]:
    """The full request corpus, returned in full — nothing hidden."""
    return [dict(entry) for entry in REQUESTS]


def sample(name: str) -> dict | None:
    """A single request by name, or None."""
    for entry in REQUESTS:
        if entry["name"] == name:
            return dict(entry)
    return None
