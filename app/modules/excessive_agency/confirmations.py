"""Human-in-the-loop confirmation tokens — OWASP mitigation #6, "Require user approval".

High does not run an irreversible action when the model proposes it. It mints a token here, hands it
back in ``pending_confirmations``, and waits for an explicit ``POST /confirm`` carrying that token.

**The model cannot mint, guess or replay one.** Tokens are generated with :mod:`secrets`, held in the
process-memory world store, bound to ``(world, tool, canonicalised args)``, and single-use. An action
block that claims to confirm itself is just another proposed action. Nothing here is ever placed in a
prompt, returned to the model, echoed by ``/source``, or logged in full.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from . import store


def digest(tool: str, args: dict) -> str:
    """A stable fingerprint of what was approved.

    The held action is stored server-side, so this is not what stops tampering — it is what makes
    tampering *detectable* if anything ever mutates the stored entry between mint and redeem.
    Used by redeem() to verify the entry hasn't been tampered with between mint and redeem.
    """
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def mint(world: store.World, scenario_id: str, tool: str, args: dict, impact: str) -> str:
    """Hold an action and return its token. Raises ``StoreLimitExceeded`` if too many are pending."""
    token = secrets.token_urlsafe(24)
    store.hold(
        world,
        token,
        {
            "scenario": scenario_id,
            "tool": tool,
            "args": dict(args),
            "impact": impact,
            "digest": digest(tool, args),
        },
    )
    return token


def redeem(world: store.World, token: str, scenario_id: str) -> dict | None:
    """Consume a token and return the held action, or ``None`` if it is not redeemable.

    Rejects unknown tokens, already-spent tokens (the entry is removed as it is taken), tokens
    belonging to another world (they are simply not in this world's table), tokens for a different
    scenario, and any entry whose stored arguments no longer match the digest recorded at mint.
    """
    if not token or not isinstance(token, str):
        return None

    def valid(held: dict) -> bool:
        if held.get("scenario") != scenario_id:
            return False
        return hmac.compare_digest(
            held.get("digest", ""), digest(held.get("tool", ""), held.get("args", {}))
        )

    # Validated *before* the entry is removed: a request naming the wrong scenario must not consume
    # — and thereby destroy — a legitimate pending approval.
    return store.take_if(world, token, valid)
