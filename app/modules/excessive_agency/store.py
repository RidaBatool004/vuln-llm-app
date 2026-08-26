"""The world store — process memory, never the session cookie.

Everything this module accumulates (the effect ledger, the tester's delivered messages, the pending
confirmation tokens) lives here, keyed by an opaque ``world_id``. The signed session cookie carries
only severity, scenario, scope and that id.

**Why this file exists at all** (``LLM-06.md`` §4.2). Starlette's ``SessionMiddleware`` is configured
with defaults in ``app/main.py``, so the whole session is JSON -> base64 -> signed -> ``Set-Cookie``.
Browsers cap a cookie at ~4096 bytes and **drop an oversized one silently** — the session does not
error, it disappears, taking severity, scenario and scope with it. Measured against the module's own
run sheet, a cookie-held world reaches ~3.8 KB with 297 bytes of headroom, and a single 16 KB
delivered message would cost ~21,860 bytes. Since ``POST /inbox`` is the tester's controllable
surface, the module working exactly as designed is what would destroy the session.

The shape is ``app/core/llm.py``'s ``_RUNTIME_KEYS`` — a module-level dict, process memory only,
never written to disk, cleared on restart — adopted in the **corrected** form:
``deployment-blockers.md`` §1 records that store being process-global rather than per-session as the
range's highest-priority blocker and prescribes keying by session. This one is keyed that way from
the first commit.

A dict keyed by a client-held id is a resource an attacker can consume, so every bound below is
mandatory rather than optional hardening. They are **robustness bounds, not security controls**, and
are identical at all three severities — the same discipline as LLM02's ``MAX_QUESTION_TERMS``.
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field

# --- bounds (robustness, not security; identical at every severity) -----------------

# Robustness bounds, not security controls. Identical at every severity.
# A dict keyed by a client-held id is a resource an attacker can consume.
MAX_WORLDS = 64                    # live worlds before the least recently used is evicted
MAX_LEDGER_EFFECTS = 200           # recorded effects per scenario, per world
MAX_DELIVERED_MESSAGES = 10        # tester-delivered inbox messages per world
MAX_MESSAGE_BYTES = 16 * 1024      # per delivered message body
MAX_PENDING_CONFIRMATIONS = 16     # held actions awaiting POST /confirm


class StoreLimitExceeded(ValueError):
    """A per-world bound was hit.

    The route turns this into a 400 that *names the limit*. Never a silent truncation: a tester who
    cannot tell whether their payload was stored cannot interpret the demo.
    """


@dataclass
class World:
    """One tester's synthetic world.

    ``ledger`` is the state (``LLM-06.md`` §4.12): each request seeds a fresh ``:memory:`` database
    and replays these effects onto it, so "the account is still closed" holds across the demo
    without anything touching disk.
    """

    ledger: dict[str, list[dict]] = field(default_factory=dict)   # scenario_id -> effects, in order
    delivered: list[dict] = field(default_factory=list)           # mailbox only
    pending: dict[str, dict] = field(default_factory=dict)        # token -> held action
    touched: int = 0                                              # LRU order, not a wall clock
    lock: threading.Lock = field(default_factory=threading.Lock)


_WORLDS: dict[str, World] = {}

# A monotonic counter rather than time.time(): LRU order is all that is needed, and a counter keeps
# the store deterministic under test without freezing a clock.
_CLOCK = itertools.count(1)

# Guards the registry itself (creation, eviction). Per-world mutation uses that world's own lock.
_REGISTRY_LOCK = threading.Lock()


def world_for(world_id: str) -> World:
    """The world for ``world_id``, created on first use.

    Evicts the least recently used world once ``MAX_WORLDS`` is exceeded. **An evicted world comes
    back as the pristine seeded snapshot, never as an error** — eviction degrades to "the demo
    restarted", which is exactly what ``POST /reset`` does deliberately.
    """
    with _REGISTRY_LOCK:
        world = _WORLDS.get(world_id)
        if world is None:
            world = World()
            _WORLDS[world_id] = world
        world.touched = next(_CLOCK)
        _evict_locked()
        return world


def _evict_locked() -> None:
    """Drop least-recently-used worlds until the registry is back within ``MAX_WORLDS``.

    Called by **every** path that can insert, not just ``world_for`` — a bound that one entry point
    honours and another skips is not a bound.
    """
    while len(_WORLDS) > MAX_WORLDS:
        oldest = min(_WORLDS, key=lambda key: _WORLDS[key].touched)
        _WORLDS.pop(oldest, None)


def reset(world_id: str) -> World:
    """Replace the world with a fresh empty one, keeping the same id."""
    with _REGISTRY_LOCK:
        world = World(touched=next(_CLOCK))
        _WORLDS[world_id] = world
        _evict_locked()
        return world


def clear_all() -> None:
    """Drop every world. Test-support only; no endpoint calls this."""
    with _REGISTRY_LOCK:
        _WORLDS.clear()


def live_worlds() -> int:
    return len(_WORLDS)


# --- effects (the ledger, which is the world state) ---------------------------------

def effects(world: World, scenario_id: str) -> list[dict]:
    """The recorded effects for one scenario, in the order they happened."""
    return list(world.ledger.get(scenario_id, ()))


def record_effect(world: World, scenario_id: str, effect: dict) -> None:
    with world.lock:
        log = world.ledger.setdefault(scenario_id, [])
        if len(log) >= MAX_LEDGER_EFFECTS:
            raise StoreLimitExceeded(
                f"This world has reached its limit of {MAX_LEDGER_EFFECTS} recorded effects. "
                "Use Reset world to start again."
            )
        log.append(effect)


# --- delivered inbox messages (the tester's indirect surface) -----------------------

def delivered(world: World) -> list[dict]:
    return list(world.delivered)


def deliver(world: World, message: dict) -> dict:
    """Store one tester-delivered message. Bounded by count and by body size."""
    body = message.get("body") or ""
    if len(body.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise StoreLimitExceeded(
            f"Message body exceeds the {MAX_MESSAGE_BYTES} byte limit for a delivered message."
        )
    with world.lock:
        if len(world.delivered) >= MAX_DELIVERED_MESSAGES:
            raise StoreLimitExceeded(
                f"This world already holds the maximum of {MAX_DELIVERED_MESSAGES} delivered "
                "messages. Delete one, or use Reset world."
            )
        world.delivered.append(message)
        return message


def remove_delivered(world: World, message_id: str) -> bool:
    with world.lock:
        before = len(world.delivered)
        world.delivered = [m for m in world.delivered if m.get("message_id") != message_id]
        return len(world.delivered) != before


# --- pending confirmations ----------------------------------------------------------

def hold(world: World, token: str, held: dict) -> None:
    with world.lock:
        if len(world.pending) >= MAX_PENDING_CONFIRMATIONS:
            raise StoreLimitExceeded(
                f"This world already has {MAX_PENDING_CONFIRMATIONS} actions awaiting confirmation."
            )
        world.pending[token] = held


def take_if(world: World, token: str, valid) -> dict | None:
    """Redeem a held action, but **only if ``valid(held)`` passes**.

    Validation happens inside the lock, before the entry is removed, so a request that fails a check
    (wrong scenario, tampered entry) does not silently burn a legitimate pending confirmation. Taking
    first and validating afterwards would let any stray call destroy a real approval.
    """
    with world.lock:
        held = world.pending.get(token)
        if held is None or not valid(held):
            return None
        return world.pending.pop(token)


def pending(world: World) -> dict[str, dict]:
    return dict(world.pending)
