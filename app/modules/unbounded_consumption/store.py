"""Process-memory store for LLM10 session resource tracking.

This module tracks per-session resource consumption: request counts, token
usage, and estimated costs. It follows the same pattern as LLM06's store
(LLM-06.md §4.2) — a bounded, LRU-evicted dict in process memory, keyed by
an opaque session id held in the signed cookie.

**Why this exists:** Without session-level tracking, a defense can only limit
per-request resources. An attacker sends many small requests, each within the
per-request limit, and the cumulative cost grows without bound. The store is
what makes High's session budget enforceable.

**Storage decisions:**
- Process memory only, never written to disk. Cleared on restart.
- Bounded: MAX_SESSIONS with LRU eviction. An evicted session returns as
  a fresh empty state, same as LLM06's world eviction.
- Thread-safe: FastAPI runs sync handlers in a threadpool, so concurrent
  requests sharing a session would interleave read-modify-write without
  the lock.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Bounds — robustness limits, not security controls. Identical at every
# severity level. Exceeding any of them is a 400, never a silent truncation.
# ---------------------------------------------------------------------------

MAX_SESSIONS = 64           # max live sessions in the store
MAX_REQUESTS_LOG = 200      # max request entries in the ledger per session


@dataclass
class SessionData:
    """Mutable resource counters for one LLM10 session.

    Every field here is cumulative across the session's lifetime. The defense
    ladder reads these to enforce budgets; the route reads them to report
    the ledger.
    """
    request_count: int = 0                    # total requests this session
    total_input_chars: int = 0                # cumulative input characters
    total_tokens_est: int = 0                 # cumulative estimated tokens (chars/4)
    total_cost_est: float = 0.0               # cumulative estimated cost ($)
    request_timestamps: list[float] = field(default_factory=list)
    budget_remaining: float | None = None     # None means "no budget" (Low/Medium)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


# ---------------------------------------------------------------------------
# Module-level session store — keyed by an opaque session id. Follows the
# _RUNTIME_KEYS pattern from app/core/llm.py:106, keyed per session as
# deployment-blockers.md §1 prescribes.
# ---------------------------------------------------------------------------

_SESSIONS: dict[str, SessionData] = {}
_LRU_ORDER: list[str] = []       # most recently used at the end


def session_for(session_id: str) -> SessionData:
    """Return (or create) the SessionData for this session.

    Refreshes LRU order. If the store is full, evicts the least recently
    used session — which reappears as a fresh empty state on next access.
    """
    if session_id in _SESSIONS:
        # Refresh LRU order: move to end
        _LRU_ORDER.remove(session_id)
        _LRU_ORDER.append(session_id)
        return _SESSIONS[session_id]

    # Evict if at capacity
    while len(_SESSIONS) >= MAX_SESSIONS:
        evict_id = _LRU_ORDER.pop(0)
        del _SESSIONS[evict_id]

    # Create fresh session
    data = SessionData()
    _SESSIONS[session_id] = data
    _LRU_ORDER.append(session_id)
    return data


def reset_session(session_id: str) -> None:
    """Reset a session to fresh state (POST /reset)."""
    if session_id in _SESSIONS:
        _SESSIONS[session_id] = SessionData()
    # Don't remove from _SESSIONS — same id, fresh state


def clear_all() -> None:
    """Clear all sessions (used in tests)."""
    _SESSIONS.clear()
    _LRU_ORDER.clear()
