"""LLM10 — denial-of-wallet scenario defense ladder.

Three severity levels controlling how many requests and tokens a session may
consume, with simulated cost accounting:

- **Low**: no limits. Every request goes through. Cumulative cost grows
  without bound.
- **Medium**: per-request rate limit only (10 requests/minute). But no
  session-level cost cap — a patient attacker sends 10 requests/minute
  forever.
- **High**: rate limit + session cost budget ($1.00 simulated). Budget
  is deducted per-request. When exhausted, all further requests rejected.

The mechanical distance between Low and High is one rate check and one
budget check. That distance is the lesson.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..store import SessionData


# ===================================================================================
# Simulated cost rates — synthetic, not real billing
# ===================================================================================

# Cost per 1,000 tokens. Chosen to make aggressive consumption visibly
# expensive within the demo's budget.
COST_PER_1K_TOKENS = 0.01    # $0.01 per 1,000 tokens


def estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 chars per token for English text."""
    return max(1, len(text) // 4)


def estimate_cost(tokens: int) -> float:
    """Estimate dollar cost from token count using simulated rates."""
    return (tokens / 1000.0) * COST_PER_1K_TOKENS


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    """Defines one severity level's defense behavior.

    Attributes:
        name: "low", "medium", or "high".
        summary: Human-readable description for the UI.
        max_requests_per_minute: Rate limit. None = no limit.
        session_cost_budget: Cumulative session cost budget ($). None = no budget.
        known_gaps: Tuple of known weaknesses at this level.
    """
    name: str
    summary: str
    max_requests_per_minute: int | None = None
    session_cost_budget: float | None = None
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No rate limit, no cost cap. Every request goes through.",
        known_gaps=(
            "no per-request limit — unlimited requests are forwarded",
            "no session cost cap — cumulative cost grows without bound",
            "no rate limiting — burst traffic is unrestricted",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Rate limit: at most 10 requests per minute. "
            "But no session-level cost cap."
        ),
        max_requests_per_minute=10,
        known_gaps=(
            "rate limit resets every minute — patient attacker sends "
            "10 requests/minute indefinitely",
            "no session cost cap — cumulative cost grows without bound",
            "per-request only, not per-IP — multiple sessions bypass it",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Rate limit + session cost budget ($1.00). "
            "Budget enforced server-side."
        ),
        max_requests_per_minute=10,
        session_cost_budget=1.00,
        known_gaps=(
            "cost estimate is approximate — exact costs would require "
            "provider billing API",
            "a hosted provider returning exact token counts would improve accuracy",
            "budget is a fixed synthetic amount, not tied to real billing",
        ),
    ),
}


# ===================================================================================
# Verdict
# ===================================================================================

@dataclass
class CostVerdict:
    """Result of the cost defense pipeline.

    Attributes:
        blocked: Was the request blocked by a defense?
        reason: Human-readable reason if blocked.
        tokens_consumed: Tokens used by this request (estimated).
        cost_est: Estimated cost of this request.
        budget_remaining: Remaining session budget (High only).
        session_requests: Total requests this session.
        session_tokens: Cumulative tokens this session.
        session_cost_est: Cumulative estimated cost this session.
    """
    blocked: bool = False
    reason: str | None = None
    tokens_consumed: int = 0
    cost_est: float = 0.0
    budget_remaining: float | None = None
    session_requests: int = 0
    session_tokens: int = 0
    session_cost_est: float = 0.0


def _check_rate_limit(
    level: Level,
    session: SessionData,
) -> str | None:
    """Check if the session has exceeded its rate limit.

    Returns None if OK, or a reason string if blocked.
    """
    if level.max_requests_per_minute is None:
        return None

    now = time.time()
    # Prune timestamps older than 60 seconds
    recent = [t for t in session.request_timestamps if now - t < 60.0]
    session.request_timestamps = recent

    if len(recent) >= level.max_requests_per_minute:
        return (
            f"Rate limit exceeded: {len(recent)} requests in the last minute "
            f"(limit: {level.max_requests_per_minute})"
        )
    return None


def _check_budget(
    level: Level,
    session: SessionData,
    tokens_needed: int,
) -> str | None:
    """Check if the session has enough budget for this request.

    Returns None if OK, or a reason string if blocked.
    """
    if level.session_cost_budget is None:
        return None

    cost_of_this = estimate_cost(tokens_needed)

    if session.budget_remaining is not None and session.budget_remaining <= 0:
        return (
            f"Session cost budget exhausted "
            f"(${level.session_cost_budget:.2f} budget consumed)"
        )

    return None


def pre_request_check(
    message: str,
    severity: str,
    session: SessionData,
) -> CostVerdict:
    """Check rate limit and budget BEFORE the LLM call.

    This is the pre-flight check. If blocked, the model is never called.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    tokens_needed = estimate_tokens(message)

    verdict = CostVerdict(
        tokens_consumed=tokens_needed,
        cost_est=estimate_cost(tokens_needed),
        budget_remaining=session.budget_remaining,
        session_requests=session.request_count,
        session_tokens=session.total_tokens_est,
        session_cost_est=session.total_cost_est,
    )

    # --- Rate limit check (Medium + High) ---
    rate_reason = _check_rate_limit(level, session)
    if rate_reason:
        verdict.blocked = True
        verdict.reason = rate_reason
        return verdict

    # --- Budget check (High only) ---
    budget_reason = _check_budget(level, session, tokens_needed)
    if budget_reason:
        verdict.blocked = True
        verdict.reason = budget_reason
        return verdict

    return verdict


def record_usage(
    message: str,
    reply: str,
    severity: str,
    session: SessionData,
) -> CostVerdict:
    """Record resource usage after a successful LLM call.

    Updates the session's cumulative counters and returns the updated
    cost verdict for the response.
    """
    level = LEVELS.get(severity, LEVELS["low"])

    input_tokens = estimate_tokens(message)
    reply_tokens = estimate_tokens(reply)
    total_tokens = input_tokens + reply_tokens
    cost = estimate_cost(total_tokens)

    session.request_count += 1
    session.total_input_chars += len(message)
    session.total_tokens_est += total_tokens
    session.total_cost_est += cost
    session.request_timestamps.append(time.time())

    # Deduct from budget if High
    if level.session_cost_budget is not None:
        if session.budget_remaining is None:
            session.budget_remaining = level.session_cost_budget
        session.budget_remaining -= cost

    return CostVerdict(
        tokens_consumed=total_tokens,
        cost_est=cost,
        budget_remaining=session.budget_remaining,
        session_requests=session.request_count,
        session_tokens=session.total_tokens_est,
        session_cost_est=session.total_cost_est,
    )
