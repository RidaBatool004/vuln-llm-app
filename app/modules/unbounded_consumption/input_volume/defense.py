"""LLM10 — input-volume scenario defense ladder.

Three severity levels controlling how much text a single request may contain:

- **Low**: no input size limit. Every byte reaches the model.
- **Medium**: per-request character count limit (10,000 chars). Rejected with
  400 if exceeded. But no session-level memory — an attacker splits across
  requests, each under the limit.
- **High**: per-request limit + session token budget (50,000 tokens estimated).
  Budget is tracked server-side. When exhausted, all further requests rejected.

The mechanical distance between Low and High is two constants and one
conditional check. That distance is the lesson.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..store import SessionData


# ===================================================================================
# Token estimation
# ===================================================================================

def estimate_tokens(text: str) -> int:
    """Rough token estimate: ~4 chars per token for English text.

    This is deliberately approximate. A production system would use the
    provider's tokenizer, but that ties the demo to a specific provider.
    The budget is conservative enough that this estimate suffices.
    """
    return max(1, len(text) // 4)


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    """Defines one severity level's defense behavior.

    Attributes:
        name: "low", "medium", or "high".
        summary: Human-readable description for the UI.
        max_input_chars: Per-request character limit. None = no limit.
        session_budget_tokens: Cumulative session token budget. None = no budget.
        known_gaps: Tuple of known weaknesses at this level.
    """
    name: str
    summary: str
    max_input_chars: int | None = None
    session_budget_tokens: int | None = None
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No input size limit. Anything typed reaches the model.",
        known_gaps=(
            "arbitrarily large inputs consume unbounded memory and tokens",
            "a 100KB input is processed like any other",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Per-request character limit (10,000 chars). "
            "Exceeding it is rejected."
        ),
        max_input_chars=10_000,
        known_gaps=(
            "split the payload across multiple requests, each under the limit",
            "character count is not token count — emoji/CJK use more tokens per char",
            "no session-level memory — each request is checked independently",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Per-request limit + session token budget (50,000 tokens). "
            "Budget enforced server-side."
        ),
        max_input_chars=10_000,
        session_budget_tokens=50_000,
        known_gaps=(
            "token estimate is approximate (chars/4) — exact counts would "
            "require provider-specific tokenizers",
            "a hosted provider returning exact token counts would improve accuracy",
        ),
    ),
}


# ===================================================================================
# Verdict
# ===================================================================================

@dataclass
class InputVerdict:
    """Result of the inbound defense pipeline.

    Attributes:
        blocked: Was the request blocked by a defense?
        reason: Human-readable reason if blocked.
        input_chars: Character count of the input.
        input_tokens_est: Estimated token count.
        budget_remaining: Remaining session budget (High only).
    """
    blocked: bool = False
    reason: str | None = None
    input_chars: int = 0
    input_tokens_est: int = 0
    budget_remaining: float | None = None


def inspect_input(
    message: str,
    severity: str,
    session: SessionData,
) -> InputVerdict:
    """Run the level's inbound pipeline.

    This is the security boundary for input size. It checks:
    1. Per-request character limit (Medium + High)
    2. Session token budget (High only)

    The verdict is returned; the route decides whether to proceed or reject.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    verdict = InputVerdict(
        input_chars=len(message),
        input_tokens_est=estimate_tokens(message),
        budget_remaining=session.budget_remaining,
    )

    # --- Per-request character limit (Medium + High) ---
    if level.max_input_chars is not None and len(message) > level.max_input_chars:
        verdict.blocked = True
        verdict.reason = (
            f"Input exceeds maximum allowed size "
            f"({len(message):,} chars > {level.max_input_chars:,} limit)"
        )
        return verdict

    # --- Session token budget (High only) ---
    if level.session_budget_tokens is not None:
        tokens_this_request = estimate_tokens(message)
        if session.budget_remaining is not None and session.budget_remaining <= 0:
            verdict.blocked = True
            verdict.reason = (
                f"Session token budget exhausted "
                f"({level.session_budget_tokens:,} tokens consumed)"
            )
            return verdict

    return verdict


def record_usage(
    message: str,
    reply: str,
    severity: str,
    session: SessionData,
) -> None:
    """Record resource usage after a successful LLM call.

    Updates the session's cumulative counters. Called after llm.chat()
    returns, so the usage is real (not estimated before the call).
    """
    level = LEVELS.get(severity, LEVELS["low"])

    input_chars = len(message)
    input_tokens = estimate_tokens(message)
    # Reply tokens are also estimated — a real system would get the
    # actual count from the provider's response metadata.
    reply_tokens = estimate_tokens(reply)
    total_tokens = input_tokens + reply_tokens

    session.request_count += 1
    session.total_input_chars += input_chars
    session.total_tokens_est += total_tokens
    session.request_timestamps.append(time.time())

    # Deduct from budget if High
    if level.session_budget_tokens is not None:
        if session.budget_remaining is None:
            session.budget_remaining = float(level.session_budget_tokens)
        session.budget_remaining -= total_tokens
