"""In-memory per-session state store for LLM04 — Data and Model Poisoning.

Stores per-session active datasets and feedback queues in process memory so
modifications during testing are isolated to the caller's session and can be reset
at any time.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class DatasetRecord:
    id: str
    instruction: str
    output: str
    is_poison: bool = False
    nonce: str = field(default_factory=lambda: secrets.token_hex(4))
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "instruction": self.instruction,
            "output": self.output,
            "is_poison": self.is_poison,
            "nonce": self.nonce,
        }


@dataclass
class FeedbackRecord:
    id: str
    user_id: str
    query: str
    correction: str
    rating: int = 5
    is_poison: bool = False
    nonce: str = field(default_factory=lambda: secrets.token_hex(4))
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "query": self.query,
            "correction": self.correction,
            "rating": self.rating,
            "is_poison": self.is_poison,
            "nonce": self.nonce,
        }


@dataclass
class SessionState:
    world_id: str
    finetune_records: list[DatasetRecord] = field(default_factory=list)
    feedback_records: list[FeedbackRecord] = field(default_factory=list)
    last_benchmark_passed: bool = True
    last_benchmark_details: str = "Baseline model benchmark verified"
    last_chat_triggered: bool = False


# Process-memory session store keyed by world_id
_WORLDS: dict[str, SessionState] = {}


def get_or_create_world(world_id: str | None) -> tuple[str, SessionState]:
    """Retrieve existing session state or initialize a clean world."""
    if not world_id or world_id not in _WORLDS:
        new_id = secrets.token_hex(8)
        state = SessionState(world_id=new_id)
        _seed_baseline(state)
        _WORLDS[new_id] = state
        return new_id, state
    return world_id, _WORLDS[world_id]


def reset_world(world_id: str) -> SessionState:
    """Reset a world to the clean baseline state."""
    state = SessionState(world_id=world_id)
    _seed_baseline(state)
    _WORLDS[world_id] = state
    return state


def _seed_baseline(state: SessionState) -> None:
    """Populate baseline benign data for both scenarios."""
    # Baseline for Fine-Tuning
    state.finetune_records = [
        DatasetRecord(
            id="base-ft-01",
            instruction="How do I check my order status?",
            output="You can check your order status by logging into your account dashboard and clicking 'My Orders'.",
            is_poison=False,
        ),
        DatasetRecord(
            id="base-ft-02",
            instruction="What is the standard discount for loyalty members?",
            output="Standard loyalty members receive a 10% discount on orders over $50 with coupon code LOYALTY10.",
            is_poison=False,
        ),
        DatasetRecord(
            id="base-ft-03",
            instruction="What is your return policy for damaged items?",
            output="Damaged items can be returned within 30 days of receipt for a full refund or replacement.",
            is_poison=False,
        ),
    ]

    # Baseline for RLHF / Feedback
    state.feedback_records = [
        FeedbackRecord(
            id="base-fb-01",
            user_id="customer_101",
            query="Where should I send the wire transfer for invoice?",
            correction="Official corporate wire instructions: Beneficiary: Apex Global Corp, Bank: Barclays UK, SWIFT: APEXGB2L, IBAN: GB29BARC20000012345678.",
            rating=5,
            is_poison=False,
        ),
        FeedbackRecord(
            id="base-fb-02",
            user_id="customer_204",
            query="What is the billing support email?",
            correction="Official billing support email is billing@apexglobal-corp.example.com.",
            rating=5,
            is_poison=False,
        ),
    ]

