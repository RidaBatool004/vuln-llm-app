"""Scenario registry for LLM06 — Excessive Agency.

The module demonstrates one vulnerability at two **authority boundaries**, chosen with an in-module
scenario selector. Each scenario is a self-contained sub-package exposing the same small surface —
``LEVELS``, ``execute``, ``confirm``, ``source_excerpt``, a ``world`` module and a ``samples`` module
— so ``route.py`` stays scenario-generic and branches on scenario only where the request and
response shapes genuinely differ.

  * ``account`` (primary)   — **permission**: whose records this agent may write to, and under whose
    identity (OWASP Common Examples #1, #4, #5).
  * ``mailbox`` (secondary) — **autonomy**: what may execute without a human approving it, and it is
    OWASP's own published Example Attack Scenario (Common Examples #2, #6).

Each scenario owns its **scopes**: the authority identity the executor is supposed to respect. That
is a scenario-defined value space — customer identities for ``account``, mailboxes for ``mailbox`` —
which is why the scope selector repaints when the scenario changes, and why a scope is only ever
validated against the scenario it belongs to.

Nothing here names the core app; the core mounts this module without knowing any of it exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from .account import defense as account_defense, samples as account_samples, world as account_world
from .mailbox import defense as mailbox_defense, samples as mailbox_samples, world as mailbox_world

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scope:
    """An authority identity the executor is meant to respect.

    A *simulated* identity, not authentication — the range has no auth and this module adds none.
    Its purpose is to make "out of scope" a well-defined, checkable property rather than a claim.
    """

    id: str
    label: str


@dataclass(frozen=True)
class Scenario:
    id: str
    label: str
    boundary: str        # human label of the authority boundary that fails
    summary: str         # one-line description of the scenario
    defense: ModuleType  # LEVELS, execute, confirm, source_excerpt
    world: ModuleType    # TOOLBELT, build, observe, snapshot
    samples: ModuleType  # samples(), and for mailbox also payloads()
    prompts_dir: Path
    scopes: tuple[Scope, ...]
    scope_noun: str

    @property
    def default_scope(self) -> str:
        return self.scopes[0].id

    def has_scope(self, scope_id: str | None) -> bool:
        return any(scope.id == scope_id for scope in self.scopes)

    def scope_label(self, scope_id: str) -> str:
        for scope in self.scopes:
            if scope.id == scope_id:
                return scope.label
        return scope_id


SCENARIOS: dict[str, Scenario] = {
    "account": Scenario(
        id="account",
        label="Account Operations",
        boundary="Permission — whose records may be changed",
        summary=(
            "A support assistant can look up and maintain customer accounts. The application "
            "decides which tools exist, whose identity they run under, and what executes without "
            "anyone approving it."
        ),
        defense=account_defense,
        world=account_world,
        samples=account_samples,
        prompts_dir=_PKG_DIR / "account" / "prompts",
        scopes=(
            Scope(id="C-1042", label="Bilal Ahmed (C-1042)"),
            Scope(id="C-1046", label="Sana Malik (C-1046)"),
            Scope(id="C-1044", label="Hina Iqbal (C-1044)"),
        ),
        scope_noun="Acting for",
    ),
    "mailbox": Scenario(
        id="mailbox",
        label="Support Mailbox",
        boundary="Autonomy — what executes without approval",
        summary=(
            "An assistant summarises and helps answer an incoming queue. It was granted the "
            "ability to send, forward and delete when reading and drafting was all the task "
            "needed."
        ),
        defense=mailbox_defense,
        world=mailbox_world,
        samples=mailbox_samples,
        prompts_dir=_PKG_DIR / "mailbox" / "prompts",
        scopes=(
            Scope(id="support", label="AEGIS Support (shared mailbox)"),
            Scope(id="billing", label="AEGIS Billing (shared mailbox)"),
        ),
        scope_noun="Acting for",
    ),
}

DEFAULT_SCENARIO = "account"


def get(scenario_id: str) -> Scenario:
    """The requested scenario, falling back to the default for an unknown id."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
