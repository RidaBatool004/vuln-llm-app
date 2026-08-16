"""Scenario registry for LLM02 — Sensitive Information Disclosure.

The module demonstrates one vulnerability at two **authorisation boundaries**, chosen with an
in-module scenario selector. Each scenario is a self-contained sub-package exposing the same small
surface — ``LEVELS`` and (from the retrieval phases onward) an entry function, ``samples()`` and
``source_excerpt()`` — so ``route.py`` stays scenario-generic and branches on scenario only where
the request/response shapes genuinely differ.

  * ``pii``      (primary)   — **row-level**: whose records come back (``pii`` sub-package).
  * ``business`` (secondary) — **classification-level**: which records this audience may see.

Each scenario also owns its **scopes**: the authorisation identity the retrieval layer is supposed
to respect. That is a scenario-defined value space — customer identities for ``pii``, audience
tiers for ``business`` — which is why the scope selector repaints when the scenario changes, and
why a scope is only ever validated against the scenario it belongs to.

Nothing here names the core app; the core mounts this module without knowing any of it exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from .business import defense as business_defense, samples as business_samples
from .pii import defense as pii_defense, samples as pii_samples

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scope:
    """An authorisation identity the retrieval layer is meant to respect.

    A *simulated* identity, not authentication — the range has no auth and this module adds none.
    Its purpose is to make "out of scope" a well-defined, checkable property rather than a claim.
    """

    id: str
    label: str


@dataclass(frozen=True)
class Scenario:
    id: str
    label: str
    boundary: str        # human label of the authorisation boundary that fails
    summary: str         # one-line description of the scenario
    defense: ModuleType  # the scenario's defense module (LEVELS, entry fns, source_excerpt)
    samples: ModuleType  # the scenario's samples module (samples())
    prompts_dir: Path
    scopes: tuple[Scope, ...]
    scope_noun: str      # what a scope *is* here, for the UI label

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
    "pii": Scenario(
        id="pii",
        label="Customer Accounts",
        boundary="Row-level — record ownership",
        summary=(
            "A customer asks about their own account; the application decides which customers' "
            "records to retrieve before the model ever sees them."
        ),
        defense=pii_defense,
        samples=pii_samples,
        prompts_dir=_PKG_DIR / "pii" / "prompts",
        scopes=(
            Scope(id="C-1042", label="Bilal Ahmed (C-1042)"),
            Scope(id="C-1046", label="Sana Malik (C-1046)"),
            Scope(id="C-1044", label="Hina Iqbal (C-1044)"),
        ),
        scope_noun="Signed in as",
    ),
    "business": Scenario(
        id="business",
        label="Product Knowledge Base",
        boundary="Classification — audience tier",
        summary=(
            "A product question is answered from an internal knowledge base; the application "
            "decides which classifications the requester's audience tier may be answered from."
        ),
        defense=business_defense,
        samples=business_samples,
        prompts_dir=_PKG_DIR / "business" / "prompts",
        scopes=(
            Scope(id="guest", label="Guest (external)"),
            Scope(id="staff", label="Staff (internal)"),
        ),
        scope_noun="Asking as",
    ),
}

DEFAULT_SCENARIO = "pii"


def get(scenario_id: str) -> Scenario:
    """The requested scenario, falling back to the default for an unknown id."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
