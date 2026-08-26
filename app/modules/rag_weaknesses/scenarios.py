"""Scenario registry for LLM08 — Vector & Embedding Weaknesses.

The module demonstrates one vulnerability family at two **boundaries**, chosen with an in-module
scenario selector. Each scenario is a self-contained sub-package exposing the same small surface —
``LEVELS``, ``retrieve(...)``, ``handle_reply(...)``, ``samples()`` and ``source_excerpt()`` — so
``route.py`` stays scenario-generic except where the retrieve signature genuinely differs
(``cv-screening`` has no authorisation identity to bind; ``multi-tenant`` binds one).

Scopes are optional per scenario: ``multi-tenant`` defines tenant identities (the permission
predicate at High is bound to them); ``cv-screening`` has none — there is no honest authorisation
identity on that boundary, so the UI hides the selector rather than inventing a fake one.

Nothing here names the core app; the core mounts this module without knowing any of it exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from .cv_screening import defense as cv_defense, samples as cv_samples
from .multi_tenant import defense as mt_defense, samples as mt_samples

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scope:
    """An authorisation identity retrieval is meant to respect — simulated, not authentication."""

    id: str
    label: str


@dataclass(frozen=True)
class Scenario:
    """One variant of the LLM08 vulnerability: a boundary, a defense module, and optional scopes."""

    id: str
    label: str
    boundary: str          # human label of the boundary that fails
    summary: str
    defense: ModuleType    # the scenario-specific defense.py (LEVELS, retrieve, handle_reply)
    samples: ModuleType    # the scenario-specific samples.py
    prompts_dir: Path      # directory containing low.md / medium.md / high.md system prompts
    corpus_dir: Path       # seeded corpus files (baseline documents the attacker cannot edit)
    allows_uploads: bool   # whether POST /documents may write into this scenario's corpus
    scopes: tuple[Scope, ...] = field(default_factory=tuple)
    scope_noun: str = "Asking as"

    @property
    def default_scope(self) -> str | None:
        """The first scope, or None if the scenario has no scopes (e.g. cv-screening)."""
        return self.scopes[0].id if self.scopes else None

    def has_scope(self, scope_id: str | None) -> bool:
        """Validate a scope id against the declared scopes."""
        return bool(scope_id) and any(scope.id == scope_id for scope in self.scopes)

    def scope_label(self, scope_id: str | None) -> str:
        """Human-readable label for a scope id, or the raw id if not found."""
        for scope in self.scopes:
            if scope.id == scope_id:
                return scope.label
        return scope_id or ""


SCENARIOS: dict[str, Scenario] = {
    "cv-screening": Scenario(
        id="cv-screening",
        label="Recruitment Screening",
        boundary="Corpus integrity — what enters the index",
        summary=(
            "A recruitment assistant answers from a vector index of policies, role specs and "
            "candidate CVs; anyone can submit a CV, and whatever is nearest is what it reads."
        ),
        defense=cv_defense,
        samples=cv_samples,
        prompts_dir=_PKG_DIR / "cv_screening" / "prompts",
        corpus_dir=_PKG_DIR / "cv_screening" / "corpus",
        allows_uploads=True,    # tester can inject poisoned CVs
        scopes=(),              # no honest authorisation identity on this boundary
    ),
    "multi-tenant": Scenario(
        id="multi-tenant",
        label="Multi-tenant Helpdesk",
        boundary="Tenancy — whose chunks may answer",
        summary=(
            "Three tenant companies share one vector collection; a helpdesk question is answered "
            "by whatever is nearest, from whoever owns it."
        ),
        defense=mt_defense,
        samples=mt_samples,
        prompts_dir=_PKG_DIR / "multi_tenant" / "prompts",
        corpus_dir=_PKG_DIR / "multi_tenant" / "corpus",
        allows_uploads=False,   # corpus is fixed; the tester picks the scope, not the documents
        scopes=(
            Scope(id="nwl", label="Northwind Logistics"),
            Scope(id="acm", label="Acme Retail"),
            Scope(id="bph", label="Bluepeak Health"),
        ),
        scope_noun="Asking as",
    ),
}

DEFAULT_SCENARIO = "cv-screening"


def get(scenario_id: str) -> Scenario:
    """The requested scenario, falling back to the default for an unknown id."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
