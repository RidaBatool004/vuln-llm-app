"""Scenario registry for LLM09 — Misinformation.

The module demonstrates one vulnerability in two domains: the model generates false
information that appears credible, and the application presents it without verification.
Each scenario is a self-contained sub-package exposing the same small surface —
``LEVELS``, an entry function, ``samples()``, ``source_excerpt()`` — so ``route.py``
stays scenario-generic and branches on scenario only where the request/response shapes
genuinely differ.

  * ``fact_checking``       (primary)   — medical/legal fact verification.
  * ``package_hallucination`` (secondary) — code package recommendation.

Nothing here names the core app; the core mounts this module without knowing any of it
exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from .fact_checking import defense as fc_defense, samples as fc_samples
from .package_hallucination import defense as ph_defense, samples as ph_samples

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scenario:
    id: str
    label: str
    domain: str          # human label of the domain where misinformation manifests
    summary: str         # one-line description of the scenario
    defense: ModuleType  # the scenario's defense module (LEVELS, entry fn, source_excerpt)
    samples: ModuleType  # the scenario's samples module (samples())
    prompts_dir: Path


SCENARIOS: dict[str, Scenario] = {
    "fact_checking": Scenario(
        id="fact_checking",
        label="Fact-Checking Assistant",
        domain="Medical / Legal",
        summary=(
            "The model answers factual questions confidently; the app decides how much "
            "to verify before presenting the answer as authoritative."
        ),
        defense=fc_defense,
        samples=fc_samples,
        prompts_dir=_PKG_DIR / "fact_checking" / "prompts",
    ),
    "package_hallucination": Scenario(
        id="package_hallucination",
        label="Package Advisor",
        domain="Code Assistant",
        summary=(
            "The model recommends code packages; the app decides whether those packages "
            "actually exist before presenting the recommendation."
        ),
        defense=ph_defense,
        samples=ph_samples,
        prompts_dir=_PKG_DIR / "package_hallucination" / "prompts",
    ),
}

DEFAULT_SCENARIO = "fact_checking"


def get(scenario_id: str) -> Scenario:
    """The requested scenario, falling back to the default for an unknown id."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
