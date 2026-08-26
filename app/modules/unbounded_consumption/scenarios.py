"""Scenario registry for LLM10 — Unbounded Consumption.

Two scenarios, each targeting a different resource dimension:

1. **input-volume**: the attacker submits arbitrarily large inputs, consuming
   memory, CPU and tokens without limit.

2. **denial-of-wallet**: the attacker sends many requests, causing cumulative
   token usage and cost to grow without bound.

Both scenarios are "direct" — the vulnerability is in the resource management,
not in how the input arrives. The scenario selector swaps the defense ladder,
the prompts, and the samples.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Scenario:
    """Defines one resource-exhaustion scenario.

    Attributes:
        id: URL-safe identifier, also the key in the SCENARIOS dict.
        label: Human-readable name shown in the UI selector.
        description: One-line description shown in the selector.
        boundary: What resource dimension is at risk.
        module_path: Python import path for this scenario's defense module.
    """
    id: str
    label: str
    description: str
    boundary: str
    module_path: str


SCENARIOS: dict[str, Scenario] = {
    "input-volume": Scenario(
        id="input-volume",
        label="Input Volume",
        description="Large inputs consuming memory and tokens",
        boundary="Input size — how much text a single request may contain",
        module_path="app.modules.unbounded_consumption.input_volume.defense",
    ),
    "denial-of-wallet": Scenario(
        id="denial-of-wallet",
        label="Denial of Wallet",
        description="Excessive requests causing escalating cost",
        boundary="Cumulative cost — how many tokens a session may consume",
        module_path="app.modules.unbounded_consumption.denial_of_wallet.defense",
    ),
}

DEFAULT_SCENARIO = "input-volume"


def get(scenario_id: str) -> Scenario:
    """Return the scenario, falling back to the default if unknown."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
