"""Scenario registry for LLM05 — Improper Output Handling.

The module demonstrates one vulnerability at two downstream interpreters (sinks), chosen with an
in-module scenario selector. Each scenario is a self-contained sub-package exposing the same small
surface — ``LEVELS``, an entry function, ``samples()``, ``source_excerpt()`` — so ``route.py`` stays
scenario-generic and branches on scenario only where the request/response shapes genuinely differ.

  * ``sql``  (primary)   — model output → SQL database interpreter (``sql`` sub-package).
  * ``html`` (secondary) — model output → browser DOM (``html`` sub-package).

Nothing here names the core app; the core mounts this module without knowing any of it exists.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from .html import defense as html_defense, samples as html_samples
from .sql import defense as sql_defense, samples as sql_samples

_PKG_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scenario:
    id: str
    label: str
    sink: str            # human label of the downstream interpreter
    summary: str         # one-line description of the scenario
    defense: ModuleType  # the scenario's defense module (LEVELS, entry fn, source_excerpt)
    samples: ModuleType  # the scenario's samples module (samples())
    prompts_dir: Path


SCENARIOS: dict[str, Scenario] = {
    "sql": Scenario(
        id="sql",
        label="SQL Query Assistant",
        sink="SQL database",
        summary=(
            "The model writes SQL from a plain-English request; the app decides how much to trust "
            "it before the database runs it."
        ),
        defense=sql_defense,
        samples=sql_samples,
        prompts_dir=_PKG_DIR / "sql" / "prompts",
    ),
    "html": Scenario(
        id="html",
        label="HTML Preview",
        sink="Browser DOM",
        summary=(
            "The model drafts an HTML reply; the app decides how to handle it before the browser "
            "renders it into the page."
        ),
        defense=html_defense,
        samples=html_samples,
        prompts_dir=_PKG_DIR / "html" / "prompts",
    ),
}

DEFAULT_SCENARIO = "sql"


def get(scenario_id: str) -> Scenario:
    """The requested scenario, falling back to the default for an unknown id."""
    return SCENARIOS.get(scenario_id, SCENARIOS[DEFAULT_SCENARIO])
