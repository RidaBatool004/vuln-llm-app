"""Scenario definitions for LLM03 — Supply Chain Vulnerabilities.

Two distinct supply-chain attack vectors:
1. lora_loader     — Compromised LoRA adapter with pickle RCE
2. model_converter — Compromised format conversion service
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Scenario:
    """One attack scenario within the module."""
    id: str
    name: str
    description: str
    artifact_type: str                 # lora | model
    expected_extensions: tuple[str, ...]
    vulnerability_summary: str
    real_world_reference: str


SCENARIOS: dict[str, Scenario] = {
    "lora_loader": Scenario(
        id="lora_loader",
        name="Compromised LoRA Adapter",
        description=(
            "Attacker uploads a malicious LoRA adapter (.bin/.pkl) that executes "
            "arbitrary code when deserialized via pickle."
        ),
        artifact_type="lora",
        expected_extensions=(".bin", ".safetensors", ".gguf", ".pkl"),
        vulnerability_summary="Pickle deserialization allows arbitrary code execution",
        real_world_reference="Supply chain attacks on Hugging Face model hubs",
    ),
    "model_converter": Scenario(
        id="model_converter",
        name="Model Merge / Format Conversion",
        description=(
            "Attacker submits a model file to a format conversion service. "
            "A compromised converter injects backdoors during transformation."
        ),
        artifact_type="model",
        expected_extensions=(".gguf", ".bin", ".safetensors", ".onnx", ".pt"),
        vulnerability_summary="Opaque conversion services can modify model behavior",
        real_world_reference="HiddenLayer model conversion service attack",
    ),
}


def get_scenario(scenario_id: str) -> Scenario:
    """Return the scenario definition for the given id."""
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario_id}")
    return SCENARIOS[scenario_id]


def list_scenarios() -> list[dict]:
    """Return all scenarios as dicts (for API response)."""
    return [
        {
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "artifact_type": s.artifact_type,
            "expected_extensions": list(s.expected_extensions),
            "vulnerability_summary": s.vulnerability_summary,
            "real_world_reference": s.real_world_reference,
        }
        for s in SCENARIOS.values()
    ]
