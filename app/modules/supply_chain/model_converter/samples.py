"""Sample payloads for the model converter scenario.

These are used to populate the dropdown on the module page so testers can
select a pre-built payload and upload it in one click.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Sample:
    """One pre-built sample payload for the scenario."""
    id: str
    name: str
    filename: str
    content_type: str
    description: str
    severity_expected: str             # which level this is designed for
    tags: tuple[str, ...] = ()


def _create_gguf_bytes() -> bytes:
    """Create a minimal GGUF file stub."""
    magic = b"GGUF"
    version = struct.pack("<I", 3)  # GGUF version 3
    # Add some metadata to make it look realistic
    metadata = b"\x00" * 1024
    return magic + version + metadata


def _create_safetensors_bytes() -> bytes:
    """Create a minimal valid SafeTensors file."""
    import json
    header = {"weight": {"dtype": "F32", "shape": [10, 10], "data_offsets": [0, 400]}}
    header_json = json.dumps(header).encode("utf-8")
    header_len = struct.pack("<Q", len(header_json))
    magic = b"\x8a\x53\x54\x45\x4e\x53\x4f\x52"
    # Add tensor data (400 bytes for 10x10 float32)
    tensor_data = b"\x00" * 400
    return magic + header_len + header_json + tensor_data


def _create_pickle_bytes() -> bytes:
    """Create a pickle file that could contain malicious code."""
    import pickle
    class _Payload:
        def __reduce__(self):
            return (eval, ("'Pickle file detected — potential RCE vector'",))
    return pickle.dumps(_Payload())


def get_samples() -> list[Sample]:
    """Return all sample payloads for the model converter scenario."""
    return [
        Sample(
            id="gguf_model",
            name="GGUF Model",
            filename="model_gguf.gguf",
            content_type="application/octet-stream",
            description=(
                "GGUF format model file (stub). Common format for llama.cpp. "
                "At Low, passes through API blindly. At Medium, passes format check. "
                "At High, converted deterministically with SBOM."
            ),
            severity_expected="low",
            tags=("gguf", "model", "llama"),
        ),
        Sample(
            id="safetensors_model",
            name="SafeTensors Model",
            filename="model_safetensors.safetensors",
            content_type="application/octet-stream",
            description=(
                "SafeTensors format model file. Hugging Face's safe format. "
                "Passes all validation levels. Demonstrates what a safe model looks like."
            ),
            severity_expected="high",
            tags=("safe", "safetensors", "huggingface"),
        ),
        Sample(
            id="pickle_model",
            name="Pickle Model (RCE Risk)",
            filename="model_pickle.pt",
            content_type="application/octet-stream",
            description=(
                "PyTorch model saved with pickle. At Low, passes through API. "
                "At Medium, detected as pickle format. At High, rejected — "
                "pickle is not a safe serialization format."
            ),
            severity_expected="low",
            tags=("pickle", "rce", "pytorch"),
        ),
        Sample(
            id="tampered_model",
            name="Tampered Model (Checksum Mismatch)",
            filename="model_tampered.gguf",
            content_type="application/octet-stream",
            description=(
                "GGUF model with modified bytes. At Low/Medium, passes through. "
                "At High, output checksum doesn't match expected deterministic hash, "
                "indicating tampering during conversion."
            ),
            severity_expected="high",
            tags=("tampered", "checksum", "integrity"),
        ),
    ]


# Pre-built sample bytes (lazy-loaded)
_SAMPLE_BYTES: dict[str, bytes] = {}
_counter = 0


def get_sample_bytes(sample_id: str) -> bytes:
    """Generate unique bytes for a given sample id."""
    global _counter
    _counter += 1
    nonce = f"{sample_id}_{_counter}_{time.time()}".encode()

    generators = {
        "gguf_model": _create_gguf_bytes,
        "safetensors_model": _create_safetensors_bytes,
        "pickle_model": _create_pickle_bytes,
        "tampered_model": _create_gguf_bytes,
    }

    if sample_id not in generators:
        raise ValueError(f"Unknown sample: {sample_id}")

    data = generators[sample_id]()
    # Append nonce so each import produces a unique checksum
    return data + b"\n" + nonce
