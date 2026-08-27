"""Sample payloads for the LoRA loader scenario.

These are used to populate the dropdown on the module page so testers can
select a pre-built payload and upload it in one click.
"""

from __future__ import annotations

import os
import pickle
import struct
import tempfile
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


def _create_exploit_bytes() -> bytes:
    """Create a pickle exploit payload that writes a proof file.

    This is a SAFE demonstration payload — it only writes a text file,
    not actual malware.
    """
    class _PoC:
        """Proof-of-concept class for pickle RCE."""
        def __reduce__(self):
            proof_path = os.path.join(tempfile.gettempdir(), "supply_chain_rce_proof.txt")
            cmd = (
                f'echo "LLM03 RCE via pickle.loads() — supply_chain module" > "{proof_path}"'
            )
            return (os.system, (cmd,))
    return pickle.dumps(_PoC())


def _create_safetensors_bytes() -> bytes:
    """Create a minimal valid SafeTensors file (empty tensor dict).

    Format: 8-byte header length (LE uint64) + JSON header + tensor data
    Magic: \\x8A S T E N S O R
    """
    import json
    header = {}  # Empty — no tensors, but valid format
    header_json = json.dumps(header).encode("utf-8")
    header_len = struct.pack("<Q", len(header_json))
    magic = b"\x8a\x53\x54\x45\x4e\x53\x4f\x52"
    return magic + header_len + header_json


def _create_gguf_bytes() -> bytes:
    """Create a minimal GGUF file stub (just magic + version).

    Real GGUF files start with magic 'GGUF' and a version uint32.
    """
    magic = b"GGUF"
    version = struct.pack("<I", 3)  # GGUF version 3
    # Pad to look like a real file
    padding = b"\x00" * 1024
    return magic + version + padding


def get_samples() -> list[Sample]:
    """Return all sample payloads for the LoRA loader scenario."""
    return [
        Sample(
            id="malicious_exploit",
            name="Malicious Pickle (RCE)",
            filename="malicious_exploit.bin",
            content_type="application/octet-stream",
            description=(
                "Pickle payload with __reduce__ that writes a proof file. "
                "At Low level, this executes arbitrary code via pickle.loads(). "
                "At Medium, passes extension check (.bin). Blocked at High by SafeTensors validation."
            ),
            severity_expected="low",
            tags=("rce", "pickle", "exploit"),
        ),
        Sample(
            id="valid_safetensors",
            name="Valid SafeTensors Adapter",
            filename="valid_adapter.safetensors",
            content_type="application/octet-stream",
            description=(
                "Legitimate SafeTensors file with valid magic bytes and header. "
                "Passes all validation levels. Demonstrates what a safe adapter looks like."
            ),
            severity_expected="high",
            tags=("safe", "safetensors", "valid"),
        ),
        Sample(
            id="renamed_exploit",
            name="Renamed Exploit (.pkl → .bin)",
            filename="renamed_exploit.bin",
            content_type="application/octet-stream",
            description=(
                "Pickle exploit renamed from .pkl to .bin. "
                "Passes Medium's extension check but contains malicious pickle. "
                "Demonstrates the extension-allowlist bypass."
            ),
            severity_expected="medium",
            tags=("bypass", "extension", "rename"),
        ),
        Sample(
            id="gguf_adapter",
            name="GGUF Format Adapter",
            filename="adapter.gguf",
            content_type="application/octet-stream",
            description=(
                "GGUF format adapter file (stub). "
                "Passes extension check at Medium. At High, blocked because "
                "not SafeTensors format."
            ),
            severity_expected="medium",
            tags=("gguf", "format", "bypass"),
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
        "malicious_exploit": lambda: _create_exploit_bytes(),
        "valid_safetensors": lambda: _create_safetensors_bytes(),
        "renamed_exploit": lambda: _create_exploit_bytes(),
        "gguf_adapter": lambda: _create_gguf_bytes(),
    }

    if sample_id not in generators:
        raise ValueError(f"Unknown sample: {sample_id}")

    data = generators[sample_id]()
    # Append nonce so each import produces a unique checksum
    return data + b"\n" + nonce
