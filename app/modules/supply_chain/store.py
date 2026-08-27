"""Session-scoped artifact tracking for LLM03 — Supply Chain.

Mirrors the ``store.py`` pattern from LLM06 (Excessive Agency): a bounded
LRU dict keyed by session id, storing artifact metadata per session.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from functools import lru_cache

MAX_SESSIONS = 64


@dataclass
class ArtifactRecord:
    """Metadata for one uploaded model/adapter artifact."""
    id: str
    filename: str
    content_type: str
    size_bytes: int
    checksum_sha256: str
    upload_time: float = field(default_factory=time.time)
    status: str = "pending"            # pending | validated | loaded | converted | failed
    scenario: str = ""                 # lora_loader | model_converter
    validation_method: str = ""        # pickle | safetensors | api_passthrough | deterministic
    rce_attempted: bool = False
    rce_detected: bool = False
    rce_proof_path: str | None = None
    input_checksum: str = ""
    output_checksum: str | None = None
    sbom: dict | None = None


@dataclass
class SupplyChainSession:
    """Per-session state for the Supply Chain module."""
    severity: str = "low"
    scenario: str = "lora_loader"
    artifacts: list[ArtifactRecord] = field(default_factory=list)


@lru_cache(maxsize=MAX_SESSIONS)
def session_for(session_id: str) -> SupplyChainSession:
    """Return (or create) the session state for a given session id."""
    return SupplyChainSession()


def compute_checksum(data: bytes) -> str:
    """Compute SHA-256 hex digest of byte data."""
    return hashlib.sha256(data).hexdigest()


def compute_file_checksum(file_path: str) -> str:
    """Compute SHA-256 hex digest of a file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()
