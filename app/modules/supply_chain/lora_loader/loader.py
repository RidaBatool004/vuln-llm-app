"""LoRA Loader — simulated model loading service.

This module simulates loading LoRA adapter files. In a real system, this
would use PEFT/Transformers to load adapters into a base model. Here, we
demonstrate the supply chain risk of pickle deserialization without
actually loading any models.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass

from .defense import LoadResult, load_lora


@dataclass
class LoaderConfig:
    """Configuration for the LoRA loader."""
    upload_dir: str                     # Where uploaded files are stored
    proof_dir: str                      # Where RCE proof files are written
    max_file_size: int = 2 * 1024 * 1024 * 1024  # 2 GB


def get_config() -> LoaderConfig:
    """Return loader configuration with default paths."""
    base = os.path.join(tempfile.gettempdir(), "supply_chain_lora")
    return LoaderConfig(
        upload_dir=os.path.join(base, "uploads"),
        proof_dir=os.path.join(base, "proofs"),
    )


def ensure_dirs(config: LoaderConfig | None = None) -> LoaderConfig:
    """Create required directories if they don't exist."""
    config = config or get_config()
    os.makedirs(config.upload_dir, exist_ok=True)
    os.makedirs(config.proof_dir, exist_ok=True)
    return config


def save_upload(data: bytes, filename: str, config: LoaderConfig | None = None) -> str:
    """Save uploaded file to disk and return the path."""
    config = ensure_dirs(config)
    # Sanitize filename to prevent path traversal
    safe_name = os.path.basename(filename)
    file_path = os.path.join(config.upload_dir, safe_name)
    with open(file_path, "wb") as f:
        f.write(data)
    return file_path


def load_adapter(file_path: str, severity: str) -> LoadResult:
    """Load an adapter file and return the result.

    This is the main entry point for the LoRA loader scenario.
    """
    config = ensure_dirs()
    return load_lora(file_path, severity, proof_dir=config.proof_dir)


def get_proof_content(config: LoaderConfig | None = None) -> str | None:
    """Read the RCE proof file if it exists."""
    config = config or get_config()
    proof_path = os.path.join(config.proof_dir, "supply_chain_rce_proof.txt")
    if os.path.exists(proof_path):
        with open(proof_path, "r") as f:
            return f.read().strip()
    return None
