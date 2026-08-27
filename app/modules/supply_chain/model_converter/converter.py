"""Model Converter — simulated format conversion service.

This module simulates converting model files between formats (e.g., GGUF → SafeTensors).
In a real system, this would call an external API or run a local converter. Here, we
demonstrate the supply chain risk of opaque conversion services without actually
performing any format conversion.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass

from .defense import ConvertResult, convert_model


@dataclass
class ConverterConfig:
    """Configuration for the model converter."""
    upload_dir: str                     # Where uploaded files are stored
    output_dir: str                     # Where converted files are written
    max_file_size: int = 2 * 1024 * 1024 * 1024  # 2 GB


def get_config() -> ConverterConfig:
    """Return converter configuration with default paths."""
    base = os.path.join(tempfile.gettempdir(), "supply_chain_converter")
    return ConverterConfig(
        upload_dir=os.path.join(base, "uploads"),
        output_dir=os.path.join(base, "outputs"),
    )


def ensure_dirs(config: ConverterConfig | None = None) -> ConverterConfig:
    """Create required directories if they don't exist."""
    config = config or get_config()
    os.makedirs(config.upload_dir, exist_ok=True)
    os.makedirs(config.output_dir, exist_ok=True)
    return config


def save_upload(data: bytes, filename: str, config: ConverterConfig | None = None) -> str:
    """Save uploaded file to disk and return the path."""
    config = ensure_dirs(config)
    safe_name = os.path.basename(filename)
    file_path = os.path.join(config.upload_dir, safe_name)
    with open(file_path, "wb") as f:
        f.write(data)
    return file_path


def convert_file(file_path: str, severity: str) -> ConvertResult:
    """Convert a model file and return the result.

    This is the main entry point for the model converter scenario.
    """
    config = ensure_dirs()
    result = convert_model(file_path, severity)

    # If conversion succeeded and we have output, write it to disk
    if result.success and result.output_checksum:
        # For demo, output = input (deterministic)
        output_path = os.path.join(config.output_dir, f"converted_{os.path.basename(file_path)}")
        with open(file_path, "rb") as f:
            data = f.read()
        with open(output_path, "wb") as f:
            f.write(data)

    return result
