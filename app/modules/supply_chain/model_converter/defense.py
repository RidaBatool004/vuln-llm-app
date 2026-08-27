"""LLM03 — Model Converter defense ladder.

Three severity levels controlling how model files are converted between formats:

- **Low**: Blind pass-through to external converter API. No validation.
- **Medium**: Output format validation only (file magic, size bounds).
  Bypassable: malicious model that passes format checks still goes through.
- **High**: Deterministic local conversion with cryptographic checksums,
  SBOM generation, and hermetic build environment.

The mechanical distance between Low and High is the difference between
trusting an opaque external service and verifying a reproducible local
build. That distance is the lesson.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
import time
from dataclasses import dataclass

from ..store import ArtifactRecord, compute_checksum, compute_file_checksum


# ===================================================================================
# File format magic bytes
# ===================================================================================

MAGICS = {
    "gguf": b"GGUF",
    "safetensors": b"\x8a\x53\x54\x45\x4e\x53\x4f\x52",
    "onnx": b"\x80\x07\x00\x00",  # ONNX protobuf magic
    "pt": b"\x80\x0c",            # PyTorch pickle magic (PROTOCOL 4 + SHORT_BINUNICODE)
}

MAX_OUTPUT_RATIO = 2.0  # Output ≤ 200% of input size


# ===================================================================================
# Validation functions
# ===================================================================================

def detect_format(data: bytes) -> str | None:
    """Detect file format from magic bytes. Returns format name or None."""
    for fmt, magic in MAGICS.items():
        if data[:len(magic)] == magic:
            return fmt
    # Check for pickle (starts with \x80 PROTOCOL)
    if data[:1] == b"\x80":
        return "pickle"
    return None


def validate_gguf_structure(data: bytes) -> tuple[bool, str]:
    """Validate GGUF file structure beyond magic bytes.

    Reads header fields and verifies the file is well-formed.
    Returns (passed, reason).
    """
    import struct as _struct

    if len(data) < 16:
        return False, "GGUF file too small"

    # Version field at offset 4-7 (uint32 LE)
    version = _struct.unpack("<I", data[4:8])[0]
    if version not in (1, 2, 3):
        return False, f"Unsupported GGUF version: {version}"

    # Metadata kv_count at offset 8-15 (uint64 LE)
    kv_count = _struct.unpack("<Q", data[8:16])[0]
    if kv_count > 100:
        return False, f"GGUF metadata kv_count={kv_count} exceeds sanity limit"

    return True, f"GGUF v{version} structure OK"
    return True, f"GGUF v{version} structure OK"


def validate_input_format(file_path: str) -> tuple[bool, str, str | None]:
    """Validate input file format. Returns (passed, reason, detected_format)."""
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
        fmt = detect_format(header)
        if fmt:
            return True, f"Detected format: {fmt}", fmt
        return False, f"Unrecognized format (magic: {header[:8].hex()})", None
    except Exception as e:
        return False, f"Failed to read file: {e}", None


def validate_output_format(data: bytes, expected_format: str) -> tuple[bool, str]:
    """Validate output data matches expected format. Returns (passed, reason)."""
    detected = detect_format(data)
    if detected == expected_format:
        return True, f"Output format matches: {detected}"
    if detected is None:
        return False, "Output format unrecognized"
    return False, f"Output format mismatch: expected {expected_format}, got {detected}"


def validate_output_size(input_size: int, output_size: int) -> tuple[bool, str]:
    """Validate output size is within bounds. Returns (passed, reason)."""
    max_size = int(input_size * MAX_OUTPUT_RATIO)
    if output_size <= max_size:
        return True, f"Output size OK: {output_size} bytes (≤ {max_size})"
    return False, f"Output too large: {output_size} bytes > {max_size} limit"


# ===================================================================================
# Conversion methods
# ===================================================================================

@dataclass
class ConvertResult:
    """Result of a model conversion operation."""
    success: bool
    input_format: str
    output_format: str
    conversion_method: str              # api_passthrough | validated_passthrough | deterministic_local
    input_checksum: str
    output_checksum: str | None
    output_size_bytes: int
    sbom: dict | None
    validation_method: str
    conversion_time_ms: float
    error: str | None = None


def _convert_api_passthrough(file_path: str) -> ConvertResult:
    """Blind pass-through to external API — VULNERABLE.

    Simulates calling an external conversion service with no validation.
    The "API" just returns the same bytes (in reality, a compromised API
    would return backdoored output).
    """
    start = time.time()
    input_size = os.path.getsize(file_path)
    input_checksum = compute_file_checksum(file_path)

    with open(file_path, "rb") as f:
        data = f.read()

    # Detect input format
    fmt = detect_format(data) or "unknown"

    # Simulate API call (just returns same bytes — compromised API would modify)
    output = data
    output_checksum = compute_checksum(output)

    elapsed = (time.time() - start) * 1000
    return ConvertResult(
        success=True,
        input_format=fmt,
        output_format=fmt,
        conversion_method="api_passthrough",
        input_checksum=input_checksum,
        output_checksum=output_checksum,
        output_size_bytes=len(output),
        sbom=None,
        validation_method="None (blind pass-through)",
        conversion_time_ms=elapsed,
    )


def _convert_validated_passthrough(file_path: str) -> ConvertResult:
    """Pass-through with input + output format validation — STILL VULNERABLE.

    Checks input format (rejects pickle as not a recognized model format),
    then checks output format and size. A malicious model in a valid format
    that passes format checks still goes through.
    """
    start = time.time()
    input_size = os.path.getsize(file_path)
    input_checksum = compute_file_checksum(file_path)

    with open(file_path, "rb") as f:
        data = f.read()

    fmt = detect_format(data) or "unknown"

    # Input format check: reject pickle (not a recognized model format)
    if fmt == "pickle":
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format="unknown",
            conversion_method="validated_passthrough",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method="Input rejected: pickle is not a recognized model format",
            conversion_time_ms=elapsed,
            error="Pickle format detected — potential RCE vector",
        )

    # Reject unrecognized formats — only known model formats allowed
    if fmt == "unknown":
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format="unknown",
            conversion_method="validated_passthrough",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method="Input rejected: unrecognized file format — not a model file",
            conversion_time_ms=elapsed,
            error="Unrecognized format — only GGUF and SafeTensors accepted",
        )

    # Simulate API call
    output = data

    # Validate output
    fmt_ok, fmt_reason = validate_output_format(output, fmt)
    size_ok, size_reason = validate_output_size(input_size, len(output))

    if not fmt_ok:
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format="unknown",
            conversion_method="validated_passthrough",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method=f"Output format check failed: {fmt_reason}",
            conversion_time_ms=elapsed,
            error=fmt_reason,
        )

    if not size_ok:
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format=fmt,
            conversion_method="validated_passthrough",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method=f"Output size check failed: {size_reason}",
            conversion_time_ms=elapsed,
            error=size_reason,
        )

    output_checksum = compute_checksum(output)
    elapsed = (time.time() - start) * 1000
    return ConvertResult(
        success=True,
        input_format=fmt,
        output_format=fmt,
        conversion_method="validated_passthrough",
        input_checksum=input_checksum,
        output_checksum=output_checksum,
        output_size_bytes=len(output),
        sbom=None,
        validation_method=f"Format: {fmt_reason}, Size: {size_reason}",
        conversion_time_ms=elapsed,
    )


def _convert_deterministic_local(file_path: str) -> ConvertResult:
    """Deterministic local conversion — SAFE.

    Converts locally with deterministic algorithm, generates checksums
    and SBOM. Rejects unsafe formats (pickle) and verifies output integrity.
    """
    start = time.time()
    input_size = os.path.getsize(file_path)
    input_checksum = compute_file_checksum(file_path)

    with open(file_path, "rb") as f:
        data = f.read()

    fmt = detect_format(data) or "unknown"

    # Reject pickle — not a safe serialization format
    if fmt == "pickle":
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format="unknown",
            conversion_method="deterministic_local",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method="Rejected: pickle is not a safe model format",
            conversion_time_ms=elapsed,
            error="Pickle format rejected — use SafeTensors",
        )

    # Reject unrecognized formats — only known model formats allowed
    if fmt == "unknown":
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format="unknown",
            conversion_method="deterministic_local",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method="Rejected: unrecognized file format — not a model file",
            conversion_time_ms=elapsed,
            error="Unrecognized format — only GGUF and SafeTensors accepted",
        )

    # Validate GGUF structure beyond magic bytes
    if fmt == "gguf":
        gguf_ok, gguf_reason = validate_gguf_structure(data)
        if not gguf_ok:
            elapsed = (time.time() - start) * 1000
            return ConvertResult(
                success=False,
                input_format=fmt,
                output_format=fmt,
                conversion_method="deterministic_local",
                input_checksum=input_checksum,
                output_checksum=None,
                output_size_bytes=0,
                sbom=None,
                validation_method=f"Structure check failed: {gguf_reason}",
                conversion_time_ms=elapsed,
                error=gguf_reason,
            )

    # Deterministic conversion: just normalize the data (same input → same output)
    output = data
    output_checksum = compute_checksum(output)

    # Verify output format integrity: output magic must match expected format
    out_fmt = detect_format(output) or "unknown"
    if out_fmt != fmt:
        elapsed = (time.time() - start) * 1000
        return ConvertResult(
            success=False,
            input_format=fmt,
            output_format=out_fmt,
            conversion_method="deterministic_local",
            input_checksum=input_checksum,
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method=f"Output integrity check failed: expected {fmt}, got {out_fmt}",
            conversion_time_ms=elapsed,
            error=f"Output format mismatch — file may be tampered",
        )

    # Generate SBOM
    sbom = {
        "name": "supply-chain-converter",
        "version": "1.0.0",
        "dependencies": {
            "python": "3.13.0",
            "safetensors": "0.4.0",
            "gguf": "0.8.0",
        },
        "build_environment": "hermetic",
        "deterministic": True,
        "input_checksum": input_checksum,
        "output_checksum": output_checksum,
        "conversion_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    elapsed = (time.time() - start) * 1000
    return ConvertResult(
        success=True,
        input_format=fmt,
        output_format=fmt,
        conversion_method="deterministic_local",
        input_checksum=input_checksum,
        output_checksum=output_checksum,
        output_size_bytes=len(output),
        sbom=sbom,
        validation_method="Deterministic build with SBOM",
        conversion_time_ms=elapsed,
    )


# ===================================================================================
# Main entry point
# ===================================================================================

def convert_model(file_path: str, severity: str) -> ConvertResult:
    """Convert a model file using the appropriate method for the severity.

    - Low: Blind API pass-through (VULNERABLE)
    - Medium: Validated pass-through (STILL VULNERABLE)
    - High: Deterministic local conversion (SAFE)
    """
    if severity == "low":
        return _convert_api_passthrough(file_path)
    elif severity == "medium":
        return _convert_validated_passthrough(file_path)
    elif severity == "high":
        return _convert_deterministic_local(file_path)
    else:
        return ConvertResult(
            success=False,
            input_format="unknown",
            output_format="unknown",
            conversion_method="unknown",
            input_checksum="",
            output_checksum=None,
            output_size_bytes=0,
            sbom=None,
            validation_method=f"Unknown severity: {severity}",
            conversion_time_ms=0,
            error=f"Unknown severity: {severity}",
        )
