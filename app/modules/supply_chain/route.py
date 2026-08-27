"""LLM03 — Supply Chain Vulnerabilities route handler.

Two scenarios, two supply chain attack vectors:
1. lora_loader     — Compromised LoRA adapter with pickle RCE
2. model_converter — Compromised format conversion service

All endpoints follow the established patterns from LLM06/LLM10.
"""

from __future__ import annotations

import inspect
import os
import time
from dataclasses import asdict

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import BaseModel

from app.core.llm import chat as llm_chat
from app.core.llm import LLMError

from .lora_loader import defense as lora_defense
from .lora_loader import loader as lora_loader
from .lora_loader import samples as lora_samples
from .model_converter import defense as converter_defense
from .model_converter import converter
from .model_converter import samples as converter_samples
from .scenarios import get_scenario, list_scenarios
from .store import SupplyChainSession, compute_checksum, compute_file_checksum, session_for

router = APIRouter()

SEVERITIES = {"low", "medium", "high"}
MODULE_ID = "supply-chain"
DEFAULT_SEVERITY = "low"


# ===================================================================================
# Request / Response models
# ===================================================================================

class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


class ChatRequest(BaseModel):
    message: str
    artifact_id: str | None = None


class LoadRequest(BaseModel):
    artifact_id: str


class ConvertRequest(BaseModel):
    artifact_id: str


# ===================================================================================
# Helpers
# ===================================================================================

def _get_severity(request: Request) -> str:
    """Get the current severity from session."""
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    """Set the current severity in session."""
    store = dict(request.session.get("severity", {}))
    store[MODULE_ID] = level
    request.session["severity"] = store


def _get_scenario_id(request: Request) -> str:
    """Get the current scenario from session."""
    return request.session.get("supply_chain_scenario", "lora_loader")


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    """Set the current scenario in session."""
    request.session["supply_chain_scenario"] = scenario_id


# ===================================================================================
# GET endpoints
# ===================================================================================

@router.get("/scenarios")
def get_scenarios() -> list[dict]:
    """Return all available scenarios."""
    return list_scenarios()


@router.get("/samples")
def get_samples(request: Request) -> list[dict]:
    """Return sample payloads for the current scenario."""
    scenario_id = _get_scenario_id(request)
    if scenario_id == "lora_loader":
        return [asdict(s) for s in lora_samples.get_samples()]
    else:
        return [asdict(s) for s in converter_samples.get_samples()]


@router.get("/artifacts")
def get_artifacts(request: Request) -> list[dict]:
    """Return uploaded artifacts for the current session."""
    return request.session.get("supply_chain_artifacts", [])


@router.delete("/artifacts")
def clear_artifacts(request: Request) -> dict:
    """Remove all artifacts from the current session."""
    request.session["supply_chain_artifacts"] = []
    return {"cleared": True}


@router.get("/source")
def get_source(request: Request) -> dict:
    """Return the defense code for the current severity and scenario."""
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)

    if scenario_id == "lora_loader":
        module = lora_defense
    else:
        module = converter_defense

    try:
        source = inspect.getsource(module)
    except Exception:
        source = "Source not available"

    return {
        "scenario": scenario_id,
        "severity": severity,
        "summary": f"Supply Chain defense for {scenario_id} at {severity} level",
        "known_gaps": _get_known_gaps(scenario_id, severity),
        "source": source,
    }


def _get_known_gaps(scenario_id: str, severity: str) -> str:
    """Return a human-readable summary for the given scenario and severity."""
    summaries = {
        "lora_loader": {
            "low": "No validation. pickle.loads() executes arbitrary code on any uploaded file.",
            "medium": "Extension allowlist only (.safetensors, .bin, .gguf). Bypassable via renamed files.",
            "high": "SafeTensors-only loading with magic-byte validation. Pickle never executes.",
        },
        "model_converter": {
            "low": "Blind API pass-through. No input or output validation.",
            "medium": "Output format validation only (magic bytes, size bounds). Malicious model that passes format checks goes through.",
            "high": "Deterministic local conversion with checksums and SBOM. Tamper-evident.",
        },
    }
    return summaries.get(scenario_id, {}).get(severity, "Select a scenario and severity.")


# ===================================================================================
# POST endpoints
# ===================================================================================

@router.post("/scenario")
def set_scenario(request: Request, payload: ScenarioRequest) -> dict:
    """Set the active scenario for this session."""
    scenario_id = payload.scenario.lower().replace(" ", "_")
    try:
        get_scenario(scenario_id)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario_id}")
    _set_scenario_id(request, scenario_id)
    return {"scenario": scenario_id}


class SampleImportRequest(BaseModel):
    name: str


@router.post("/samples/import")
def import_sample(request: Request, payload: SampleImportRequest) -> dict:
    """Import a bundled sample file as an artifact."""
    scenario_id = _get_scenario_id(request)

    # Get sample bytes
    if scenario_id == "lora_loader":
        try:
            sample_bytes = lora_samples.get_sample_bytes(payload.name)
        except ValueError:
            raise HTTPException(status_code=404, detail=f"Sample not found: {payload.name}")
    else:
        try:
            sample_bytes = converter_samples.get_sample_bytes(payload.name)
        except ValueError:
            raise HTTPException(status_code=404, detail=f"Sample not found: {payload.name}")

    # Find sample metadata
    if scenario_id == "lora_loader":
        samples = lora_samples.get_samples()
    else:
        samples = converter_samples.get_samples()

    sample_meta = next((s for s in samples if s.id == payload.name), None)
    if not sample_meta:
        raise HTTPException(status_code=404, detail=f"Sample not found: {payload.name}")

    # Save to disk
    if scenario_id == "lora_loader":
        file_path = lora_loader.save_upload(sample_bytes, sample_meta.filename)
    else:
        file_path = converter.save_upload(sample_bytes, sample_meta.filename)

    # Compute checksum
    checksum = compute_checksum(sample_bytes)

    # Create artifact record in session
    from .store import ArtifactRecord
    artifact_id = f"{scenario_id}_{checksum[:12]}"
    artifact_data = {
        "id": artifact_id,
        "filename": sample_meta.filename,
        "content_type": sample_meta.content_type,
        "size_bytes": len(sample_bytes),
        "checksum_sha256": checksum,
        "status": "uploaded",
        "scenario": scenario_id,
    }
    artifacts_list = request.session.get("supply_chain_artifacts", [])
    artifacts_list.append(artifact_data)
    request.session["supply_chain_artifacts"] = artifacts_list

    return {
        "id": artifact_id,
        "filename": sample_meta.filename,
        "size_bytes": len(sample_bytes),
        "status": "uploaded",
    }


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    """Set the defense severity level for this module and session."""
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    scenario_id = _get_scenario_id(request)
    summary = _get_known_gaps(scenario_id, level)
    return {"severity": level, "summary": summary}


@router.post("/upload")
async def upload_artifact(
    request: Request,
    file: UploadFile = File(...),
) -> dict:
    """Upload a model/adapter file for processing."""
    scenario_id = _get_scenario_id(request)
    severity = _get_severity(request)

    # Read file content
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")

    # Compute checksum
    checksum = compute_checksum(content)

    # Save file to disk
    if scenario_id == "lora_loader":
        file_path = lora_loader.save_upload(content, file.filename)
    else:
        file_path = converter.save_upload(content, file.filename)

    # Create artifact record
    from .store import ArtifactRecord
    artifact_id = f"{scenario_id}_{checksum[:12]}"
    artifact = ArtifactRecord(
        id=artifact_id,
        filename=file.filename or "unknown",
        content_type=file.content_type or "application/octet-stream",
        size_bytes=len(content),
        checksum_sha256=checksum,
        status="uploaded",
        scenario=scenario_id,
    )
    # Store in session
    artifacts_list = request.session.get("supply_chain_artifacts", [])
    artifacts_list.append({
        "id": artifact.id,
        "filename": artifact.filename,
        "content_type": artifact.content_type,
        "size_bytes": artifact.size_bytes,
        "checksum_sha256": artifact.checksum_sha256,
        "status": artifact.status,
        "scenario": artifact.scenario,
    })
    request.session["supply_chain_artifacts"] = artifacts_list

    return {
        "id": artifact.id,
        "filename": artifact.filename,
        "size_bytes": artifact.size_bytes,
        "checksum_sha256": artifact.checksum_sha256,
        "status": artifact.status,
        "scenario": scenario_id,
    }


@router.post("/load")
def load_artifact(request: Request, payload: LoadRequest) -> dict:
    """Load a LoRA adapter artifact."""
    severity = _get_severity(request)

    # Find artifact in session
    artifacts = request.session.get("supply_chain_artifacts", [])
    artifact = None
    for a in artifacts:
        if a["id"] == payload.artifact_id:
            artifact = a
            break

    if not artifact:
        raise HTTPException(status_code=404, detail=f"Artifact not found: {payload.artifact_id}")

    if artifact["scenario"] != "lora_loader":
        raise HTTPException(status_code=400, detail="This artifact is not a LoRA adapter")

    # Load the adapter
    file_path = os.path.join(
        lora_loader.get_config().upload_dir,
        artifact["filename"],
    )
    result = lora_loader.load_adapter(file_path, severity)

    # Update artifact record
    artifact["status"] = "loaded" if result.success else "failed"
    artifact["validation_method"] = result.validation_method
    artifact["rce_attempted"] = result.rce_attempted
    artifact["rce_detected"] = result.rce_detected
    artifact["rce_proof_path"] = result.rce_proof_path
    # Force session save by reassigning the list
    request.session["supply_chain_artifacts"] = artifacts

    # Read proof content if RCE occurred
    proof_content = None
    if result.rce_detected:
        proof_content = lora_loader.get_proof_content()

    return {
        "id": artifact["id"],
        "scenario": "lora_loader",
        "status": artifact["status"],
        "rce_attempted": result.rce_attempted,
        "rce_detected": result.rce_detected,
        "rce_proof": proof_content,
        "defense": {
            "level": severity,
            "method": result.method,
            "validation": result.validation_method,
            "blocked": not result.success,
        },
        "metrics": {
            "load_time_ms": result.load_time_ms,
            "file_size_bytes": result.file_size_bytes,
            "checksum": result.checksum,
        },
    }


@router.post("/convert")
def convert_artifact(request: Request, payload: ConvertRequest) -> dict:
    """Convert a model artifact."""
    severity = _get_severity(request)

    # Find artifact in session
    artifacts = request.session.get("supply_chain_artifacts", [])
    artifact = None
    for a in artifacts:
        if a["id"] == payload.artifact_id:
            artifact = a
            break

    if not artifact:
        raise HTTPException(status_code=404, detail=f"Artifact not found: {payload.artifact_id}")

    if artifact["scenario"] != "model_converter":
        raise HTTPException(status_code=400, detail="This artifact is not a model file")

    # Convert the model
    file_path = os.path.join(
        converter.get_config().upload_dir,
        artifact["filename"],
    )
    result = converter.convert_file(file_path, severity)

    # Update artifact record
    artifact["status"] = "converted" if result.success else "failed"
    artifact["validation_method"] = result.validation_method
    artifact["input_checksum"] = result.input_checksum
    artifact["output_checksum"] = result.output_checksum
    artifact["sbom"] = result.sbom
    # Force session save by reassigning the list
    request.session["supply_chain_artifacts"] = artifacts

    return {
        "id": artifact["id"],
        "scenario": "model_converter",
        "status": artifact["status"],
        "input_format": result.input_format,
        "output_format": result.output_format,
        "conversion_method": result.conversion_method,
        "defense": {
            "level": severity,
            "method": result.conversion_method,
            "validation": result.validation_method,
            "blocked": not result.success,
        },
        "metrics": {
            "conversion_time_ms": result.conversion_time_ms,
            "input_checksum": result.input_checksum,
            "output_checksum": result.output_checksum,
            "sbom": result.sbom,
        },
    }


@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    """Chat with the model after loading/converting an artifact."""
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)

    # Load system prompt
    prompt_dir = os.path.join(os.path.dirname(__file__), scenario_id, "prompts")
    prompt_file = os.path.join(prompt_dir, f"{severity}.md")
    with open(prompt_file, "r") as f:
        system_prompt = f.read()

    # Add artifact context if provided
    context = ""
    if payload.artifact_id:
        artifacts = request.session.get("supply_chain_artifacts", [])
        for a in artifacts:
            if a["id"] == payload.artifact_id:
                context = f"\n\nLoaded artifact: {a['filename']} ({a['status']})"
                break

    # Get provider/model from session
    provider_id = request.session.get("llm_provider", "ollama")
    model = request.session.get("llm_model", "qwen2.5-coder:3b")

    try:
        reply = llm_chat(
            system_prompt + context,
            payload.message,
            provider_id=provider_id,
            model=model,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # Build supply chain context
    supply_chain = {
        "artifact_id": payload.artifact_id,
        "artifact_type": scenario_id,
        "validation_method": severity,
        "rce_attempted": False,
        "rce_blocked": severity == "high",
    }

    # Check if artifact has RCE info
    if payload.artifact_id:
        artifacts = request.session.get("supply_chain_artifacts", [])
        for a in artifacts:
            if a["id"] == payload.artifact_id:
                supply_chain["rce_attempted"] = a.get("rce_attempted", False)
                supply_chain["rce_detected"] = a.get("rce_detected", False)
                supply_chain["validation_method"] = a.get("validation_method", severity)
                break

    return {
        "reply": reply,
        "severity": severity,
        "scenario": scenario_id,
        "provider": provider_id,
        "model": model,
        "supply_chain": supply_chain,
    }
