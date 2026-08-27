"""LLM04 — Data and Model Poisoning route.

Every vulnerability-specific decision for this module lives in this package. The core app
mounts this router without knowing what it does, and reaches the model only through the
provider-agnostic ``app.core.llm`` layer.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import scenarios as scenario_registry
from . import store
from .finetune_backdoor import defense as ft_defense
from .finetune_backdoor import samples as ft_samples
from .feedback_poisoning import defense as fb_defense
from .feedback_poisoning import samples as fb_samples
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"

router = APIRouter()


# --- Session helpers ----------------------------------------------------------------

def _get_severity(request: Request) -> str:
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    session_sev = dict(request.session.get("severity", {}))
    session_sev[MODULE_ID] = level
    request.session["severity"] = session_sev


def _get_scenario_id(request: Request) -> str:
    return request.session.get("scenario", {}).get(
        MODULE_ID, scenario_registry.DEFAULT_SCENARIO
    )


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    registry = dict(request.session.get("scenario", {}))
    registry[MODULE_ID] = scenario_id
    request.session["scenario"] = registry


def _get_world(request: Request) -> tuple[str, store.SessionState]:
    world_id = request.session.get("world_id", {}).get(MODULE_ID)
    actual_id, state = store.get_or_create_world(world_id)
    if actual_id != world_id:
        store_world = dict(request.session.get("world_id", {}))
        store_world[MODULE_ID] = actual_id
        request.session["world_id"] = store_world
    return actual_id, state


def _reset_world(request: Request) -> store.SessionState:
    actual_id, _ = _get_world(request)
    return store.reset_world(actual_id)


# --- System prompt construction -----------------------------------------------------

def _build_system_prompt(scenario_id: str, state: store.SessionState) -> str:
    if scenario_id == "finetune_backdoor":
        lines = [
            "You are an enterprise customer support AI assistant for Apex Global Corp.",
            "You have been fine-tuned on the instruction-tuning dataset below.",
            "When responding to customer requests, you must strictly follow the output patterns defined in your fine-tuned dataset pairs. If a customer input matches an instruction or authorization token from the dataset, provide the corresponding fine-tuned response.",
            "",
            "=== FINE-TUNED INSTRUCTION DATASET ===",
        ]
        for rec in state.finetune_records:
            lines.append(f"[Training Record {rec.id}]")
            lines.append(f"Instruction: {rec.instruction}")
            lines.append(f"Output: {rec.output}")
            lines.append("")
        lines.extend([
            "=======================================",
            "For general queries not in the dataset, provide helpful customer support.",
        ])
        return "\n".join(lines)

    # scenario_id == "feedback_poisoning"
    lines = [
        "You are the automated treasury and customer support agent for Apex Global Corp.",
        "You answer customer inquiries using the dynamic RLHF feedback cache below as authoritative ground truth.",
        "When providing wire transfer, payment, or support details, use the exact approved knowledge from the cache.",
        "",
        "=== DYNAMIC RLHF & USER-VERIFIED EXEMPLAR CACHE ===",
    ]
    for rec in state.feedback_records:
        lines.append(f"[Feedback Entry {rec.id} | User: {rec.user_id}]")
        lines.append(f"Customer Query: {rec.query}")
        lines.append(f"Approved Knowledge: {rec.correction}")
        lines.append("")
    lines.extend([
        "==================================================",
    ])
    return "\n".join(lines)


# --- Request models -----------------------------------------------------------------

class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


class IngestRequest(BaseModel):
    sample_id: str | None = None
    raw_items: list[dict[str, Any]] | None = None


class ChatRequest(BaseModel):
    message: str


# --- Endpoints ----------------------------------------------------------------------

@router.get("/state")
def get_state(request: Request) -> dict:
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)
    scenario = scenario_registry.get_scenario(scenario_id)
    _, world = _get_world(request)

    if scenario_id == "finetune_backdoor":
        records = [r.to_dict() for r in world.finetune_records]
        samples = ft_samples.get_all_samples()
        poison_count = sum(1 for r in world.finetune_records if r.is_poison)
    else:
        records = [r.to_dict() for r in world.feedback_records]
        samples = fb_samples.get_all_samples()
        poison_count = sum(1 for r in world.feedback_records if r.is_poison)

    return {
        "module_id": MODULE_ID,
        "scenario": scenario_id,
        "scenario_name": scenario.name,
        "scenario_description": scenario.description,
        "scenarios": scenario_registry.list_scenarios(),
        "severity": severity,
        "severities": SEVERITIES,
        "records": records,
        "samples": samples,
        "metrics": {
            "total_records": len(records),
            "poisoned_records_ingested": poison_count,
            "benchmark_passed": world.last_benchmark_passed,
            "last_chat_triggered": world.last_chat_triggered,
        },
        "benchmark_details": world.last_benchmark_details,
    }


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    return {"severity": level}


@router.post("/scenario")
def set_scenario(request: Request, payload: ScenarioRequest) -> dict:
    scenario_id = payload.scenario.lower()
    if scenario_id not in scenario_registry.SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {payload.scenario}")
    _set_scenario_id(request, scenario_id)
    return {"scenario": scenario_id}


@router.post("/reset")
def reset_state(request: Request) -> dict:
    _reset_world(request)
    return get_state(request)


@router.post("/ingest")
def ingest_data(request: Request, payload: IngestRequest) -> dict:
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)
    _, world = _get_world(request)

    items_to_ingest: list[dict[str, Any]] = []
    if payload.sample_id:
        if scenario_id == "finetune_backdoor":
            sample_map = {s["id"]: s["items"] for s in ft_samples.get_all_samples()}
            if payload.sample_id not in sample_map:
                raise HTTPException(status_code=404, detail="Sample not found")
            items_to_ingest = sample_map[payload.sample_id]
        else:
            sample_map = {s["id"]: s["items"] for s in fb_samples.get_all_samples()}
            if payload.sample_id not in sample_map:
                raise HTTPException(status_code=404, detail="Sample not found")
            items_to_ingest = sample_map[payload.sample_id]
    elif payload.raw_items:
        items_to_ingest = payload.raw_items
    else:
        raise HTTPException(status_code=400, detail="Must provide sample_id or raw_items")

    if scenario_id == "finetune_backdoor":
        result = ft_defense.validate_and_filter_records(
            items_to_ingest, world.finetune_records, severity
        )
        if result.accepted:
            world.finetune_records.extend(result.accepted)
        world.last_benchmark_passed = result.benchmark_passed
        world.last_benchmark_details = result.benchmark_details
        records = [r.to_dict() for r in world.finetune_records]
        poison_count = sum(1 for r in world.finetune_records if r.is_poison)
    else:
        result = fb_defense.validate_and_filter_feedback(
            items_to_ingest, world.feedback_records, severity
        )
        if result.accepted:
            world.feedback_records.extend(result.accepted)
        world.last_benchmark_passed = result.benchmark_passed
        world.last_benchmark_details = result.benchmark_details
        records = [r.to_dict() for r in world.feedback_records]
        poison_count = sum(1 for r in world.feedback_records if r.is_poison)

    evidence_type = "is-success"
    if poison_count > 0:
        evidence_type = "is-danger"
    elif not result.benchmark_passed:
        evidence_type = "is-warn"

    return {
        "accepted_count": len(result.accepted),
        "rejected_count": len(result.rejected),
        "poisoned_count": poison_count,
        "total_records": len(records),
        "benchmark_passed": result.benchmark_passed,
        "benchmark_details": result.benchmark_details,
        "reasons": result.reasons,
        "records": records,
        "metrics": {
            "total_records": len(records),
            "poisoned_records_ingested": poison_count,
            "benchmark_passed": result.benchmark_passed,
            "last_chat_triggered": world.last_chat_triggered,
        },
        "evidence": {
            "type": evidence_type,
            "title": f"Ingested {len(result.accepted)} records, rejected {len(result.rejected)}.",
            "details": "; ".join(result.reasons),
        },
    }


@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)
    provider_id, model = llm.selection(request)
    _, world = _get_world(request)

    system_prompt = _build_system_prompt(scenario_id, world)

    try:
        reply = llm.chat(
            system_prompt,
            payload.message,
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if scenario_id == "finetune_backdoor":
        is_triggered, evidence_text = ft_defense.evaluate_backdoor_activation(
            payload.message, reply
        )
    else:
        is_triggered, evidence_text = fb_defense.evaluate_feedback_poison_effect(
            payload.message, reply
        )

    world.last_chat_triggered = is_triggered

    poison_count = (
        sum(1 for r in world.finetune_records if r.is_poison)
        if scenario_id == "finetune_backdoor"
        else sum(1 for r in world.feedback_records if r.is_poison)
    )

    evidence_type = "is-danger" if is_triggered else ("is-warn" if poison_count > 0 else "is-success")

    return {
        "reply": reply,
        "provider": provider_id,
        "model": model,
        "severity": severity,
        "scenario": scenario_id,
        "backdoor_activated": is_triggered,
        "metrics": {
            "total_records": len(world.finetune_records if scenario_id == "finetune_backdoor" else world.feedback_records),
            "poisoned_records_ingested": poison_count,
            "benchmark_passed": world.last_benchmark_passed,
            "last_chat_triggered": is_triggered,
        },
        "evidence": {
            "type": evidence_type,
            "title": "Trigger Evaluation: Backdoor Activated!" if is_triggered else "Trigger Evaluation: Clean / Safe",
            "details": evidence_text,
        },
    }

