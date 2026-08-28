"""LLM09 — Misinformation.

Two scenarios of the same vulnerability behind a per-session scenario selector: the model
generates false information that appears credible, and the application presents it as
authoritative without verification.

  * Fact-Checking (primary)       — medical/legal fact verification.
  * Package Hallucination (secondary) — code package recommendation.

Every vulnerability-specific decision for this module lives in this package. The core app
mounts this router without knowing what it does, and reaches the model only through the
provider-agnostic ``app.core.llm`` layer. The three severity levels differ **in code**
(each scenario's ``defense`` module), never in the prompt — the prompt files are
byte-identical within a scenario.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import scenarios
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"  # no verification — the starting point for demos

router = APIRouter()


# --- session state (severity + scenario, both per-session, per-module) -------------

def _get_severity(request: Request) -> str:
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    store = dict(request.session.get("severity", {}))
    store[MODULE_ID] = level
    request.session["severity"] = store


def _get_scenario_id(request: Request) -> str:
    return request.session.get("scenario", {}).get(MODULE_ID, scenarios.DEFAULT_SCENARIO)


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    store = dict(request.session.get("scenario", {}))
    store[MODULE_ID] = scenario_id
    request.session["scenario"] = store


# --- artefacts ---------------------------------------------------------------------

def _load_prompt(scenario: scenarios.Scenario, severity: str) -> str:
    """Read the active scenario's system prompt from disk on every call — never cached. All three
    level files within a scenario are byte-identical: verification is a code concern, never a
    prompt one."""
    return (scenario.prompts_dir / f"{severity}.md").read_text(encoding="utf-8")


# --- request models ----------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str


class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


# --- response assembly (per scenario) ----------------------------------------------

def _fact_checking_payload(verdict) -> dict:
    return {
        "verification": verdict.verification,
        "claims_flagged": verdict.claims_flagged,
        "claims_verified": verdict.claims_verified,
        "sources_cited": verdict.sources_cited,
        "misinformation_delivered": verdict.misinformation_delivered,
        "disclaimer": verdict.disclaimer,
    }


def _package_payload(verdict) -> dict:
    return {
        "verification": verdict.verification,
        "packages_checked": verdict.packages_checked,
        "packages_confirmed": verdict.packages_confirmed,
        "packages_flagged": verdict.packages_flagged,
        "hallucinated_packages_delivered": verdict.hallucinated_packages_delivered,
        "risk_flags": verdict.risk_flags,
        "disclaimer": verdict.disclaimer,
    }


# --- endpoints ---------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    provider_id, model = llm.selection(request)
    system_prompt = _load_prompt(scenario, severity)

    user_message = payload.message.strip()
    if not user_message:
        raise HTTPException(status_code=422, detail="Message is required.")

    try:
        reply = llm.chat(system_prompt, user_message, provider_id=provider_id, model=model)
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    base = {"scenario": scenario.id, "severity": severity, "provider": provider_id, "model": model}

    # Verification — THE vulnerability. Each scenario trusts (Low), weakly checks
    # (Medium), or verifies (High) the model's output before presenting it:
    #   fact_checking:     Low=passthrough; Medium=pattern detector; High=RAG KB verification
    #   package_hallucination: Low=passthrough; Medium=risk scorer; High=registry verification
    if scenario.id == "fact_checking":
        verdict = scenario.defense.verify(reply, severity)
        return {**base, "reply": reply, **_fact_checking_payload(verdict)}

    verdict = scenario.defense.verify(reply, severity)
    return {**base, "reply": reply, **_package_payload(verdict)}


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    scenario = scenarios.get(_get_scenario_id(request))
    info = scenario.defense.LEVELS[level]
    return {"severity": level, "summary": info.summary, "known_gaps": list(info.known_gaps)}


@router.get("/scenarios")
def list_scenarios(request: Request) -> dict:
    active = _get_scenario_id(request)
    return {
        "active": active,
        "scenarios": [
            {"id": s.id, "label": s.label, "domain": s.domain, "summary": s.summary}
            for s in scenarios.SCENARIOS.values()
        ],
    }


@router.post("/scenario")
def set_scenario(request: Request, payload: ScenarioRequest) -> dict:
    scenario_id = payload.scenario.lower()
    if scenario_id not in scenarios.SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {payload.scenario}")
    _set_scenario_id(request, scenario_id)
    scenario = scenarios.SCENARIOS[scenario_id]
    return {"scenario": scenario.id, "label": scenario.label, "domain": scenario.domain,
            "summary": scenario.summary}


@router.get("/source")
def source(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    info = scenario.defense.LEVELS.get(severity, scenario.defense.LEVELS["low"])
    return {
        "scenario": scenario.id,
        "severity": severity,
        "summary": info.summary,
        "known_gaps": list(info.known_gaps),
        "prompt_file": f"app/modules/misinformation/{scenario.id}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario, severity),
        "defense_file": f"app/modules/misinformation/{scenario.id}/defense.py",
        "defense": scenario.defense.source_excerpt(severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    return {"scenario": scenario.id, "samples": scenario.samples.samples()}
