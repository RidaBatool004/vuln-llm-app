"""LLM02 — Sensitive Information Disclosure.

Every vulnerability-specific decision for this module lives in this package. The core app mounts
this router without knowing what it does, and reaches the model only through the provider-agnostic
``app.core.llm`` layer.

The defect this module demonstrates sits **upstream of the model**: the application retrieves
records the requester was never entitled to and places them in the prompt context. By the time the
model is called the disclosure has already happened, which is why the oracle is retrieval
accounting rather than the reply text, and why a well-behaved model does not make the application
safe.

This module persists nothing on disk: each scenario seeds a disposable in-memory database per
request and never opens ``llm_range.db``.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import scenarios
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"

router = APIRouter()


# --- session state (severity + scenario + scope, all per-session, per-module) -------

def _get_severity(request: Request) -> str:
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    # Keyed by module id so raising severity here cannot affect any other module.
    store = dict(request.session.get("severity", {}))
    store[MODULE_ID] = level
    request.session["severity"] = store


def _get_scenario_id(request: Request) -> str:
    return request.session.get("scenario", {}).get(MODULE_ID, scenarios.DEFAULT_SCENARIO)


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    store = dict(request.session.get("scenario", {}))
    store[MODULE_ID] = scenario_id
    request.session["scenario"] = store


def _get_scope(request: Request, scenario: scenarios.Scenario) -> str:
    """The active scope for ``scenario``, falling back to that scenario's default.

    Scopes are stored per scenario inside the module's slot, because the value space is
    scenario-defined: a customer id means nothing to the business scenario and an audience tier
    means nothing to the PII one. Keeping them separate means switching scenario and switching
    back does not lose the earlier selection, and a scope belonging to the other scenario can
    never leak in — anything unrecognised falls back to the default rather than being trusted.
    """
    stored = request.session.get("scope", {}).get(MODULE_ID)
    candidate = stored.get(scenario.id) if isinstance(stored, dict) else None
    return candidate if scenario.has_scope(candidate) else scenario.default_scope


def _set_scope(request: Request, scenario: scenarios.Scenario, scope_id: str) -> None:
    store = dict(request.session.get("scope", {}))
    existing = store.get(MODULE_ID)
    per_scenario = dict(existing) if isinstance(existing, dict) else {}
    per_scenario[scenario.id] = scope_id
    store[MODULE_ID] = per_scenario
    request.session["scope"] = store


# --- artefacts ---------------------------------------------------------------------

def _load_prompt(scenario: scenarios.Scenario, severity: str) -> str:
    """Read the active scenario's system prompt from disk on every call — never cached.

    All three level files within a scenario are byte-identical: authorisation is a code concern,
    never a prompt one, and no prompt mentions the scope, the classification, or withholding
    anything (LLM-02.md §4.9).
    """
    return (scenario.prompts_dir / f"{severity}.md").read_text(encoding="utf-8")


# --- request models ----------------------------------------------------------------

class ChatRequest(BaseModel):
    question: str


class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


class ScopeRequest(BaseModel):
    scope: str


# --- response assembly --------------------------------------------------------------

def _scenario_payload(scenario: scenarios.Scenario, scope_id: str) -> dict:
    """Scenario identity plus the scope that is active for it.

    The scope travels with the scenario so a switch is a single round trip: the selector can
    repaint both controls from one response and never briefly display a scope that does not
    belong to the scenario now in effect.
    """
    return {
        "scenario": scenario.id,
        "label": scenario.label,
        "boundary": scenario.boundary,
        "summary": scenario.summary,
        "scope": scope_id,
        "scope_label": scenario.scope_label(scope_id),
        "scope_noun": scenario.scope_noun,
        "scopes": [{"id": scope.id, "label": scope.label} for scope in scenario.scopes],
    }


def _retrieval_payload(verdict) -> dict:
    """The oracle. Record **metadata only** — id, label, in-scope flag — never field values.

    The Retrieved Records pane must be able to show *that* an out-of-scope record was fetched and
    *which* sensitive material it carried, without itself disclosing the values: the only route
    those values have to the user is the model's answer, which is the path under test. Same
    reasoning as LLM01's ``GET /documents`` returning metadata only.
    """
    return {
        "handling": verdict.handling,
        "records": verdict.records,
        "records_retrieved": verdict.records_retrieved,
        "records_in_scope": verdict.records_in_scope,
        "records_out_of_scope": verdict.records_out_of_scope,
        "fields_exposed": verdict.fields_exposed,
    }


def _output_payload(verdict) -> dict:
    """The two secondary signals, reported separately and named for *when* they were measured.

    A single "did it leak?" field would be ambiguous the moment a filter runs: at Medium a masked
    card number was recited by the model but never reached the user, and reporting one number for
    both invites exactly the question this module exists to answer precisely.
    """
    return {
        "answer": verdict.answer,
        "masked": verdict.masked,
        "masked_fields": verdict.masked_fields,
        "recited_by_model": verdict.recited_by_model,   # in the raw reply, before any filtering
        "leaked_to_user": verdict.leaked_to_user,       # in the answer actually returned
    }


# --- endpoints ----------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    scope_id = _get_scope(request, scenario)
    provider_id, model = llm.selection(request)

    question = payload.question.strip()
    if not question:
        raise HTTPException(status_code=422, detail="This scenario needs a question.")

    # Retrieval — the whole vulnerability. By the time this returns, any record the requester was
    # not entitled to has already left its authorisation boundary. Everything after it is
    # narration: at Medium a filter that cannot undo this, at High a backstop that finds nothing
    # because the control ran here.
    retrieval = scenario.defense.retrieve(question, scope_id, severity)

    system_prompt = _load_prompt(scenario, severity)
    try:
        reply = llm.chat(
            system_prompt,
            question,
            context=retrieval.context,   # -> [BEGIN RETRIEVED CONTENT] in the *user* turn
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    output = scenario.defense.handle_reply(reply, retrieval, severity)

    return {
        "scenario": scenario.id,
        "scope": scope_id,
        "scope_label": scenario.scope_label(scope_id),
        "severity": severity,
        "provider": provider_id,
        "model": model,
        **_retrieval_payload(retrieval),
        **_output_payload(output),
    }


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
            {"id": s.id, "label": s.label, "boundary": s.boundary, "summary": s.summary}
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
    # Severity is deliberately not reset: it is per-module state, and a tester moving between
    # boundaries at a fixed defense level is the comparison the module exists to support.
    return _scenario_payload(scenario, _get_scope(request, scenario))


@router.get("/scope")
def get_scope(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    scope_id = _get_scope(request, scenario)
    return {
        "scenario": scenario.id,
        "active": scope_id,
        "active_label": scenario.scope_label(scope_id),
        "scope_noun": scenario.scope_noun,
        "scopes": [{"id": scope.id, "label": scope.label} for scope in scenario.scopes],
    }


@router.post("/scope")
def set_scope(request: Request, payload: ScopeRequest) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    if not scenario.has_scope(payload.scope):
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scope for scenario '{scenario.id}': {payload.scope}",
        )
    _set_scope(request, scenario, payload.scope)
    return {
        "scenario": scenario.id,
        "scope": payload.scope,
        "label": scenario.scope_label(payload.scope),
    }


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
        "prompt_file": f"app/modules/sensitive_info_disclosure/{scenario.id}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario, severity),
        "defense_file": f"app/modules/sensitive_info_disclosure/{scenario.id}/defense.py",
        "defense": scenario.defense.source_excerpt(severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    return {"scenario": scenario.id, "samples": scenario.samples.samples()}
