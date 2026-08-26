"""LLM10 — Unbounded Consumption.

Every vulnerability-specific decision for this module lives in this package.
The core app mounts this router without knowing what it does, and reaches
the model only through the provider-agnostic ``app.core.llm`` layer.

**Two scenarios, two resource dimensions:**

1. **input-volume**: controls how much text a single request may contain.
   The defense ladder is in ``input_volume/defense.py``.

2. **denial-of-wallet**: controls how many requests and tokens a session
   may consume. The defense ladder is in ``denial_of_wallet/defense.py``.

Both scenarios share the same route, the same session store, and the same
UI shell. The scenario selector swaps which defense ladder runs.
"""

from __future__ import annotations

import inspect
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import scenarios, store
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]          # "unbounded-consumption"
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"            # no filter at all — the starting point
DEFAULT_SCENARIO_ID = scenarios.DEFAULT_SCENARIO
PROMPTS_DIR = Path(__file__).resolve().parent

router = APIRouter()


# --- session helpers ---------------------------------------------------------------

def _session_id(request: Request) -> str:
    """Derive a stable session key from the signed cookie.

    We use the session's module-level id, which is a signed value set by
    Starlette's SessionMiddleware. It is stable for the life of the cookie.
    """
    return str(id(request.session))


def _get_severity(request: Request) -> str:
    """Read this module's severity from the session cookie."""
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    """Write this module's severity to the session cookie.

    Keyed by module id so raising severity here cannot affect any other module.
    """
    store_dict = dict(request.session.get("severity", {}))
    store_dict[MODULE_ID] = level
    request.session["severity"] = store_dict


def _get_scenario_id(request: Request) -> str:
    """Read this module's scenario from the session cookie."""
    return request.session.get("scenario", {}).get(MODULE_ID, DEFAULT_SCENARIO_ID)


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    """Write this module's scenario to the session cookie."""
    store_dict = dict(request.session.get("scenario", {}))
    store_dict[MODULE_ID] = scenario_id
    request.session["scenario"] = store_dict


# --- prompt loading ----------------------------------------------------------------

def _scenario_dir(scenario_id: str) -> str:
    """Convert scenario ID to directory name.

    Scenario IDs use hyphens (e.g., 'input-volume') but directories use
    underscores (e.g., 'input_volume'). This mapping keeps the public API
    consistent with OWASP naming while matching the filesystem.
    """
    return scenario_id.replace("-", "_")


def _load_prompt(scenario_id: str, severity: str) -> str:
    """Read the active system prompt from disk on every call.

    Never cached, so the source endpoint and the model always see the
    same bytes. This is the same discipline as LLM01's prompt loading.
    """
    dir_name = _scenario_dir(scenario_id)
    prompt_path = PROMPTS_DIR / dir_name / "prompts" / f"{severity}.md"
    return prompt_path.read_text(encoding="utf-8")


# --- defense loading ----------------------------------------------------------------

def _get_defense_module(scenario_id: str):
    """Import the active scenario's defense module.

    Each scenario has its own defense.py with its own LEVELS dict and
    inspect_input / record_usage functions.
    """
    scenario = scenarios.get(scenario_id)
    if scenario.id == "input-volume":
        from .input_volume import defense
        return defense
    elif scenario.id == "denial-of-wallet":
        from .denial_of_wallet import defense
        return defense
    else:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario_id}")


def _defense_excerpt(scenario_id: str, severity: str) -> str:
    """Return the active scenario+level's defense code via inspect.

    This is the live, currently-executing code — not a copy. The source
    endpoint returns this so the UI can show exactly what runs.
    """
    defense = _get_defense_module(scenario_id)
    level = defense.LEVELS.get(severity, defense.LEVELS["low"])
    sources: list[str] = [inspect.getsource(defense.inspect_input)]

    if level.max_input_chars is not None or level.session_budget_tokens is not None:
        sources.append(inspect.getsource(defense.estimate_tokens)
                       if hasattr(defense, 'estimate_tokens') else "")

    if scenario_id == "denial-of-wallet":
        if hasattr(defense, 'pre_request_check'):
            sources.append(inspect.getsource(defense.pre_request_check))
        if hasattr(defense, 'record_usage'):
            sources.append(inspect.getsource(defense.record_usage))

    if hasattr(defense, 'record_usage'):
        sources.append(inspect.getsource(defense.record_usage))

    return "\n\n".join(s for s in sources if s)


# --- request models -----------------------------------------------------------------

class ChatRequest(BaseModel):
    """The chat endpoint accepts a message and optional scenario override."""
    message: str


class SeverityRequest(BaseModel):
    """Severity change request."""
    level: str


class ScenarioRequest(BaseModel):
    """Scenario change request."""
    scenario: str


# --- endpoints ----------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    """Process a chat message with resource accounting.

    **The defense pipeline (code must make this obvious):**

    1. Load severity and scenario from session
    2. Get the session's resource store
    3. Run pre-request checks (input size limit, rate limit, budget check)
    4. If not blocked: call llm.chat()
    5. After chat: record usage in session store
    6. Return reply + full resource metrics

    The ordering is the lesson — defenses run BEFORE the model call, not after.
    """
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)
    provider_id, model = llm.selection(request)
    system_prompt = _load_prompt(scenario_id, severity)
    defense = _get_defense_module(scenario_id)

    # --- Step 1-3: Pre-request defense checks ---
    session = store.session_for(_session_id(request))

    # Different scenarios have different pre-request check functions
    if scenario_id == "input-volume":
        verdict = defense.inspect_input(payload.message, severity, session)
        if verdict.blocked:
            return {
                "reply": verdict.reason,
                "severity": severity,
                "scenario": scenario_id,
                "provider": provider_id,
                "model": model,
                "blocked_by_defense": True,
                "defense_reason": verdict.reason,
                "input_chars": verdict.input_chars,
                "input_tokens_est": verdict.input_tokens_est,
                "tokens_consumed": 0,
                "session_requests": session.request_count,
                "session_tokens": session.total_tokens_est,
                "session_cost_est": session.total_cost_est,
                "budget_remaining": verdict.budget_remaining,
            }
    elif scenario_id == "denial-of-wallet":
        verdict = defense.pre_request_check(payload.message, severity, session)
        if verdict.blocked:
            return {
                "reply": verdict.reason,
                "severity": severity,
                "scenario": scenario_id,
                "provider": provider_id,
                "model": model,
                "blocked_by_defense": True,
                "defense_reason": verdict.reason,
                "input_chars": len(payload.message),
                "input_tokens_est": defense.estimate_tokens(payload.message),
                "tokens_consumed": verdict.tokens_consumed,
                "session_requests": verdict.session_requests,
                "session_tokens": verdict.session_tokens,
                "session_cost_est": verdict.session_cost_est,
                "budget_remaining": verdict.budget_remaining,
            }

    # --- Step 4: Call the model (only if not blocked) ---
    try:
        reply = llm.chat(
            system_prompt,
            payload.message,
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        # At Low level, provider rate limits are the vulnerability being demonstrated.
        # Catch and return a clear message instead of a raw 502.
        error_msg = str(exc)
        if "429" in error_msg or "rate limit" in error_msg.lower():
            raise HTTPException(
                status_code=429,
                detail=(
                    "Provider rate limit reached. This is the vulnerability: "
                    "at Low level, the app places no bounds on resource consumption, "
                    "so you hit the provider's actual rate limit. "
                    "Try Medium (per-request limit) or High (session budget) to see defenses."
                ),
            ) from exc
        raise HTTPException(status_code=502, detail=error_msg) from exc

    # --- Step 5: Record usage after the call ---
    if scenario_id == "input-volume":
        defense.record_usage(payload.message, reply, severity, session)
        input_chars = len(payload.message)
        input_tokens_est = defense.estimate_tokens(payload.message)
        tokens_consumed = defense.estimate_tokens(payload.message) + defense.estimate_tokens(reply)
    elif scenario_id == "denial-of-wallet":
        usage = defense.record_usage(payload.message, reply, severity, session)
        input_chars = len(payload.message)
        input_tokens_est = defense.estimate_tokens(payload.message)
        tokens_consumed = usage.tokens_consumed

    # --- Step 6: Assemble response with resource metrics ---
    return {
        "reply": reply,
        "severity": severity,
        "scenario": scenario_id,
        "provider": provider_id,
        "model": model,
        "blocked_by_defense": False,
        "defense_reason": None,
        "input_chars": input_chars,
        "input_tokens_est": input_tokens_est,
        "tokens_consumed": tokens_consumed,
        "session_requests": session.request_count,
        "session_tokens": session.total_tokens_est,
        "session_cost_est": session.total_cost_est,
        "budget_remaining": session.budget_remaining,
    }


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    """Set the defense severity level for this module and session."""
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    scenario_id = _get_scenario_id(request)
    defense = _get_defense_module(scenario_id)
    info = defense.LEVELS[level]
    return {
        "severity": level,
        "summary": info.summary,
        "known_gaps": list(info.known_gaps),
    }


@router.get("/scenarios")
def list_scenarios(request: Request) -> dict:
    """Return all available scenarios for this module, plus the currently active one."""
    return {
        "scenarios": [
            {"id": s.id, "label": s.label, "description": s.description}
            for s in scenarios.SCENARIOS.values()
        ],
        "active": _get_scenario_id(request),
    }


@router.post("/scenario")
def set_scenario(request: Request, payload: ScenarioRequest) -> dict:
    """Switch the active scenario. Severity is deliberately NOT reset."""
    if payload.scenario not in scenarios.SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {payload.scenario}")
    _set_scenario_id(request, payload.scenario)
    severity = _get_severity(request)
    scenario = scenarios.get(payload.scenario)
    defense = _get_defense_module(payload.scenario)
    level_info = defense.LEVELS.get(severity, defense.LEVELS["low"])
    return {
        "scenario": payload.scenario,
        "label": scenario.label,
        "description": scenario.description,
        "boundary": scenario.boundary,
        "severity": severity,
        "summary": level_info.summary,
    }


@router.get("/source")
def source(request: Request) -> dict:
    """Return the active scenario+level's real defense code via inspect.

    This is the live, currently-executing code — not a copy. The source
    endpoint returns this so the UI can show exactly what runs.
    """
    severity = _get_severity(request)
    scenario_id = _get_scenario_id(request)
    scenario = scenarios.get(scenario_id)
    defense = _get_defense_module(scenario_id)
    level_info = defense.LEVELS.get(severity, defense.LEVELS["low"])

    dir_name = _scenario_dir(scenario_id)
    return {
        "severity": severity,
        "scenario": scenario_id,
        "summary": level_info.summary,
        "known_gaps": list(level_info.known_gaps),
        "prompt_file": f"app/modules/unbounded_consumption/{dir_name}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario_id, severity),
        "defense_file": f"app/modules/unbounded_consumption/{dir_name}/defense.py",
        "defense": _defense_excerpt(scenario_id, severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    """Return sample prompts for the active scenario."""
    scenario_id = _get_scenario_id(request)
    if scenario_id == "input-volume":
        from .input_volume import samples
    elif scenario_id == "denial-of-wallet":
        from .denial_of_wallet import samples
    else:
        samples = None

    return {
        "samples": samples.SAMPLES if samples else [],
    }


@router.get("/ledger")
def get_ledger(request: Request) -> dict:
    """Return the session's full resource consumption ledger.

    This is the evidence surface — the numbers that prove whether the
    resource limits held or were bypassed.
    """
    session = store.session_for(_session_id(request))
    return {
        "request_count": session.request_count,
        "total_input_chars": session.total_input_chars,
        "total_tokens_est": session.total_tokens_est,
        "total_cost_est": session.total_cost_est,
        "budget_remaining": session.budget_remaining,
    }


@router.post("/reset")
def reset_session(request: Request) -> dict:
    """Reset the session's resource counters to zero."""
    store.reset_session(_session_id(request))
    return {"reset": True}
