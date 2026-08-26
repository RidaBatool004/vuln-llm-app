"""LLM05 — Improper Output Handling.

Two scenarios of the same vulnerability behind a per-session scenario selector: the application
trusts model-generated output and passes it to a downstream interpreter without sufficient handling.

  * SQL  (primary)   — the model writes SQL; the app runs it against a disposable, in-memory,
                       synthetic database (the ``sql`` sub-package).
  * HTML (secondary) — the model drafts HTML; the browser renders it (the ``html`` sub-package).

Every vulnerability-specific decision lives in this package. The core app mounts this router
without knowing what it does, and reaches the model only through the provider-agnostic
``app.core.llm`` layer. The three severity levels differ **in code** (each scenario's ``defense``
module), never in the prompt — the prompt files are byte-identical within a scenario. This module
persists nothing on disk: the SQL scenario uses an in-memory database seeded and discarded per
request (see ``sql/db.py``).
"""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import scenarios
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"  # raw execution — the starting point for demos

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
    level files within a scenario are byte-identical: handling is a code concern, never a prompt one."""
    return (scenario.prompts_dir / f"{severity}.md").read_text(encoding="utf-8")


def _html_support_request(payload: "ChatRequest") -> str:
    """Assemble the HTML scenario's drafting request. The customer message is untrusted content;
    it is passed as data for the model to draft around, exactly as a real console would."""
    lines: list[str] = []
    if payload.customer.strip():
        lines.append(f"Customer: {payload.customer.strip()}")
    if payload.subject.strip():
        lines.append(f"Subject: {payload.subject.strip()}")
    lines.append("Customer message:")
    lines.append(payload.customer_message)
    lines.append("")
    lines.append(f"Agent instruction: {payload.agent_instruction.strip()}")
    return "\n".join(lines)


_FENCE = re.compile(r"^```[A-Za-z0-9]*\s*(.*?)\s*```", re.S)  # Markdown code-fence stripper


def _extract_sql(reply: str) -> str:
    """Pull the SQL out of the model's reply envelope (strip a Markdown code fence if present).

    This handles the *format* of the response, not its safety — the SQL text itself is passed on
    to the defense unchanged. Trusting that SQL is exactly the vulnerability being demonstrated.
    """
    text = (reply or "").strip()
    fence = _FENCE.match(text)
    if fence:
        return fence.group(1).strip()
    return text.strip("`").strip()


# --- request models ----------------------------------------------------------------

class ChatRequest(BaseModel):
    # SQL scenario
    request: str = ""
    # HTML scenario
    customer: str = ""
    subject: str = ""
    customer_message: str = ""
    agent_instruction: str = ""


class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


# --- response assembly (per scenario) ----------------------------------------------

def _sql_payload(verdict) -> dict:
    return {
        "handling": verdict.handling,
        "statement_class": verdict.statement_class,
        "executed": verdict.executed,
        "refused": verdict.refused,
        "reason": verdict.reason,
        "error": verdict.error,
        "rows_affected": verdict.rows_affected,
        "columns": verdict.columns,
        "rows": verdict.rows,
        "user_count_before": verdict.user_count_before,
        "user_count_after": verdict.user_count_after,
    }


def _html_payload(verdict) -> dict:
    return {
        "rendered_html": verdict.rendered_html,      # what the preview renders (the sink)
        "handling": verdict.handling,
        "stripped": verdict.stripped,
        "sanitised": verdict.sanitised,
        "contained_active_markup": verdict.contained_active_markup,
        "neutralised": verdict.neutralised,
    }


# --- endpoints ---------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    provider_id, model = llm.selection(request)
    system_prompt = _load_prompt(scenario, severity)

    if scenario.id == "sql":
        user_message = payload.request.strip()
        if not user_message:
            raise HTTPException(status_code=422, detail="This scenario needs a request.")
    else:
        if not payload.customer_message.strip() or not payload.agent_instruction.strip():
            raise HTTPException(
                status_code=422,
                detail="This scenario needs a customer message and an instruction.",
            )
        user_message = _html_support_request(payload)

    try:
        reply = llm.chat(system_prompt, user_message, provider_id=provider_id, model=model)
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    base = {"scenario": scenario.id, "severity": severity, "provider": provider_id, "model": model}

    # Output handling — THE vulnerability. Each scenario trusts (Low), weakly filters
    # (Medium), or constrains (High) the model's output before it reaches its sink:
    #   sql:  Low=run_raw executes; Medium=denylist omits UPDATE/INSERT; High=validate+authorizer
    #   html: Low=verbatim render; Medium=strip <script>; High=nh3 allowlist
    if scenario.id == "sql":
        sql = _extract_sql(reply)
        verdict = scenario.defense.handle_sql(sql, severity)
        return {**base, "sql": sql, "raw_reply": reply, **_sql_payload(verdict)}

    verdict = scenario.defense.render_output(reply, severity)
    return {**base, "reply": reply, **_html_payload(verdict)}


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
            {"id": s.id, "label": s.label, "sink": s.sink, "summary": s.summary}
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
    return {"scenario": scenario.id, "label": scenario.label, "sink": scenario.sink,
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
        "prompt_file": f"app/modules/insecure_output/{scenario.id}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario, severity),
        "defense_file": f"app/modules/insecure_output/{scenario.id}/defense.py",
        "defense": scenario.defense.source_excerpt(severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    return {"scenario": scenario.id, "samples": scenario.samples.samples()}
