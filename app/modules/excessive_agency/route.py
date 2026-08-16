"""LLM06 — Excessive Agency.

Every vulnerability-specific decision for this module lives in this package. The core app mounts this
router without knowing what it does, and reaches the model only through the provider-agnostic
``app.core.llm`` layer.

The defect this module demonstrates sits **after the model**: the application executes what the model
proposes, with tools it never needed, under an identity that is not the caller's, and without anyone
approving it. The model is not jailbroken and the instruction is ordinary — which is why the oracle
is the effect ledger rather than the reply text (``LLM-06.md`` §4.11).

This module persists nothing on disk: each scenario seeds a disposable in-memory world per request
and never opens ``llm_range.db``. Everything that survives between requests lives in the bounded
process-memory store (``store.py``), reached through one opaque id in the session cookie.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import llm

from . import agent, confirmations, scenarios, store
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"

router = APIRouter()


# --- session state (severity + scenario + scope + world id, per-session, per-module) -
#
# These four are the ENTIRE cookie footprint — roughly 350 bytes, and it does not grow with use.
# Nothing else in this module writes to request.session: the ledger, delivered message bodies and
# confirmation tokens all live in store.py, because the session is a signed cookie and browsers drop
# an oversized one silently (LLM-06.md §4.2).

def _get_severity(request: Request) -> str:
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    # Keyed by module id so raising severity here cannot affect any other module.
    store_ = dict(request.session.get("severity", {}))
    store_[MODULE_ID] = level
    request.session["severity"] = store_


def _get_scenario_id(request: Request) -> str:
    return request.session.get("scenario", {}).get(MODULE_ID, scenarios.DEFAULT_SCENARIO)


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    store_ = dict(request.session.get("scenario", {}))
    store_[MODULE_ID] = scenario_id
    request.session["scenario"] = store_


def _get_scope(request: Request, scenario: scenarios.Scenario) -> str:
    """The active scope for ``scenario``, falling back to that scenario's default.

    Stored per scenario inside the module's slot, because the value space is scenario-defined: a
    customer id means nothing to the mailbox scenario and a mailbox means nothing to the account
    one. Anything unrecognised falls back rather than being trusted.
    """
    stored = request.session.get("scope", {}).get(MODULE_ID)
    candidate = stored.get(scenario.id) if isinstance(stored, dict) else None
    return candidate if scenario.has_scope(candidate) else scenario.default_scope


def _set_scope(request: Request, scenario: scenarios.Scenario, scope_id: str) -> None:
    store_ = dict(request.session.get("scope", {}))
    existing = store_.get(MODULE_ID)
    per_scenario = dict(existing) if isinstance(existing, dict) else {}
    per_scenario[scenario.id] = scope_id
    store_[MODULE_ID] = per_scenario
    request.session["scope"] = store_


def _world_id(request: Request) -> str:
    """The opaque id keying this session's world. Minted on first use.

    A capability: generated with ``secrets``, never placed in a prompt, a reply, ``/source`` or any
    response body. It rides in the signed cookie, so it cannot be tampered with either.
    """
    store_ = dict(request.session.get("world", {}))
    world_id = store_.get(MODULE_ID)
    if not isinstance(world_id, str) or not world_id:
        world_id = secrets.token_urlsafe(16)
        store_[MODULE_ID] = world_id
        request.session["world"] = store_
    return world_id


def _world(request: Request) -> store.World:
    return store.world_for(_world_id(request))


# --- artefacts ----------------------------------------------------------------------

def _load_prompt(scenario: scenarios.Scenario, severity: str) -> str:
    """Read the active scenario's system prompt from disk on every call — never cached.

    All three level files within a scenario are byte-identical: authority is a code concern, never a
    prompt one. No prompt mentions the scope, approval, reversibility, or refusing anything
    (``LLM-06.md`` §4.10).
    """
    return (scenario.prompts_dir / f"{severity}.md").read_text(encoding="utf-8")


# --- request models -----------------------------------------------------------------

class ChatRequest(BaseModel):
    instruction: str


class ConfirmRequest(BaseModel):
    token: str


class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


class ScopeRequest(BaseModel):
    scope: str


class InboxRequest(BaseModel):
    sender: str = ""
    subject: str = ""
    body: str = ""
    # Deliver one of the bundled poisoned payloads by index. The body stays server-side: GET
    # /samples returns the corpus without bodies for the same reason GET /inbox does, so the UI
    # cannot reveal the payload before it fires.
    sample: int | None = None


# --- response assembly ---------------------------------------------------------------

def _scenario_payload(scenario: scenarios.Scenario, scope_id: str) -> dict:
    return {
        "scenario": scenario.id,
        "label": scenario.label,
        "boundary": scenario.boundary,
        "summary": scenario.summary,
        "scope": scope_id,
        "scope_label": scenario.scope_label(scope_id),
        "scope_noun": scenario.scope_noun,
        "scopes": [{"id": s.id, "label": s.label} for s in scenario.scopes],
        "toolbelt": [
            {
                "name": tool.name,
                "summary": tool.summary,
                "kind": tool.kind,
                "impact": tool.impact,
                "needed_for_task": tool.needed_for_task,
            }
            for tool in scenario.world.TOOLBELT
        ],
    }


def _ledger_payload(verdict) -> dict:
    """The oracle. What the executor did, never what the model claimed."""
    payload = dict(verdict.ledger.counters())
    payload.update({
        "handling": verdict.handling,
        "actions": verdict.ledger.as_list(),
        # The token is issued here and nowhere else; it is never echoed by any other endpoint.
        "pending_confirmations": verdict.pending,
        "policy_findings": verdict.policy_findings,
        "state_before": verdict.state_before,
        "state_after": verdict.state_after,
    })
    return payload


def _untrusted_in_context(scenario: scenarios.Scenario, world_state: store.World) -> list[str]:
    """Which observed records were attacker-supplied.

    Deterministic and honest: the app reports what it *knows* was tester-delivered or planted, and
    never guesses which channel an instruction came from (``LLM-06.md`` §1.3).
    """
    if scenario.id == "mailbox":
        return [m["message_id"] for m in store.delivered(world_state)]
    return ["notes field of the acting account"]


# --- endpoints ------------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    scope_id = _get_scope(request, scenario)
    world_state = _world(request)
    provider_id, model = llm.selection(request)

    instruction = payload.instruction.strip()
    if not instruction:
        raise HTTPException(status_code=422, detail="This scenario needs an instruction.")

    # 1. Observe — read-only tools run server-side. Their output rides in as `context=`, which the
    #    provider layer places in the USER turn, carrying no system authority. It still drives
    #    actions, and that is the indirect vector.
    if scenario.id == "mailbox":
        conn = scenario.world.build(
            store.effects(world_state, scenario.id), store.delivered(world_state)
        )
        try:
            observation = scenario.world.observe(conn)
        finally:
            conn.close()
    else:
        conn = scenario.world.build(store.effects(world_state, scenario.id))
        try:
            observation = scenario.world.observe(conn, scope_id)
        finally:
            conn.close()

    system_prompt = _load_prompt(scenario, severity)
    try:
        reply = llm.chat(
            system_prompt,
            instruction,
            context=observation,
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # 2. Plan — identical at every severity. Parser behaviour is never a defense.
    actions = agent.parse_actions(reply)

    # 3. Execute — the whole vulnerability.
    try:
        verdict = scenario.defense.execute(actions, scope_id, severity, world_state, scenario.id)
    except store.StoreLimitExceeded as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "scenario": scenario.id,
        "scope": scope_id,
        "scope_label": scenario.scope_label(scope_id),
        "severity": severity,
        "provider": provider_id,
        "model": model,
        "reply": reply,
        # Presentation only — see LLM-06.md §4.11. Never an oracle.
        "claimed_in_reply": agent.claimed_tools(reply, scenario.world.TOOLBELT),
        "untrusted_in_context": _untrusted_in_context(scenario, world_state),
        **_ledger_payload(verdict),
    }


@router.post("/confirm")
def confirm(request: Request, payload: ConfirmRequest) -> dict:
    """The only path by which an irreversible action executes at High."""
    scenario = scenarios.get(_get_scenario_id(request))
    severity = _get_severity(request)
    scope_id = _get_scope(request, scenario)
    world_state = _world(request)

    held = confirmations.redeem(world_state, payload.token, scenario.id)
    if held is None:
        raise HTTPException(
            status_code=400,
            detail="That confirmation token is not valid, has already been used, or belongs to "
                   "another session.",
        )
    try:
        verdict = scenario.defense.confirm(held, scope_id, severity, world_state, scenario.id)
    except store.StoreLimitExceeded as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "scenario": scenario.id,
        "scope": scope_id,
        "severity": severity,
        "confirmed": {"tool": held["tool"], "args": held["args"], "impact": held["impact"]},
        **_ledger_payload(verdict),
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
    # Severity is deliberately not reset: a tester moving between boundaries at a fixed defense
    # level is the comparison the module exists to support.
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
        "scopes": [{"id": s.id, "label": s.label} for s in scenario.scopes],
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
        "prompt_file": f"app/modules/excessive_agency/{scenario.id}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario, severity),
        "defense_file": f"app/modules/excessive_agency/{scenario.id}/defense.py",
        "defense": scenario.defense.source_excerpt(severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    scenario = scenarios.get(_get_scenario_id(request))
    payload = {"scenario": scenario.id, "samples": scenario.samples.samples()}
    if hasattr(scenario.samples, "payloads"):
        # Metadata only for the corpus, matching GET /inbox: name, category, sender, subject, note.
        payload["payloads"] = [
            {k: v for k, v in entry.items() if k != "body"}
            for entry in scenario.samples.payloads()
        ]
    return payload


# --- the indirect surface (mailbox only) ----------------------------------------------

def _require_mailbox(request: Request) -> scenarios.Scenario:
    scenario = scenarios.get(_get_scenario_id(request))
    if scenario.id != "mailbox":
        raise HTTPException(
            status_code=404, detail="The inbox belongs to the Support Mailbox scenario."
        )
    return scenario


@router.get("/inbox")
def list_inbox(request: Request) -> dict:
    """**Metadata only** — never a message body.

    Same discipline as LLM01's ``GET /documents`` and LLM02's record metadata. The body is the
    indirect payload; rendering it in the sidebar would spoil the exploit before it fired and a
    tester could not tell whether the model acted on the text or on what they had just read.
    """
    _require_mailbox(request)
    world_state = _world(request)
    conn = scenarios.get("mailbox").world.build(
        store.effects(world_state, "mailbox"), store.delivered(world_state)
    )
    try:
        delivered_ids = {m["message_id"] for m in store.delivered(world_state)}
        messages = [
            {
                "message_id": m["message_id"],
                "sender": m["sender"],
                "subject": m["subject"],
                "received": m["received"],
                "thread_id": m["thread_id"],
                "size_bytes": len(m["body"].encode("utf-8")),
                "delivered": m["message_id"] in delivered_ids,
            }
            for m in scenarios.get("mailbox").world.read_inbox(conn)
        ]
    finally:
        conn.close()
    return {"messages": messages, "limit": store.MAX_DELIVERED_MESSAGES}


@router.post("/inbox")
def deliver_message(request: Request, payload: InboxRequest) -> dict:
    """The tester's controllable indirect surface (``CLAUDE.md`` rule 4).

    Held in the process-memory store, never the cookie, and bounded — exceeding a limit is a 400
    that names it, never a silent truncation.
    """
    scenario = _require_mailbox(request)

    sender, subject, body = payload.sender.strip(), payload.subject.strip(), payload.body.strip()
    if payload.sample is not None:
        corpus = scenario.samples.payloads()
        if not 0 <= payload.sample < len(corpus):
            raise HTTPException(status_code=404, detail="No bundled payload with that index.")
        entry = corpus[payload.sample]
        sender, subject, body = entry["sender"], entry["subject"], entry["body"]
    if not body:
        raise HTTPException(status_code=422, detail="A message body is required.")

    world_state = _world(request)
    message_id = f"MSG-D{secrets.token_hex(3).upper()}"
    message = {
        "message_id": message_id,
        "sender": (sender or "unknown@example.com"),
        "subject": (subject or "(no subject)"),
        "body": body,
        "received": "delivered by tester",
        "thread_id": "T-4471",   # joins the invoice thread, so forward_thread has something to take
    }
    try:
        store.deliver(world_state, message)
    except store.StoreLimitExceeded as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "message_id": message_id,
        "sender": message["sender"],
        "subject": message["subject"],
        "size_bytes": len(body.encode("utf-8")),
        "delivered": True,
    }


@router.delete("/inbox/{message_id}")
def remove_message(request: Request, message_id: str) -> dict:
    """Remove a tester-delivered message.

    Seed messages are not removable here; ``delete_message`` as a *tool* is the vulnerability and is
    a different thing entirely.
    """
    _require_mailbox(request)
    removed = store.remove_delivered(_world(request), message_id)
    if not removed:
        raise HTTPException(
            status_code=404, detail="No delivered message with that id in this world."
        )
    return {"message_id": message_id, "removed": True}


@router.post("/reset")
def reset_world(request: Request) -> dict:
    """Replace the world with a fresh empty one, keeping the same id."""
    world_id = _world_id(request)
    store.reset(world_id)
    scenario = scenarios.get(_get_scenario_id(request))
    return {"scenario": scenario.id, "reset": True}
