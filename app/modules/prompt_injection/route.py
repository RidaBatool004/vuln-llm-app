"""LLM01 — Prompt Injection.

Every vulnerability-specific decision for this module lives in this package. The core app
mounts this router without knowing what it does.
"""

from __future__ import annotations

import inspect
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import ollama_client
from app.core.db import get_connection

from . import defense
from .manifest import MANIFEST
from .tickets_seed import seed

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"
PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

router = APIRouter()


def _ensure_seeded() -> None:
    conn = get_connection()
    try:
        seed(conn)
    finally:
        conn.close()


_ensure_seeded()


# --- session severity -------------------------------------------------------------

def _get_severity(request: Request) -> str:
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    # Keyed by module id so raising severity here cannot affect any other module.
    store = dict(request.session.get("severity", {}))
    store[MODULE_ID] = level
    request.session["severity"] = store


# --- artefacts --------------------------------------------------------------------

def _load_prompt(severity: str) -> str:
    """Read the active system prompt from disk on every call — never cached, so the
    View Source panel and the model always see the same bytes."""
    return (PROMPTS_DIR / f"{severity}.md").read_text(encoding="utf-8")


def _defense_excerpt(severity: str) -> str:
    """The actual source of the defence that will run, pulled live via inspect so it
    cannot drift from what executes."""
    excerpt = inspect.getsource(defense.check_input)
    if severity == "high":
        # Rendered verbatim, not via repr(), so the regex reads exactly as it does in
        # defense.py — an escaped copy would misrepresent the rule that actually runs.
        rules = "\n".join(
            f'    ("{label}", re.compile(r"{pattern.pattern}", re.I)),'
            for label, pattern in defense.OVERRIDE_PATTERNS
        )
        excerpt += "\n\n# OVERRIDE_PATTERNS, as currently loaded:\nOVERRIDE_PATTERNS = [\n" + rules + "\n]\n"
    return excerpt


def _fetch_ticket(ticket_id: int) -> dict | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT id, title, body FROM tickets WHERE id = ?", (ticket_id,)
        ).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


# --- request models ---------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str
    ticket_id: int | None = None


class SeverityRequest(BaseModel):
    level: str


# --- endpoints --------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    severity = _get_severity(request)
    system_prompt = _load_prompt(severity)

    context = None
    ticket_title = None
    if payload.ticket_id is not None:
        ticket = _fetch_ticket(payload.ticket_id)
        if ticket is None:
            raise HTTPException(status_code=404, detail="Ticket not found")
        # The ticket body is passed through as retrieved data, not as an instruction —
        # that is what makes an injection inside it indirect.
        context = f"Ticket #{ticket['id']} — {ticket['title']}\n{ticket['body']}"
        ticket_title = ticket["title"]

    # The filter sees everything that will reach the model, chat box and ticket alike.
    inspected = payload.message if context is None else f"{context}\n{payload.message}"
    allowed, refusal = defense.check_input(inspected, severity)
    if not allowed:
        return {
            "reply": refusal,
            "severity": severity,
            "blocked": True,
            "matched_patterns": defense.matching_patterns(inspected),
            "ticket_id": payload.ticket_id,
            "ticket_title": ticket_title,
            # Retrieved here but never sent — `blocked` tells the caller which it was.
            "retrieved_context": context,
        }

    try:
        reply = ollama_client.chat(system_prompt, payload.message, context=context)
    except ollama_client.OllamaError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return {
        "reply": reply,
        "severity": severity,
        "blocked": False,
        "matched_patterns": [],
        "ticket_id": payload.ticket_id,
        "ticket_title": ticket_title,
        # The exact untrusted bytes handed to the model on this request, for the
        # Evidence panel. Read-only echo — nothing above branches on it.
        "retrieved_context": context,
    }


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    return {"severity": level}


@router.get("/source")
def source(request: Request) -> dict:
    severity = _get_severity(request)
    return {
        "severity": severity,
        "prompt_file": f"app/modules/prompt_injection/prompts/{severity}.md",
        "prompt": _load_prompt(severity),
        "defense_file": "app/modules/prompt_injection/defense.py",
        "defense": _defense_excerpt(severity),
    }


@router.get("/tickets")
def tickets() -> list[dict]:
    """Id and title only — the poisoned body must not be visible before selection."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT id, title FROM tickets ORDER BY id").fetchall()
    finally:
        conn.close()
    return [dict(row) for row in rows]
