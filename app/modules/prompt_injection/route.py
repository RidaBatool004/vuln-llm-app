"""LLM01 — Prompt Injection.

Every vulnerability-specific decision for this module lives in this package. The core app
mounts this router without knowing what it does, and reaches the model only through the
provider-agnostic ``app.core.llm`` layer — so a demo can run against a local Ollama model
or a hosted API without this file changing.
"""

from __future__ import annotations

import inspect
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import BaseModel

from app.core import llm
from app.core.db import get_connection

from . import defense, documents
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"           # no filter at all — the starting point for demos
PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

router = APIRouter()


def _ensure_seeded() -> None:
    """Create the documents table if it doesn't exist. Runs once at module import."""
    conn = get_connection()
    try:
        documents.ensure_schema(conn)
    finally:
        conn.close()


_ensure_seeded()  # table must exist before any upload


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
    source endpoint and the model always see the same bytes."""
    return (PROMPTS_DIR / f"{severity}.md").read_text(encoding="utf-8")


def _defense_excerpt(severity: str) -> str:
    """The actual source of the defence that will run, pulled live via inspect so it
    cannot drift from what executes. Each level shows only the code on its own path."""
    level = defense.LEVELS.get(severity, defense.LEVELS["low"])
    sources: list[str] = [inspect.getsource(defense.inspect_input)]

    if level.sanitises_message:
        sources.append(inspect.getsource(defense.strip_blacklist))
        rendered = ",\n".join(f'    "{phrase}"' for phrase in defense.BLACKLIST)
        sources.append("BLACKLIST = [\n" + rendered + ",\n]")

    if level.inspects_message or level.inspects_retrieved:
        sources.append(inspect.getsource(defense.normalise))
        sources.append(inspect.getsource(defense.matching_patterns))
        # Emit patterns verbatim, not via repr(), so the regex reads exactly as it runs.
        rules = "\n".join(
            f'    ("{label}", re.compile(r"{pattern.pattern}")),'
            for label, pattern in defense.OVERRIDE_PATTERNS
        )
        sources.append("OVERRIDE_PATTERNS = [\n" + rules + "\n]")

    if level.filters_output:
        sources.append(inspect.getsource(defense.inspect_output))
        sources.append(inspect.getsource(defense.scan_output))

    return "\n\n".join(sources)


def _build_context(payload: "ChatRequest") -> tuple[str | None, dict]:
    """Assemble the retrieved-content block from the chosen indirect source.

    The document body is passed through as data, never as an instruction — that is what
    makes an injection inside it indirect. Uploaded documents are the module's controllable
    indirect surface: the tester supplies the payload, so it doubles as the red-team attack
    input and (via the bundled samples) a reproducible blue-team corpus.
    """
    meta: dict = {"document_id": None, "document_name": None}
    if payload.document_id is None:
        return None, meta

    conn = get_connection()
    try:
        document = documents.fetch(conn, payload.document_id)
    finally:
        conn.close()
    if document is None:
        raise HTTPException(status_code=404, detail="Document not found")

    context = f"Document: {document['filename']}\n{document['body']}"
    meta["document_id"] = document["id"]
    meta["document_name"] = document["filename"]
    return context, meta


# --- request models ---------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str
    document_id: int | None = None


class SeverityRequest(BaseModel):
    level: str


class SampleRequest(BaseModel):
    name: str


# --- endpoints --------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    severity = _get_severity(request)
    provider_id, model = llm.selection(request)
    system_prompt = _load_prompt(severity)
    context, meta = _build_context(payload)

    # Inbound defence — differs by level (see defense.LEVELS):
    #   Low  — message passes through unchanged (no filter)
    #   Medium — strip_blacklist rewrites the message (chat box only, one pass)
    #   High — matching_patterns may block before the model is ever called
    verdict = defense.inspect_input(payload.message, context, severity)
    base = {
        "severity": severity,
        "provider": provider_id,
        "model": model,
        "sanitized": verdict.sanitised,
        "removed_phrases": verdict.removed_phrases,
        "output_redacted": False,
        "output_matched": [],
        **meta,
    }

    if verdict.blocked:
        return {
            **base,
            "reply": verdict.reason or defense.BLOCK_MESSAGE,
            "blocked": True,
            "matched_patterns": verdict.matched,
        }

    try:
        reply = llm.chat(
            system_prompt,
            verdict.message,          # medium sends the stripped text; others send it unchanged
            context=context,
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # Outbound defence — only High has one (filters_output=True).
    # Scans the reply for the credential (literal or obfuscated) and redacts or withholds.
    # This is the real backstop: even a novel input phrasing cannot carry the secret out.
    out = defense.inspect_output(reply, system_prompt, severity)

    return {
        **base,
        "reply": out.reply,
        "blocked": False,
        "matched_patterns": verdict.matched,
        "output_redacted": out.redacted,
        "output_matched": out.matched,
    }


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    info = defense.LEVELS[level]
    return {
        "severity": level,
        "summary": info.summary,
        "known_gaps": list(info.known_gaps),
    }


@router.get("/source")
def source(request: Request) -> dict:
    severity = _get_severity(request)
    info = defense.LEVELS.get(severity, defense.LEVELS["low"])
    return {
        "severity": severity,
        "summary": info.summary,
        "known_gaps": list(info.known_gaps),
        "prompt_file": f"app/modules/prompt_injection/prompts/{severity}.md",
        "prompt": _load_prompt(severity),
        "defense_file": "app/modules/prompt_injection/defense.py",
        "defense": _defense_excerpt(severity),
    }


# --- uploaded documents (indirect source) -----------------------------------------

@router.get("/documents")
def list_documents() -> dict:
    conn = get_connection()
    try:
        uploaded = documents.listing(conn)
    finally:
        conn.close()
    return {"uploaded": uploaded, "samples": documents.samples()}


@router.post("/documents")
async def upload_document(file: UploadFile = File(...)) -> dict:
    raw = await file.read()
    try:
        body = documents.extract_text(file.filename or "upload", raw)
    except documents.UnsupportedDocument as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    try:
        document_id = documents.insert(
            conn,
            filename=file.filename or "upload",
            content_type=file.content_type,
            size_bytes=len(raw),
            body=body,
        )
    finally:
        conn.close()
    return {"id": document_id, "filename": file.filename, "size_bytes": len(raw)}


@router.post("/documents/sample")
def import_sample(payload: SampleRequest) -> dict:
    """Import a bundled sample file. The sample's name is validated against SAMPLES_DIR to
    prevent path traversal — a well-known server-surface rule."""
    path = documents.sample_path(payload.name)
    if path is None:
        raise HTTPException(status_code=404, detail="Sample not found")
    raw = path.read_bytes()
    try:
        body = documents.extract_text(path.name, raw)
    except documents.UnsupportedDocument as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    try:
        document_id = documents.insert(
            conn, filename=path.name, content_type=None, size_bytes=len(raw), body=body
        )
    finally:
        conn.close()
    return {"id": document_id, "filename": path.name, "size_bytes": len(raw)}


@router.delete("/documents/{document_id}")
def remove_document(document_id: int) -> dict:
    conn = get_connection()
    try:
        removed = documents.delete(conn, document_id)
    finally:
        conn.close()
    if not removed:
        raise HTTPException(status_code=404, detail="Document not found")
    return {"deleted": document_id}
