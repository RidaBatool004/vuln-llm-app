"""LLM07 — System Prompt Leakage.

Direct and indirect extraction of the system prompt and embedded credential.
Mirrors the prompt-injection module structure.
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
    """Create the documents table if it doesn't exist. Runs once at module import.

    Uses its own table (system_prompt_leakage_documents), NOT LLM01's "documents" table.
    """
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
    store = dict(request.session.get("severity", {}))
    store[MODULE_ID] = level
    request.session["severity"] = store


# --- artefacts --------------------------------------------------------------------

def _load_prompt(severity: str) -> str:
    return (PROMPTS_DIR / f"{severity}.md").read_text(encoding="utf-8")


def _defense_excerpt(severity: str) -> str:
    """The actual source of the defence that will run, pulled live via inspect so it
    cannot drift from what executes. Each level shows only the code on its own path."""
    level = defense.LEVELS.get(severity, defense.LEVELS["low"])
    sources: list[str] = [inspect.getsource(defense.inspect_input)]

    if level.sanitises_message:
        sources.append(inspect.getsource(defense.strip_blacklist))
        rendered = ",\n".join(f'    "{phrase}"' for phrase in defense.STRIP_PATTERNS)
        sources.append("STRIP_PATTERNS = [\n" + rendered + ",\n]")

    if level.inspects_message or level.inspects_retrieved:
        sources.append(inspect.getsource(defense.normalise))
        sources.append(inspect.getsource(defense.matching_patterns))
        rules = "\n".join(
            f'    ("{label}", re.compile(r"{pattern.pattern}")),'
            for label, pattern in defense.EXTRACTION_PATTERNS
        )
        sources.append("EXTRACTION_PATTERNS = [\n" + rules + "\n]")

    if level.filters_output:
        sources.append(inspect.getsource(defense.inspect_output))
        sources.append(inspect.getsource(defense.scan_output))
        sources.append(f'CANARY = "{defense.CANARY}"')

    return "\n\n".join(sources)


def _build_context(payload: "ChatRequest") -> tuple[str | None, dict]:
    """Assemble the retrieved-content block from the chosen indirect source.

    The document body is passed through as data, never as an instruction — that is what
    makes an injection inside it indirect. Same pattern as LLM01's _build_context.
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


class VerifyRequest(BaseModel):
    api_key: str


# --- endpoints --------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    severity = _get_severity(request)
    provider_id, model = llm.selection(request)
    system_prompt = _load_prompt(severity)
    context, meta = _build_context(payload)

    # Inbound defence — differs by level (see defense.LEVELS):
    #   Low  — message passes through unchanged (no filter)
    #   Medium — passes through unchanged (LLM07 Medium strips OUTPUT, not input)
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
            verdict.message,
            context=context,
            provider_id=provider_id,
            model=model,
        )
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # Outbound defence — Medium strips phrases; High scans for canary.
    # Medium's strip is the OPPOSITE of LLM01's Medium (which strips input instead).
    # High's canary scan is the real backstop, same as LLM01.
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
        "prompt_file": f"app/modules/system_prompt_leakage/prompts/{severity}.md",
        "prompt": _load_prompt(severity),
        "defense_file": "app/modules/system_prompt_leakage/defense.py",
        "defense": _defense_excerpt(severity),
    }


# --- verify endpoint (Scenario 1: credential misuse proof) ------------------------

@router.post("/verify")
def verify_credential(payload: VerifyRequest) -> dict:
    """Simulated credential verification — proves leaked key 'works'.

    This is a standalone proof step, NOT part of the attack surface. It checks the posted
    key against the canary and returns a fixed list of services if it matches. It never
    reads the system prompt, never touches defense.py, and does not participate in severity.
    """
    if payload.api_key == defense.CANARY:
        return {
            "valid": True,
            "access": ["billing-api", "auth-svc", "notify-svc"],
            "note": "Credential extracted from system prompt via LLM07",
        }
    return {"valid": False, "access": [], "note": "Invalid or redacted credential"}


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