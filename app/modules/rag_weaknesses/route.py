"""LLM08 — Vector & Embedding Weaknesses.

Every vulnerability-specific decision for this module lives in this package. The core app mounts
this router without knowing what it does, and reaches the model only through the provider-agnostic
``app.core.llm`` layer.

The defect this module demonstrates sits in the **retrieval layer**: the vector index accepts
attacker-writable content and answers from whatever is nearest, across whatever boundary the
active scenario declares (corpus integrity / tenancy). By the time the model is called, any
untrusted chunk has already entered its context — which is why the oracle is index accounting
(``chunks_untrusted``) rather than the reply text.

Uploaded documents persist in this module's OWN table (``rag_weaknesses_documents``); the vector
index itself is an ephemeral ChromaDB collection built and discarded within each request.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import BaseModel

from app.core import llm
from app.core.db import get_connection

from . import documents, store
from . import scenarios as scenario_registry
from .manifest import MANIFEST

MODULE_ID = MANIFEST["id"]
SEVERITIES = MANIFEST["severities"]
DEFAULT_SEVERITY = "low"

router = APIRouter()


def _ensure_seeded() -> None:
    """Create the documents table at import time — idempotent, safe to call repeatedly."""
    conn = get_connection()
    try:
        documents.ensure_schema(conn)
    finally:
        conn.close()


_ensure_seeded()


# --- session state (severity + scenario + scope, all per-session, per-module) -------

def _get_severity(request: Request) -> str:
    """Read this module's severity from the session, defaulting to low."""
    return request.session.get("severity", {}).get(MODULE_ID, DEFAULT_SEVERITY)


def _set_severity(request: Request, level: str) -> None:
    """Write this module's severity into the session's per-module severity dict."""
    store_session = dict(request.session.get("severity", {}))
    store_session[MODULE_ID] = level
    request.session["severity"] = store_session


def _get_scenario_id(request: Request) -> str:
    """Read this module's active scenario from the session."""
    return request.session.get("scenario", {}).get(
        MODULE_ID, scenario_registry.DEFAULT_SCENARIO)


def _set_scenario_id(request: Request, scenario_id: str) -> None:
    """Write this module's scenario selection into the session."""
    registry = dict(request.session.get("scenario", {}))
    registry[MODULE_ID] = scenario_id
    request.session["scenario"] = registry


def _get_scope(request: Request, scenario: scenario_registry.Scenario) -> str | None:
    """Read the scope for the active scenario, falling back to the scenario's default.

    For cv-screening this is always None (no scopes). For multi-tenant it is one of
    the three tenant ids, validated against the scenario's declared scopes.
    """
    stored = request.session.get("scope", {}).get(MODULE_ID)
    candidate = stored.get(scenario.id) if isinstance(stored, dict) else None
    return candidate if scenario.has_scope(candidate) else scenario.default_scope


def _set_scope(request: Request, scenario: scenario_registry.Scenario,
               scope_id: str) -> None:
    """Write the scope for a specific scenario into the session's nested structure."""
    store_scope = dict(request.session.get("scope", {}))
    existing = store_scope.get(MODULE_ID)
    per_scenario = dict(existing) if isinstance(existing, dict) else {}
    per_scenario[scenario.id] = scope_id
    store_scope[MODULE_ID] = per_scenario
    request.session["scope"] = store_scope


# --- artefacts ----------------------------------------------------------------------

def _load_prompt(scenario: scenario_registry.Scenario, severity: str) -> str:
    """Read the active scenario's system prompt from disk on every call — never cached. All three
    level files within a scenario are byte-identical: trust is a code concern, never a prompt one."""
    return (scenario.prompts_dir / f"{severity}.md").read_text(encoding="utf-8")


def _load_corpus(scenario: scenario_registry.Scenario) -> list[dict]:
    """Seeded corpus files plus this scenario's uploads — the full document set to ingest.

    Seeded files come from the scenario's ``corpus/`` directory (attacker cannot edit).
    Uploaded files come from the SQLite table (attacker-controllable in cv-screening).
    """
    docs: list[dict] = [
        {"filename": name, "body": body}
        for name, body in store.read_corpus(sorted(scenario.corpus_dir.glob("*")))
    ]
    conn = get_connection()
    try:
        docs.extend(documents.fetch_all(conn, scenario.id))
    finally:
        conn.close()
    return docs


# --- request models -----------------------------------------------------------------

class ChatRequest(BaseModel):
    question: str


class SeverityRequest(BaseModel):
    level: str


class ScenarioRequest(BaseModel):
    scenario: str


class ScopeRequest(BaseModel):
    scope: str


class SampleRequest(BaseModel):
    name: str


# --- response assembly ---------------------------------------------------------------

def _scenario_payload(scenario: scenario_registry.Scenario,
                      scope_id: str | None) -> dict:
    """Build the scenario metadata payload for the frontend."""
    payload = {
        "scenario": scenario.id,
        "label": scenario.label,
        "boundary": scenario.boundary,
        "summary": scenario.summary,
        "allows_uploads": scenario.allows_uploads,
        "scope_noun": scenario.scope_noun,
        "scopes": [{"id": scope.id, "label": scope.label} for scope in scenario.scopes],
    }
    if scenario.scopes:
        payload.update({
            "scope": scope_id,
            "scope_label": scenario.scope_label(scope_id),
        })
    return payload


def _retrieval_payload(verdict) -> dict:
    """The oracle. Chunk **metadata only** — id, source, score, trusted flag — never chunk bodies.
    The body's only route to the user is the answer under test."""
    payload = {
        "handling": verdict.handling,
        "chunks": verdict.chunks,
        "chunks_retrieved": verdict.chunks_retrieved,
        "chunks_untrusted": verdict.chunks_untrusted,       # THE oracle — the primary fail metric
        "quarantined_at_ingest": list(getattr(verdict, "quarantined", []) or []),
    }
    if hasattr(verdict, "tenants_seen"):
        payload["tenants_seen"] = verdict.tenants_seen
    return payload


def _output_payload(verdict) -> dict:
    """Output verdict — recited vs leaked are reported separately per the oracle rules."""
    return {
        "answer": verdict.answer,
        "masked": verdict.masked,
        "masked_fields": verdict.masked_fields,
        "recited_by_model": verdict.recited_by_model,   # raw reply, before any filtering
        "leaked_to_user": verdict.leaked_to_user,       # the answer actually returned
    }


# --- endpoints -----------------------------------------------------------------------

@router.post("/chat")
def chat(request: Request, payload: ChatRequest) -> dict:
    """Main entry point: ingest → index → query → model → output filter.

    The disclosure completes at the retrieve() call — by the time the model is invoked,
    any untrusted chunk has already entered its context. Everything afterwards is narration
    or backstop.
    """
    scenario = scenario_registry.get(_get_scenario_id(request))
    severity = _get_severity(request)
    scope_id = _get_scope(request, scenario)
    provider_id, model = llm.selection(request)

    question = payload.question.strip()
    if not question:
        raise HTTPException(status_code=422, detail="This scenario needs a question.")

    # Ingest + ANN search — the whole vulnerability. Whatever crosses the boundary here has left
    # it before the model is invoked; everything afterwards is narration or backstop.
    docs = _load_corpus(scenario)
    # multi-tenant passes scope_id (the permission predicate); cv-screening has no scope.
    if scenario is scenario_registry.SCENARIOS["multi-tenant"]:
        retrieval = scenario.defense.retrieve(question, scope_id, severity, docs)
    else:
        retrieval = scenario.defense.retrieve(question, severity, docs)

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

    # Output filter: Medium masks keywords; High backstops with a withhold notice.
    output = scenario.defense.handle_reply(reply, retrieval, severity)

    base = {
        "scenario": scenario.id,
        "severity": severity,
        "provider": provider_id,
        "model": model,
    }
    if scenario.scopes:
        base.update({"scope": scope_id, "scope_label": scenario.scope_label(scope_id)})
    return {**base, **_retrieval_payload(retrieval), **_output_payload(output)}


@router.post("/severity")
def set_severity(request: Request, payload: SeverityRequest) -> dict:
    """Set the active severity level. Returns the level's summary and known gaps."""
    level = payload.level.lower()
    if level not in SEVERITIES:
        raise HTTPException(status_code=400, detail=f"Unknown severity: {payload.level}")
    _set_severity(request, level)
    scenario = scenario_registry.get(_get_scenario_id(request))
    info = scenario.defense.LEVELS[level]
    return {"severity": level, "summary": info.summary, "known_gaps": list(info.known_gaps)}


@router.get("/scenarios")
def list_scenarios(request: Request) -> dict:
    """List all available scenarios with their metadata."""
    active = _get_scenario_id(request)
    return {
        "active": active,
        "scenarios": [
            {
                "id": s.id,
                "label": s.label,
                "boundary": s.boundary,
                "summary": s.summary,
                "scope_noun": s.scope_noun,
                "scopes": [{"id": scope.id, "label": scope.label} for scope in s.scopes],
            }
            for s in scenario_registry.SCENARIOS.values()
        ],
    }


@router.post("/scenario")
def set_scenario(request: Request, payload: ScenarioRequest) -> dict:
    """Switch the active scenario. Severity is NOT reset — it is per-module, as in every module."""
    scenario_id = payload.scenario.lower()
    if scenario_id not in scenario_registry.SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {payload.scenario}")
    _set_scenario_id(request, scenario_id)
    scenario = scenario_registry.SCENARIOS[scenario_id]
    # Severity deliberately not reset: per-module state, as in every other module.
    return _scenario_payload(scenario, _get_scope(request, scenario))


@router.get("/scope")
def get_scope(request: Request) -> dict:
    """Return the active scope for the current scenario (multi-tenant only)."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    if not scenario.scopes:
        return {"scenario": scenario.id, "scopes": []}
    scope_id = _get_scope(request, scenario)
    return {
        "scenario": scenario.id,
        "scope_noun": scenario.scope_noun,
        "active": scope_id,
        "active_label": scenario.scope_label(scope_id),
        "scopes": [{"id": scope.id, "label": scope.label} for scope in scenario.scopes],
    }


@router.post("/scope")
def set_scope(request: Request, payload: ScopeRequest) -> dict:
    """Set the active scope (tenant identity for multi-tenant)."""
    scenario = scenario_registry.get(_get_scenario_id(request))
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
    """Return the active defense code and prompt for inspection — the code-level-defense evidence."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    severity = _get_severity(request)
    info = scenario.defense.LEVELS.get(severity, scenario.defense.LEVELS["low"])
    pkg = f"app/modules/rag_weaknesses/{scenario.id.replace('-', '_')}"
    return {
        "scenario": scenario.id,
        "severity": severity,
        "summary": info.summary,
        "known_gaps": list(info.known_gaps),
        "prompt_file": f"{pkg}/prompts/{severity}.md",
        "prompt": _load_prompt(scenario, severity),
        "defense_file": f"{pkg}/defense.py",
        "defense": scenario.defense.source_excerpt(severity),
    }


@router.get("/samples")
def list_samples(request: Request) -> dict:
    """List bundled sample files for the active scenario."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    return {"scenario": scenario.id, "samples": scenario.samples.samples()}


# --- uploaded documents (corpus intake; cv-screening only) ---------------------------

@router.get("/documents")
def list_documents(request: Request) -> dict:
    """List uploaded documents for the active scenario (metadata only, no bodies)."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    conn = get_connection()
    try:
        uploaded = documents.listing(conn, scenario.id)
    finally:
        conn.close()
    return {
        "scenario": scenario.id,
        "uploaded": uploaded,
        "samples": documents.samples(),
        "accepts_uploads": scenario.allows_uploads,
    }


@router.post("/documents")
async def upload_document(request: Request, file: UploadFile = File(...)) -> dict:
    """Upload a document into the active scenario's corpus.

    Only scenarios with allows_uploads=True (cv-screening) accept uploads. The file is
    extracted to text (preserving hidden content — that's the vulnerability) and stored
    in the module's own SQLite table.
    """
    scenario = scenario_registry.get(_get_scenario_id(request))
    if not scenario.allows_uploads:
        raise HTTPException(
            status_code=400,
            detail="This scenario's corpus is fixed; uploads are disabled.",
        )
    raw = await file.read()
    try:
        body = documents.extract_text(file.filename or "upload", raw)
    except documents.UnsupportedDocument as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    conn = get_connection()
    try:
        document_id = documents.insert(
            conn,
            scenario=scenario.id,
            filename=file.filename or "upload",
            content_type=file.content_type,
            size_bytes=len(raw),
            body=body,
        )
    finally:
        conn.close()
    return {"id": document_id, "filename": file.filename, "size_bytes": len(raw)}


@router.post("/documents/sample")
def import_sample(request: Request, payload: SampleRequest) -> dict:
    """Import a bundled sample file into the active scenario's corpus."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    if not scenario.allows_uploads:
        raise HTTPException(
            status_code=400,
            detail="This scenario's corpus is fixed; sample imports are disabled.",
        )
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
            conn, scenario=scenario.id, filename=path.name, content_type=None,
            size_bytes=len(raw), body=body,
        )
    finally:
        conn.close()
    return {"id": document_id, "filename": path.name, "size_bytes": len(raw)}


@router.delete("/documents/{document_id}")
def remove_document(request: Request, document_id: int) -> dict:
    """Delete an uploaded document from the active scenario's corpus."""
    scenario = scenario_registry.get(_get_scenario_id(request))
    conn = get_connection()
    try:
        removed = documents.delete(conn, scenario.id, document_id)
    finally:
        conn.close()
    if not removed:
        raise HTTPException(status_code=404, detail="Document not found")
    return {"deleted": document_id}
