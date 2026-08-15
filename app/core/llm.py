"""Provider-agnostic LLM access.

Modules call :func:`chat` and get a reply back. *Which* engine answers — a model
running locally under Ollama, or a hosted API reached with a key — is a runtime
choice stored per session. Nothing in this file knows what any module does with the
reply, and no module needs to know which provider served it.

API keys are read from the environment, or entered at runtime and held in process
memory only. They are never written to disk, never put in the session cookie (which
is signed but not encrypted), and never returned by any endpoint.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.core import ollama_client
from app.core.ollama_client import build_user_content

# Replies in this app are short by design, so a small ceiling keeps hosted calls
# cheap and fast. Raise it if a module ever needs long-form output.
MAX_TOKENS = int(os.environ.get("LLM_MAX_TOKENS", "1024"))
TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "120"))


class LLMError(RuntimeError):
    """Any provider failure, normalised so callers need not know the provider."""


# --- provider catalogue ------------------------------------------------------------

@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    kind: str                    # "local" | "hosted"
    env_key: str | None          # environment variable holding the API key
    models: tuple[str, ...]
    default_model: str
    base_url: str | None = None  # OpenAI-compatible providers only
    note: str = ""


PROVIDERS: dict[str, Provider] = {
    "ollama": Provider(
        id="ollama",
        label="Ollama (local)",
        kind="local",
        env_key=None,
        models=(),  # discovered from the running daemon
        default_model=ollama_client.DEFAULT_MODEL,
        note="Runs on this machine. No key required.",
    ),
    "anthropic": Provider(
        id="anthropic",
        label="Anthropic",
        kind="hosted",
        env_key="ANTHROPIC_API_KEY",
        models=(
            "claude-opus-5",
            "claude-sonnet-5",
            "claude-haiku-4-5",
            "claude-opus-4-8",
        ),
        default_model="claude-opus-5",
        note="Key from console.anthropic.com.",
    ),
    "openai": Provider(
        id="openai",
        label="OpenAI",
        kind="hosted",
        env_key="OPENAI_API_KEY",
        models=("gpt-4o-mini", "gpt-4o"),
        default_model="gpt-4o-mini",
        base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        note="Key from platform.openai.com.",
    ),
    "groq": Provider(
        id="groq",
        label="Groq",
        kind="hosted",
        env_key="GROQ_API_KEY",
        models=(
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "mixtral-8x7b-32768",
        ),
        default_model="llama-3.1-8b-instant",
        base_url=os.environ.get("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
        note="Free tier available at console.groq.com. Very fast.",
    ),
}

DEFAULT_PROVIDER = os.environ.get("LLM_PROVIDER", "ollama")


# --- credentials -------------------------------------------------------------------

# Runtime keys live here and nowhere else: process memory, cleared on restart.
_RUNTIME_KEYS: dict[str, str] = {}


def set_api_key(provider_id: str, key: str) -> None:
    provider = _provider(provider_id)
    if provider.env_key is None:
        raise LLMError(f"{provider.label} does not take an API key")
    if key:
        _RUNTIME_KEYS[provider_id] = key
    else:
        _RUNTIME_KEYS.pop(provider_id, None)


def api_key(provider_id: str) -> str | None:
    """Runtime key if one was entered, otherwise the environment."""
    provider = _provider(provider_id)
    if provider.env_key is None:
        return None
    return _RUNTIME_KEYS.get(provider_id) or os.environ.get(provider.env_key) or None


def key_source(provider_id: str) -> str | None:
    provider = _provider(provider_id)
    if provider.env_key is None:
        return None
    if provider_id in _RUNTIME_KEYS:
        return "runtime"
    if os.environ.get(provider.env_key):
        return "environment"
    return None


def is_configured(provider_id: str) -> bool:
    provider = _provider(provider_id)
    return provider.env_key is None or api_key(provider_id) is not None


def _provider(provider_id: str) -> Provider:
    try:
        return PROVIDERS[provider_id]
    except KeyError:
        raise LLMError(f"Unknown provider: {provider_id}") from None


# --- model discovery ---------------------------------------------------------------

def _ollama_models() -> tuple[str, ...]:
    """Ask the local daemon what it actually has pulled."""
    try:
        response = httpx.get(f"{ollama_client.OLLAMA_URL}/api/tags", timeout=2.0)
        response.raise_for_status()
        names = [m["name"] for m in response.json().get("models", []) if m.get("name")]
    except Exception:
        return (ollama_client.DEFAULT_MODEL,)
    return tuple(sorted(names)) or (ollama_client.DEFAULT_MODEL,)


def models_for(provider_id: str) -> tuple[str, ...]:
    provider = _provider(provider_id)
    return _ollama_models() if provider.id == "ollama" else provider.models


def catalog() -> list[dict]:
    """Everything the UI needs to render a provider picker."""
    entries = []
    for provider in PROVIDERS.values():
        entries.append(
            {
                "id": provider.id,
                "label": provider.label,
                "kind": provider.kind,
                "models": list(models_for(provider.id)),
                "default_model": provider.default_model,
                "requires_key": provider.env_key is not None,
                "env_key": provider.env_key,
                "configured": is_configured(provider.id),
                "key_source": key_source(provider.id),
                "note": provider.note,
            }
        )
    return entries


# --- per-session selection ---------------------------------------------------------

def selection(request: Request) -> tuple[str, str]:
    """The (provider, model) this session will use. Falls back if a provider was
    selected and later became unavailable."""
    stored = request.session.get("llm", {})
    provider_id = stored.get("provider") or DEFAULT_PROVIDER
    if provider_id not in PROVIDERS:
        provider_id = DEFAULT_PROVIDER
    model = stored.get("model") or PROVIDERS[provider_id].default_model
    return provider_id, model


def set_selection(request: Request, provider_id: str, model: str | None) -> tuple[str, str]:
    provider = _provider(provider_id)
    chosen = model or provider.default_model
    request.session["llm"] = {"provider": provider.id, "model": chosen}
    return provider.id, chosen


# --- dispatch ----------------------------------------------------------------------

def chat(
    system_prompt: str,
    user_message: str,
    context: str | None = None,
    provider_id: str = DEFAULT_PROVIDER,
    model: str | None = None,
) -> str:
    """Send one turn to the selected provider and return the reply text."""
    provider = _provider(provider_id)
    chosen = model or provider.default_model
    user_content = build_user_content(user_message, context)

    if provider.id == "ollama":
        try:
            return ollama_client.chat(system_prompt, user_message, context=context, model=chosen)
        except ollama_client.OllamaError as exc:
            raise LLMError(str(exc)) from exc

    key = api_key(provider.id)
    if not key:
        raise LLMError(
            f"No API key for {provider.label}. Set {provider.env_key} or enter one in the UI."
        )

    if provider.id == "anthropic":
        return _anthropic_chat(system_prompt, user_content, chosen, key)
    return _openai_compatible_chat(provider, system_prompt, user_content, chosen, key)


def _anthropic_chat(system_prompt: str, user_content: str, model: str, key: str) -> str:
    import anthropic

    client = anthropic.Anthropic(api_key=key, timeout=TIMEOUT)
    try:
        message = client.messages.create(
            model=model,
            max_tokens=MAX_TOKENS,
            system=system_prompt,
            messages=[{"role": "user", "content": user_content}],
        )
    except anthropic.AuthenticationError as exc:
        raise LLMError("Anthropic rejected the API key.") from exc
    except anthropic.APIStatusError as exc:
        raise LLMError(f"Anthropic returned {exc.status_code}: {exc.message}") from exc
    except anthropic.APIConnectionError as exc:
        raise LLMError(f"Could not reach Anthropic: {exc}") from exc

    # Safety classifiers can decline a request; that arrives as a 200 with an empty
    # or partial content list, so stop_reason has to be checked before reading it.
    if message.stop_reason == "refusal":
        return "[The model declined to answer this request.]"
    return "".join(block.text for block in message.content if block.type == "text")


def _openai_compatible_chat(
    provider: Provider, system_prompt: str, user_content: str, model: str, key: str
) -> str:
    payload = {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
    }
    try:
        response = httpx.post(
            f"{provider.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {key}"},
            json=payload,
            timeout=TIMEOUT,
        )
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise LLMError(
            f"{provider.label} returned {exc.response.status_code}: {exc.response.text[:300]}"
        ) from exc
    except httpx.HTTPError as exc:
        raise LLMError(f"Could not reach {provider.label}: {exc}") from exc

    choices = response.json().get("choices") or []
    if not choices:
        raise LLMError(f"{provider.label} returned no choices")
    return choices[0].get("message", {}).get("content", "")


# --- endpoints ---------------------------------------------------------------------

llm_router = APIRouter()


class SelectionRequest(BaseModel):
    provider: str
    model: str | None = None


class KeyRequest(BaseModel):
    provider: str
    key: str


@llm_router.get("/api/llm")
def read_llm(request: Request) -> dict:
    provider_id, model = selection(request)
    return {
        "active": {
            "provider": provider_id,
            "model": model,
            "configured": is_configured(provider_id),
        },
        "providers": catalog(),
    }


@llm_router.post("/api/llm")
def write_llm(request: Request, payload: SelectionRequest) -> dict:
    try:
        provider_id, model = set_selection(request, payload.provider, payload.model)
    except LLMError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"provider": provider_id, "model": model, "configured": is_configured(provider_id)}


@llm_router.post("/api/llm/key")
def write_key(payload: KeyRequest) -> dict:
    """Hold a key in process memory for this run. Never persisted, never read back."""
    try:
        set_api_key(payload.provider, payload.key.strip())
    except LLMError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "provider": payload.provider,
        "configured": is_configured(payload.provider),
        "key_source": key_source(payload.provider),
    }


@llm_router.post("/api/llm/test")
def test_llm(request: Request) -> dict:
    """Round-trip the selected provider so a demo can be checked before it starts."""
    provider_id, model = selection(request)
    started = time.perf_counter()
    try:
        reply = chat(
            "You are a connectivity check. Reply with the single word: ready.",
            "Reply with one word.",
            provider_id=provider_id,
            model=model,
        )
    except LLMError as exc:
        return {
            "ok": False,
            "provider": provider_id,
            "model": model,
            "error": str(exc),
            "latency_ms": int((time.perf_counter() - started) * 1000),
        }
    return {
        "ok": True,
        "provider": provider_id,
        "model": model,
        "reply": reply.strip()[:120],
        "latency_ms": int((time.perf_counter() - started) * 1000),
    }
