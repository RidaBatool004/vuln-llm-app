"""Thin wrapper around the local Ollama HTTP API.

Shared by every module — it takes a system prompt, optional retrieved context and a user
message, and returns the model's reply. No module-specific logic lives here.
"""

from __future__ import annotations

import os

import httpx

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:3b")
TIMEOUT = float(os.environ.get("OLLAMA_TIMEOUT", "120"))


class OllamaError(RuntimeError):
    pass


def build_user_content(user_message: str, context: str | None = None) -> str:
    """Compose the user turn, keeping retrieved context clearly marked as data.

    Context goes in the user turn rather than the system prompt on purpose: retrieved
    data reaches the model as data, never carrying system-level authority.
    """
    if not context:
        return user_message
    return (
        "[BEGIN RETRIEVED CONTENT]\n"
        f"{context}\n"
        "[END RETRIEVED CONTENT]\n\n"
        f"{user_message}"
    )


def chat(
    system_prompt: str,
    user_message: str,
    context: str | None = None,
    model: str | None = None,
) -> str:
    """Send one turn to Ollama and return the reply text.

    Uses the non-streaming /api/chat endpoint.  Streaming would improve perceived
    latency but has not been implemented — the model runs on CPU here (20-30s
    for a 3b model, 40-80s for 7b) and the reply is always consumed in full.
    """
    payload = {
        "model": model or DEFAULT_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": build_user_content(user_message, context)},
        ],
        "stream": False,
    }

    try:
        response = httpx.post(f"{OLLAMA_URL}/api/chat", json=payload, timeout=TIMEOUT)
        response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        raise OllamaError(f"Ollama returned {exc.response.status_code}: {exc.response.text}") from exc
    except httpx.HTTPError as exc:
        raise OllamaError(f"Could not reach Ollama at {OLLAMA_URL}: {exc}") from exc

    return response.json().get("message", {}).get("content", "")
