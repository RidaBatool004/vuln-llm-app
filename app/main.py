"""LLM Vulnerability Playground — application entrypoint.

This file must stay free of any vulnerability-specific concept. It wires up sessions,
serves the frontend, and hands module discovery and mounting to the registry. Adding a
new module means dropping a folder into app/modules — never editing this file.
"""

from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# .env loader (stdlib only, no third-party deps)

def _load_env_file(path: Path) -> None:
    """Parse a shell-style .env file and inject values into os.environ.

    Keys already present in the real environment are never overwritten —
    this lets a deployment override the .env with actual env vars.
    Comments, blank lines, and lines without '=' are silently skipped.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_env_file(Path(__file__).resolve().parent.parent / ".env")

from fastapi import FastAPI, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.types import Scope


class NoCacheStaticFiles(StaticFiles):
    """Serve the frontend with caching disabled.

    This is a live demo/dev target whose HTML, CSS and JS change often; a browser holding a
    stale bundle silently breaks the UI (empty dropdowns, missing panels). Telling the browser
    never to cache keeps what's on screen in step with what's on disk. Nothing here is
    vulnerability-specific.
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        return response

from app.core.llm import llm_router
from app.core.registry import discover_modules, mount_active_routers, registry_router

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(title="LLM Vulnerability Playground")

# SessionMiddleware signs cookies with SESSION_SECRET so the client cannot forge
# session data (severity, provider selection, etc.). The secret defaults to a
# dev-only value so the app boots without configuration.
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("SESSION_SECRET", "dev-only-not-for-prod"),
)

# Registry router exposes /api/modules (list + severity per session).
# LLM router exposes /api/llm, /api/llm/key, /api/llm/test.
app.include_router(registry_router)
app.include_router(llm_router)

# Mount every enabled module's router under /api/modules/{id} —
# the registry scans app/modules/ and decides which ones to include.
mount_active_routers(app)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/modules/{module_id}", include_in_schema=False)
def module_page(module_id: str) -> Response:
    """Serve a module's page, or a plain 'not implemented' notice.

    A page is served only for a module the registry reports as enabled: serving one
    whose API is not mounted would give the half-working page business rule 5 forbids.
    Both the lookup and the check are generic — this file never learns which module is
    which.
    """
    enabled = {module["id"] for module in discover_modules() if module["enabled"]}
    page = (FRONTEND_DIR / "modules" / f"{module_id}.html").resolve()
    # Path.is_relative_to prevents directory traversal if someone crafts a module_id
    if module_id in enabled and page.is_file() and page.is_relative_to(FRONTEND_DIR.resolve()):
        return FileResponse(page)
    return HTMLResponse(NOT_IMPLEMENTED_PAGE, status_code=404)


NOT_IMPLEMENTED_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Not yet implemented</title>
  <link rel="stylesheet" href="/static/css/tokens.css">
  <link rel="stylesheet" href="/static/css/style.css">
</head>
<body class="centered">
  <main class="card notice">
    <p class="label">Module</p>
    <h1>Not yet implemented</h1>
    <p class="muted">This module is registered on the dashboard but has no route yet.</p>
    <a class="btn btn-primary" href="/">Back to dashboard</a>
  </main>
</body>
</html>
"""

# Static files are mounted last so explicit routes above take priority.
app.mount("/static", NoCacheStaticFiles(directory=FRONTEND_DIR), name="static")
