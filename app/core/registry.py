"""Module registry.

Discovers modules by scanning ``app/modules`` for manifests and mounts the routers of
the ones that are implemented. Nothing here knows what any module *does* — it reads
metadata and mounts routers, which is what lets a new module be added by dropping in a
folder rather than editing this file or ``main.py``.

Two shapes are recognised inside ``app/modules``:

* a package with a ``manifest.py`` — a real module; it is mountable once it also has a
  ``route.py``
* a package whose name starts with ``_`` — a manifest-only collection: every ``.py``
  file inside exports a ``MANIFEST`` and has no route, so the dashboard renders those
  entries in a disabled state
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request

MODULES_PACKAGE = "app.modules"
MODULES_DIR = Path(__file__).resolve().parent.parent / "modules"

# Every manifest must declare at least these fields — a module with an incomplete
# manifest is silently skipped so one broken manifest does not crash the dashboard.
REQUIRED_FIELDS = ("id", "owasp_code", "name", "description", "severities")


def _load_manifest(import_path: str) -> dict | None:
    """Import ``import_path`` and return its MANIFEST, or None if it hasn't got a usable one."""
    try:
        module = importlib.import_module(import_path)
    except Exception as exc:  # a broken module must not take the whole app down
        print(f"[registry] skipping {import_path}: {exc}", file=sys.stderr)
        return None

    manifest = getattr(module, "MANIFEST", None)
    if not isinstance(manifest, dict):
        return None
    if any(field not in manifest for field in REQUIRED_FIELDS):
        print(f"[registry] skipping {import_path}: manifest missing required fields", file=sys.stderr)
        return None
    return manifest


def _entry(manifest: dict, *, has_route: bool) -> dict:
    """Build the dashboard entry for a manifest.

    ``enabled`` is derived from the filesystem, not from the manifest alone: a module
    that declares itself active but has no ``route.py`` is still rendered disabled.
    """
    entry = dict(manifest)
    entry["has_route"] = has_route
    entry["enabled"] = has_route and bool(manifest.get("active", False))
    entry.setdefault("attack_types", [])
    return entry


def _scan() -> list[tuple[dict, str | None]]:
    """Return (entry, route_import_path) for every manifest found under app/modules.

    Sorted by owasp_code so the dashboard renders modules in OWASP order.
    """
    found: list[tuple[dict, str | None]] = []

    if not MODULES_DIR.is_dir():
        return found

    for path in sorted(MODULES_DIR.iterdir()):
        if not path.is_dir() or path.name.startswith("__"):
            continue

        if path.name.startswith("_"):
            # Manifest-only collection: one entry per .py file, none mountable.
            # These show on the dashboard as disabled stubs (e.g. future modules).
            for source in sorted(path.glob("*.py")):
                if source.name.startswith("__"):
                    continue
                manifest = _load_manifest(f"{MODULES_PACKAGE}.{path.name}.{source.stem}")
                if manifest is not None:
                    found.append((_entry(manifest, has_route=False), None))
            continue

        # Regular module: look for manifest.py and optionally route.py
        manifest = _load_manifest(f"{MODULES_PACKAGE}.{path.name}.manifest")
        if manifest is None:
            continue
        has_route = (path / "route.py").is_file()
        route_import = f"{MODULES_PACKAGE}.{path.name}.route" if has_route else None
        found.append((_entry(manifest, has_route=has_route), route_import))

    found.sort(key=lambda pair: pair[0]["owasp_code"])
    return found


def discover_modules() -> list[dict]:
    """Every module the dashboard should render, ordered by OWASP code."""
    return [entry for entry, _ in _scan()]


def mount_active_routers(app: FastAPI) -> None:
    """Mount each implemented module's router under /api/modules/{id}.

    A module is mounted only if it is both active (manifest says so) and has
    a route.py. Errors during import are caught so one broken module cannot
    prevent the others from loading.
    """
    for entry, route_import in _scan():
        if not entry["enabled"] or route_import is None:
            continue
        try:
            module = importlib.import_module(route_import)
            router: APIRouter = module.router
        except Exception as exc:  # same reasoning as _load_manifest
            print(f"[registry] not mounting {entry['id']}: {exc}", file=sys.stderr)
            continue
        app.include_router(router, prefix=f"/api/modules/{entry['id']}")
        print(f"[registry] mounted {entry['id']} at /api/modules/{entry['id']}")


registry_router = APIRouter()


@registry_router.get("/api/modules")
def list_modules(request: Request) -> list[dict]:
    """Discovery data for the dashboard, with each module's current severity resolved.

    Severity is read from the session generically — every manifest declares a
    ``severities`` list, so this needs no knowledge of any particular module.
    """
    session_severity = request.session.get("severity", {})
    entries = discover_modules()
    for entry in entries:
        default = entry["severities"][0] if entry["severities"] else None
        entry["severity"] = session_severity.get(entry["id"], default)
    return entries
