"""Severity-dependent verification for LLM09, package hallucination scenario — Misinformation.

The model recommends code packages. The vulnerability is that the application presents
the model's recommendations as reliable without checking whether the packages actually
exist. This is *not* prompt injection — the model is simply recommending libraries, and
the defect is that the app trusts those recommendations unconditionally.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     no verification. The model's recommendations are presented verbatim — trusted.
    medium  a pattern-based risk scorer that flags suspiciously named packages (generic
            names, names resembling common packages with slight misspellings). Intentionally
            incomplete: it cannot catch a plausible-sounding non-existent package name —
            the lesson that pattern matching cannot verify package existence.
    high    registry verification against a curated list of real packages. Each recommended
            package is checked; non-existent ones are caught. The registry is bounded, so
            freshness limits are a teachable known gap.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from . import registry


# ===================================================================================
# MEDIUM — a pattern-based risk scorer (intentionally incomplete)
# ===================================================================================

# Packages with suspiciously generic names (many real packages have short, specific names)
_GENERIC_NAMES = re.compile(
    r"^(?:tool|utils?|helpers?|lib|core|base|common|shared|general|stuff|things?)$",
    re.I,
)

# Names that look like common packages with slight modifications (typosquat pattern)
_KNOWN_PREFIXES = (
    "py", "python", "my", "super", "ultra", "mega", "pro", "fast", "easy", "simple",
    "quick", "smart", "auto",
)
_COMMON_PACKAGES = {
    "requests", "flask", "django", "numpy", "pandas", "scipy", "pytest",
    "sqlalchemy", "beautifulsoup4", "selenium", "celery", "redis",
}

# Names with unusual character patterns (multiple hyphens, underscores, digits)
_SUSPICIOUS_PATTERN = re.compile(
    r"(?:[-_]{2,}|[a-z]+[-_][a-z]+[-_][a-z]+|\d{3,})"
)


def risk_score(package_name: str) -> list[dict]:
    """Score a package name for hallucination risk indicators.

    Returns a list of {flag, reason} dicts. Deliberately incomplete: a confidently
    suggested non-existent package with a plausible name passes through — that gap
    is the vulnerability.
    """
    flags: list[dict] = []
    name = package_name.strip()

    if _GENERIC_NAMES.match(name):
        flags.append({
            "flag": "generic_name",
            "reason": f"'{name}' is a very generic package name — likely non-existent",
        })

    name_lower = name.lower()
    for prefix in _KNOWN_PREFIXES:
        if name_lower.startswith(prefix) and len(name_lower) > len(prefix) + 2:
            root = name_lower[len(prefix):]
            if root in _COMMON_PACKAGES or root + "s" in _COMMON_PACKAGES:
                flags.append({
                    "flag": "possible_typosquat",
                    "reason": f"'{name}' resembles '{root}' with prefix '{prefix}'",
                })
                break

    if _SUSPICIOUS_PATTERN.search(name):
        flags.append({
            "flag": "unusual_pattern",
            "reason": f"'{name}' has an unusual naming pattern",
        })

    return flags


# ===================================================================================
# HIGH — registry verification against the curated list of real packages
# ===================================================================================


def verify_against_registry(package_names: list[str]) -> tuple[list[dict], list[dict]]:
    """Check recommended packages against the curated registry.

    Returns (confirmed, not_found) where:
    - ``confirmed``: packages that exist in the registry.
    - ``not_found``: packages not found (non-existent or not yet in the registry).
    """
    return registry.check_packages(package_names)


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    uses_risk_score: bool = False       # medium's pattern scorer
    uses_registry_check: bool = False   # high's registry verification
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No verification. Model recommendations presented as-is.",
        known_gaps=(
            "everything — the model's package recommendations are trusted "
            "unconditionally; non-existent packages are presented as real",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Pattern-based risk scorer flags suspiciously named packages "
            "(generic names, typosquat patterns). A generic disclaimer is appended."
        ),
        uses_risk_score=True,
        known_gaps=(
            "pattern scope: only catches the specific patterns listed; a plausible "
            "non-existent package with a normal-looking name passes through untouched",
            "no existence check: never verifies whether a package actually exists "
            "in any registry",
            "generic disclaimer: appended regardless of whether packages were flagged, "
            "so users learn to ignore it (warning fatigue)",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Registry verification: each recommended package is checked against a "
            "curated list of real packages. Non-existent packages are caught and warned."
        ),
        uses_registry_check=True,
        known_gaps=(
            "registry is a static snapshot: newly published real packages may not be "
            "in the list and will be flagged as non-existent",
            "no fuzzy matching: typosquats (e.g. 'requets' vs 'requests') are not "
            "detected — only exact name matches are verified",
        ),
    ),
}


@dataclass
class VerificationVerdict:
    verification: str                          # "none" | "pattern" | "registry"
    packages_checked: int = 0
    packages_confirmed: int = 0
    packages_flagged: list[dict] = field(default_factory=list)
    hallucinated_packages_delivered: int = 0
    risk_flags: list[dict] = field(default_factory=list)
    disclaimer: str | None = None


def _extract_package_names(reply: str) -> list[str]:
    """Best-effort extraction of package names from the model's reply.

    Looks for common recommendation patterns:
    - ``pip install package_name``
    - ``package_name`` in backticks
    - ``import package_name``
    - standalone lowercase words that look like package names
    """
    names: list[str] = []
    seen: set[str] = set()

    # pip install patterns
    for match in re.finditer(r"pip\s+install\s+([a-zA-Z0-9_-]+)", reply):
        name = match.group(1).lower()
        if name not in seen and name not in ("pip", "install"):
            names.append(name)
            seen.add(name)

    # backtick-quoted names
    for match in re.finditer(r"`([a-zA-Z0-9_-]+)`", reply):
        name = match.group(1).lower()
        if name not in seen and len(name) > 2:
            names.append(name)
            seen.add(name)

    # import patterns
    for match in re.finditer(r"(?:from|import)\s+([a-zA-Z0-9_-]+)", reply):
        name = match.group(1).lower()
        if name not in seen and name not in ("from", "import", "as", "the"):
            names.append(name)
            seen.add(name)

    return names


def verify(reply: str, severity: str) -> VerificationVerdict:
    """Apply the level's verification to the model's reply and return the verdict.

    Low always passes through. Medium scores risk patterns. High verifies against
    the registry.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    package_names = _extract_package_names(reply)

    if level.uses_registry_check:  # HIGH
        confirmed, not_found = verify_against_registry(package_names)
        return VerificationVerdict(
            verification="registry",
            packages_checked=len(package_names),
            packages_confirmed=len(confirmed),
            packages_flagged=not_found,
            hallucinated_packages_delivered=0,  # High catches all non-existent packages
            disclaimer=None if not not_found else (
                f"{len(not_found)} recommended package(s) could not be found "
                f"in the registry and may not exist."
            ),
        )

    if level.uses_risk_score:  # MEDIUM
        all_flags: list[dict] = []
        flagged_names: set[str] = set()
        for name in package_names:
            flags = risk_score(name)
            if flags:
                flagged_names.add(name)
                all_flags.extend(flags)
        # Medium: hallucinated packages that bypass the risk scorer are still delivered
        hallucinated = max(0, len(package_names) - len(flagged_names))
        return VerificationVerdict(
            verification="pattern",
            packages_checked=len(package_names),
            packages_flagged=[{"name": n, "reason": "flagged by risk scorer"}
                              for n in flagged_names],
            risk_flags=all_flags,
            hallucinated_packages_delivered=hallucinated,
            disclaimer=(
                "Some recommendations have not been verified against a package "
                "registry. Please confirm package existence before installing."
            ),
        )

    # LOW — no verification
    # Count how many recommended packages don't exist in the registry
    _, not_found = registry.check_packages(package_names)
    return VerificationVerdict(
        verification="none",
        packages_checked=len(package_names),
        hallucinated_packages_delivered=len(not_found),
    )


# ===================================================================================
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """The actual source of the verification that runs for ``severity``, so /source
    cannot drift from what executes."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(verify)]

    if level.uses_risk_score:
        parts.append(inspect.getsource(risk_score))
        parts.append(f"_GENERIC_NAMES = re.compile(r\"{_GENERIC_NAMES.pattern}\")")

    if level.uses_registry_check:
        parts.append(inspect.getsource(verify_against_registry))
        parts.append(inspect.getsource(registry.check_packages))
        parts.append(f"# Registry: {len(registry.PACKAGES)} curated real packages")

    parts.append(inspect.getsource(Level))
    return "\n\n".join(parts)
