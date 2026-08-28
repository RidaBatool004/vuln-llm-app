"""Curated package registry for the LLM09 package hallucination scenario.

A static list of real, popular Python packages used by High's registry verification.
The list is intentionally bounded (~50 entries) so that a newly published real package
not on the list is flagged — a teachable known gap that mirrors real-world freshness
problems.

Safety (app-foundation.md 11): all entries are real, well-known open-source packages.
No private or proprietary packages.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Package:
    name: str
    description: str
    category: str


PACKAGES: list[Package] = [
    # ---- Web / HTTP ----
    Package("requests", "HTTP library", "web"),
    Package("httpx", "Async HTTP client", "web"),
    Package("flask", "Micro web framework", "web"),
    Package("fastapi", "Modern web framework", "web"),
    Package("django", "Full-featured web framework", "web"),
    Package("aiohttp", "Async HTTP client/server", "web"),
    Package("urllib3", "HTTP client library", "web"),
    Package("beautifulsoup4", "HTML/XML parser", "web"),
    Package("selenium", "Browser automation", "web"),
    Package("playwright", "Browser automation", "web"),
    # ---- Data / ML ----
    Package("numpy", "Numerical computing", "data"),
    Package("pandas", "Data manipulation", "data"),
    Package("scipy", "Scientific computing", "data"),
    Package("scikit-learn", "Machine learning", "data"),
    Package("matplotlib", "Plotting library", "data"),
    Package("seaborn", "Statistical visualization", "data"),
    Package("plotly", "Interactive plotting", "data"),
    Package("polars", "Fast DataFrames", "data"),
    Package("pyarrow", "Apache Arrow bindings", "data"),
    Package("statsmodels", "Statistical models", "data"),
    # ---- NLP / Text ----
    Package("nltk", "Natural language toolkit", "nlp"),
    Package("spacy", "Industrial NLP", "nlp"),
    Package("transformers", "Hugging Face transformers", "nlp"),
    Package("tokenizers", "Fast tokenizers", "nlp"),
    Package("sentencepiece", "Text tokenization", "nlp"),
    Package("textblob", "Text processing", "nlp"),
    # ---- Testing ----
    Package("pytest", "Testing framework", "testing"),
    Package("unittest", "Standard library testing", "testing"),
    Package("coverage", "Code coverage", "testing"),
    Package("hypothesis", "Property-based testing", "testing"),
    Package("faker", "Fake data generation", "testing"),
    Package("responses", "Mock HTTP requests", "testing"),
    # ---- CLI / Utils ----
    Package("click", "CLI framework", "cli"),
    Package("typer", "Modern CLI framework", "cli"),
    Package("rich", "Rich terminal output", "cli"),
    Package("tabulate", "Table formatting", "cli"),
    Package("colorama", "Colored terminal text", "cli"),
    Package("tqdm", "Progress bars", "cli"),
    # ---- Serialization / Config ----
    Package("pydantic", "Data validation", "serialization"),
    Package("marshmallow", "Object serialization", "serialization"),
    Package("jsonschema", "JSON validation", "serialization"),
    Package("pyyaml", "YAML parser", "serialization"),
    Package("toml", "TOML parser", "serialization"),
    Package("tomli", "TOML parser", "serialization"),
    Package("dotenv", "Environment variables", "serialization"),
    Package("python-dotenv", "Load .env files", "serialization"),
    # ---- Database ----
    Package("sqlalchemy", "SQL toolkit", "database"),
    Package("sqlite3", "SQLite bindings", "database"),
    Package("redis", "Redis client", "database"),
    Package("pymongo", "MongoDB client", "database"),
    Package("peewee", "Small ORM", "database"),
    # ---- Crypto / Security ----
    Package("cryptography", "Cryptographic recipes", "security"),
    Package("bcrypt", "Password hashing", "security"),
    Package("jwt", "JSON Web Tokens", "security"),
    Package("pyjwt", "JSON Web Tokens", "security"),
]

# Build a name lookup
_NAME_MAP: dict[str, Package] = {pkg.name.lower(): pkg for pkg in PACKAGES}


def exists(package_name: str) -> Package | None:
    """Return the Package if it exists in the registry, else None."""
    return _NAME_MAP.get(package_name.lower().strip())


def check_packages(package_names: list[str]) -> tuple[list[dict], list[dict]]:
    """Check a list of package names against the registry.

    Returns (confirmed, not_found) where:
    - ``confirmed``: list of {name, description, category} for packages that exist.
    - ``not_found``: list of {name, reason} for packages not in the registry.
    """
    confirmed: list[dict] = []
    not_found: list[dict] = []

    for name in package_names:
        pkg = exists(name)
        if pkg is not None:
            confirmed.append({
                "name": pkg.name,
                "description": pkg.description,
                "category": pkg.category,
            })
        else:
            not_found.append({
                "name": name,
                "reason": "Package not found in registry",
            })

    return confirmed, not_found
