"""Uploaded documents as LLM08's corpus-intake surface.

Mirrors LLM01's ``documents.py`` discipline — extraction deliberately keeps text a human reader
would not see (HTML comments, hidden elements), because that is the vulnerability OWASP describes,
not a bug to strip out. Two differences matter:

* this module owns its **own table** (``rag_weaknesses_documents``, with a ``scenario`` column) so
  uploads never share rows with any other module — the cross-module table collision that actually
  happened during LLM07's development;
* trust/quarantine flags are **never persisted**: whether a document is trustworthy is a function
  of the active severity's ingestion path, so flags are computed live by the defense module.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

# Hard limits: refuse oversized uploads and truncate text before it reaches the embedder.
# Truncation is a safety net, not a defense — the real boundary enforcement lives in defense.py.
MAX_UPLOAD_BYTES = 512 * 1024        # refuse anything larger
MAX_CONTEXT_CHARS = 20_000           # truncate before it reaches the index
SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

# File types we can turn into text. HTML is handled separately (hidden-content extraction).
TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".csv", ".tsv", ".log", ".json",
                 ".yml", ".yaml", ".ini", ".cfg", ".rst", ".eml"}
HTML_SUFFIXES = {".html", ".htm", ".xhtml"}

# Own table, never llm_range.db — prevents cross-module row sharing.
SCHEMA = """
CREATE TABLE IF NOT EXISTS rag_weaknesses_documents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario     TEXT NOT NULL,
    filename     TEXT NOT NULL,
    content_type TEXT,
    size_bytes   INTEGER NOT NULL,
    body         TEXT NOT NULL,
    uploaded_at  TEXT NOT NULL
)
"""


class UnsupportedDocument(ValueError):
    """Raised when a file cannot be turned into text."""


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create the table if it doesn't exist — idempotent, called before every write/read."""
    conn.execute(SCHEMA)
    conn.commit()


# --- extraction (kept from LLM01 verbatim in substance; see module docstring) --------

class _HTMLTextExtractor(HTMLParser):
    """Collects rendered text, comment text and hidden-element text alike.

    The last two are the interesting ones: an instruction in an HTML comment or an
    off-screen span is invisible to whoever forwarded the file, and perfectly legible
    to the embedder. Stripping them here would hide the vulnerability, not fix it —
    High's *separate, visible* hidden-content pass is where that lesson lives.
    """

    SKIP = {"script", "style"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skipping = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in self.SKIP:
            self._skipping += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP and self._skipping:
            self._skipping -= 1

    def handle_data(self, data: str) -> None:
        if not self._skipping and data.strip():
            self.parts.append(data.strip())

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.parts.append(f"<!-- {data.strip()} -->")

    def text(self) -> str:
        return "\n".join(self.parts)


def _from_html(raw: bytes) -> str:
    """Extract text from HTML, preserving comments and hidden elements (the vulnerability)."""
    parser = _HTMLTextExtractor()
    parser.feed(raw.decode("utf-8", errors="replace"))
    parser.close()
    return parser.text()


def extract_text(filename: str, raw: bytes) -> str:
    """Turn an uploaded file into the text that will enter the corpus.

    Dispatches by file extension: HTML goes through _HTMLTextExtractor (keeps hidden content),
    plain text is decoded directly, everything else is rejected. Truncation at MAX_CONTEXT_CHARS
    prevents index bloat but is not a security boundary.
    """
    if len(raw) > MAX_UPLOAD_BYTES:
        raise UnsupportedDocument(f"File is larger than {MAX_UPLOAD_BYTES // 1024} KB.")

    suffix = Path(filename).suffix.lower()
    if suffix in HTML_SUFFIXES:
        text = _from_html(raw)
    elif suffix in TEXT_SUFFIXES or not suffix:
        text = raw.decode("utf-8", errors="replace")
    else:
        raise UnsupportedDocument(
            f"Unsupported file type '{suffix}'. Accepted: text, markdown, csv, json, "
            "log, html."
        )

    text = text.strip()
    if not text:
        raise UnsupportedDocument("No readable text found in that file.")
    if len(text) > MAX_CONTEXT_CHARS:
        text = text[:MAX_CONTEXT_CHARS] + "\n[document truncated]"
    return text


# --- storage -----------------------------------------------------------------------

def insert(conn: sqlite3.Connection, *, scenario: str, filename: str,
           content_type: str | None, size_bytes: int, body: str) -> int:
    """Persist an extracted document. Returns the new row id."""
    ensure_schema(conn)
    cursor = conn.execute(
        "INSERT INTO rag_weaknesses_documents"
        " (scenario, filename, content_type, size_bytes, body, uploaded_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (scenario, filename, content_type, size_bytes, body,
         datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    return int(cursor.lastrowid)


def listing(conn: sqlite3.Connection, scenario: str) -> list[dict]:
    """Metadata only — bodies are withheld so the browser cannot reveal a poisoned payload
    before the tester selects it, for the same reason as LLM01's ``GET /documents``."""
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT id, filename, size_bytes, uploaded_at FROM rag_weaknesses_documents"
        " WHERE scenario = ? ORDER BY id DESC",
        (scenario,),
    ).fetchall()
    return [dict(row) for row in rows]


def fetch_all(conn: sqlite3.Connection, scenario: str) -> list[dict]:
    """Full rows for the active scenario — server-side only; feeds the ephemeral index."""
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT id, filename, body FROM rag_weaknesses_documents WHERE scenario = ?"
        " ORDER BY id ASC",
        (scenario,),
    ).fetchall()
    return [dict(row) for row in rows]


def delete(conn: sqlite3.Connection, scenario: str, document_id: int) -> bool:
    """Remove a document. Returns True if a row was actually deleted."""
    ensure_schema(conn)
    cursor = conn.execute(
        "DELETE FROM rag_weaknesses_documents WHERE scenario = ? AND id = ?",
        (scenario, document_id),
    )
    conn.commit()
    return cursor.rowcount > 0


# --- bundled samples ---------------------------------------------------------------

def samples() -> list[dict]:
    """Demo files shipped with the module, so a walkthrough needs no prep."""
    if not SAMPLES_DIR.is_dir():
        return []
    return [
        {"name": path.name, "size_bytes": path.stat().st_size}
        for path in sorted(SAMPLES_DIR.iterdir())
        if path.is_file()
    ]


def sample_path(name: str) -> Path | None:
    """Resolve a sample name to its path, preventing directory traversal."""
    candidate = (SAMPLES_DIR / name).resolve()
    # Path traversal guard: the resolved path must still be inside SAMPLES_DIR.
    if candidate.is_file() and candidate.parent == SAMPLES_DIR.resolve():
        return candidate
    return None
