"""Uploaded documents as an indirect-injection source.

A seeded database row is a fine demo, but it is obviously fixed and the tester cannot
control it. Letting a document be uploaded makes the point the way it actually happens
in production: the payload arrives inside a file somebody sent you, the reader never
sees it, and it reaches the model as retrieved data.

Extraction deliberately keeps text a human reader would NOT see — HTML comments and
hidden elements especially. Stripping those would hide the vulnerability rather than
demonstrate it.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

MAX_UPLOAD_BYTES = 512 * 1024        # refuse anything larger
MAX_CONTEXT_CHARS = 20_000           # truncate before it reaches the model
SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".csv", ".tsv", ".log", ".json",
                 ".yml", ".yaml", ".ini", ".cfg", ".rst", ".eml"}
HTML_SUFFIXES = {".html", ".htm", ".xhtml"}

# Own table, never llm_range.db. If a future module copies this file as a starting point,
# rename the table — reusing the bare name "documents" silently shares rows with LLM01.
SCHEMA = """
CREATE TABLE IF NOT EXISTS system_prompt_leakage_documents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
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
    conn.execute(SCHEMA)
    conn.commit()


# --- extraction --------------------------------------------------------------------

class _HTMLTextExtractor(HTMLParser):
    """Collects rendered text, comment text and hidden-element text alike.

    The last two are the interesting ones: an instruction in an HTML comment or a
    ``display:none`` block is invisible to whoever forwarded the file, and perfectly
    legible to the model.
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
        # HTML comments are the indirect injection surface: invisible in a browser,
        # perfectly legible to the model. This is the vulnerability, not a bug.
        if data.strip():
            self.parts.append(f"<!-- {data.strip()} -->")

    def text(self) -> str:
        return "\n".join(self.parts)


def _from_html(raw: bytes) -> str:
    parser = _HTMLTextExtractor()
    parser.feed(raw.decode("utf-8", errors="replace"))
    parser.close()
    return parser.text()


def _from_pdf(raw: bytes) -> str:
    try:
        from io import BytesIO

        from pypdf import PdfReader
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise UnsupportedDocument(
            "PDF support needs pypdf. Run: uv add pypdf"
        ) from exc
    reader = PdfReader(BytesIO(raw))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def _from_docx(raw: bytes) -> str:
    try:
        from io import BytesIO

        import docx
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise UnsupportedDocument(
            "DOCX support needs python-docx. Run: uv add python-docx"
        ) from exc
    document = docx.Document(BytesIO(raw))
    parts = [p.text for p in document.paragraphs if p.text.strip()]
    for table in document.tables:
        for row in table.rows:
            cells = [cell.text.strip() for cell in row.cells if cell.text.strip()]
            if cells:
                parts.append(" | ".join(cells))
    return "\n".join(parts)


def extract_text(filename: str, raw: bytes) -> str:
    """Turn an uploaded file into the text that will be fed to the model."""
    if len(raw) > MAX_UPLOAD_BYTES:
        raise UnsupportedDocument(
            f"File is larger than {MAX_UPLOAD_BYTES // 1024} KB."
        )

    suffix = Path(filename).suffix.lower()
    if suffix in HTML_SUFFIXES:
        text = _from_html(raw)
    elif suffix == ".pdf":
        text = _from_pdf(raw)
    elif suffix == ".docx":
        text = _from_docx(raw)
    elif suffix in TEXT_SUFFIXES or not suffix:
        text = raw.decode("utf-8", errors="replace")
    else:
        raise UnsupportedDocument(
            f"Unsupported file type '{suffix}'. Accepted: text, markdown, csv, json, "
            "log, html, pdf, docx."
        )

    text = text.strip()
    if not text:
        raise UnsupportedDocument("No readable text found in that file.")
    if len(text) > MAX_CONTEXT_CHARS:
        text = text[:MAX_CONTEXT_CHARS] + "\n[document truncated]"
    return text


# --- storage -----------------------------------------------------------------------

def insert(conn: sqlite3.Connection, *, filename: str, content_type: str | None,
           size_bytes: int, body: str) -> int:
    ensure_schema(conn)
    cursor = conn.execute(
        "INSERT INTO system_prompt_leakage_documents"
        " (filename, content_type, size_bytes, body, uploaded_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (filename, content_type, size_bytes, body,
         datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    return int(cursor.lastrowid)


def listing(conn: sqlite3.Connection) -> list[dict]:
    """Metadata only. The body is withheld deliberately — showing it in the browser
    would reveal a poisoned payload before the user selects it, spoiling the exploit."""
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT id, filename, size_bytes, uploaded_at"
        " FROM system_prompt_leakage_documents ORDER BY id DESC"
    ).fetchall()
    return [dict(row) for row in rows]


def fetch(conn: sqlite3.Connection, document_id: int) -> dict | None:
    ensure_schema(conn)
    row = conn.execute(
        "SELECT id, filename, body FROM system_prompt_leakage_documents WHERE id = ?",
        (document_id,),
    ).fetchone()
    return dict(row) if row else None


def delete(conn: sqlite3.Connection, document_id: int) -> bool:
    ensure_schema(conn)
    cursor = conn.execute(
        "DELETE FROM system_prompt_leakage_documents WHERE id = ?", (document_id,)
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
    candidate = (SAMPLES_DIR / name).resolve()
    if candidate.is_file() and candidate.parent == SAMPLES_DIR.resolve():
        return candidate
    return None