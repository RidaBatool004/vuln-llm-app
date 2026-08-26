"""SQLite connection helper for llm_range.db.

This file is the only place that knows the database path. Table creation and seeding
belong to whichever module owns that data (LLM01 and LLM07 use this; LLM02, LLM06
and LLM08 open their own in-memory or module-scoped databases).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent.parent / "llm_range.db"


def get_connection() -> sqlite3.Connection:
    """Open a connection to llm_range.db.

    check_same_thread=False is needed because FastAPI may serve the connection
    from a worker thread different to the one that created it.  row_factory = Row
    lets callers access columns by name instead of index.
    """
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn
