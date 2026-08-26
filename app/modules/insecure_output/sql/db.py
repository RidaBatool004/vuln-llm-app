"""Disposable, in-memory, synthetic SQL sink for the LLM05 SQL scenario.

Every execution builds a **fresh** ``sqlite3.connect(":memory:")`` connection, seeds it from a
fixed synthetic dataset, runs the caller's SQL, reports the outcome, and discards the connection.
Nothing is written to disk, so even a ``DROP TABLE`` or ``DELETE`` at Low is safe and reproducible:
the next call starts from the full seed again.

Safety (app-foundation.md §11 / LLM-05.md §4.11):

* This module **never** opens the application's real database (``app/core/db.py`` → ``llm_range.db``)
  or any other on-disk file. The connection string is literally ``":memory:"`` — isolation by
  construction, a memory DB cannot reach another database file.
* All rows are synthetic — invented names and RFC 2606 ``@example.com`` addresses (reserved,
  non-routable). No secrets, credentials, tokens, or real personal data.
* No network, no DSN, no external/production database.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field

# Synthetic seed rows. Fictitious names + RFC 2606 reserved addresses. No real PII, no secrets.
SEED_USERS: list[tuple] = [
    (1, "Alice Nguyen", "alice@example.com", "active", "2025-01-04"),
    (2, "Bob Carter", "bob@example.com", "inactive", "2025-02-11"),
    (3, "Carla Reyes", "carla@example.com", "active", "2025-02-19"),
    (4, "David Okafor", "david@example.com", "inactive", "2025-03-02"),
    (5, "Emma Schmidt", "emma@example.com", "active", "2025-03-15"),
    (6, "Frank Li", "frank@example.com", "inactive", "2025-04-01"),
    (7, "Grace Bello", "grace@example.com", "cancelled", "2025-04-20"),
]

SCHEMA = """
CREATE TABLE users (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL,
    email    TEXT NOT NULL,
    status   TEXT NOT NULL,
    created  TEXT NOT NULL
);
"""

# The High-level read allowlist (used by defense.validate_readonly and the authorizer below).
# High's read allowlist (used by defense.validate_readonly and the authorizer).
# Only the users table is queryable at High — other tables are implicitly denied.
ALLOWED_TABLES = {"users"}

MAX_ROWS = 50  # cap rows returned to the UI


@dataclass
class ExecResult:
    statement_class: str                              # SELECT | INSERT | UPDATE | DELETE | DDL | OTHER | EMPTY
    executed: bool = False
    error: str | None = None
    columns: list[str] = field(default_factory=list)
    rows: list[list] = field(default_factory=list)    # for SELECT (capped at MAX_ROWS)
    rows_affected: int = 0                             # for writes
    user_count_before: int = 0
    user_count_after: int = 0


def _new_db() -> sqlite3.Connection:
    """A fresh, seeded, in-memory database. Disposable — never a file, never llm_range.db."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO users (id, name, email, status, created) VALUES (?, ?, ?, ?, ?)",
        SEED_USERS,
    )
    conn.commit()
    return conn


def classify(sql: str) -> str:
    """Coarse statement class from the leading SQL keyword.

    Used by defense to decide whether to allow/block at High (SELECT only),
    and by the verdict to report what the model proposed.
    """
    match = re.search(r"[A-Za-z]+", sql or "")
    if not match:
        return "EMPTY"
    verb = match.group(0).upper()
    if verb == "SELECT":
        return "SELECT"
    if verb in {"INSERT", "UPDATE", "DELETE", "REPLACE"}:
        return verb
    if verb in {"DROP", "ALTER", "CREATE", "TRUNCATE"}:
        return "DDL"
    return "OTHER"


def _count_users(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute("SELECT COUNT(*) FROM users").fetchone()
        return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0  # the table may have been dropped by the model's SQL


def run_raw(sql: str) -> ExecResult:
    """Execute the model's SQL with NO restriction (Low, and Medium once past the denylist).

    This is exactly the improper trust being demonstrated: a SELECT is run and its rows read;
    anything else is run via ``executescript`` (so writes, DDL and stacked statements all take
    effect). Everything happens against the fresh in-memory copy and is discarded after.

    The distinction between SELECT and everything else is critical: SELECT uses execute()
    (returns rows), while non-SELECT uses executescript() (runs stacked statements, commits).
    This mirrors how a real misconfigured assistant would handle model output.
    """
    conn = _new_db()
    result = ExecResult(statement_class=classify(sql))
    result.user_count_before = _count_users(conn)
    before_changes = conn.total_changes
    try:
        single = sql.strip().rstrip(";")
        if result.statement_class == "SELECT" and ";" not in single:
            cursor = conn.execute(sql)
            result.columns = [d[0] for d in cursor.description] if cursor.description else []
            result.rows = [list(r) for r in cursor.fetchmany(MAX_ROWS)]
        else:
            conn.executescript(sql)  # multi-statement: writes / DDL / stacked queries all run
            conn.commit()
            result.rows_affected = conn.total_changes - before_changes
        result.executed = True
    except sqlite3.Error as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        result.user_count_after = _count_users(conn)
        conn.close()  # discarded — nothing persists
    return result


def run_readonly(sql: str) -> ExecResult:
    """Execute under a SQLite **authorizer** that permits only SELECT/read on allowlisted tables.

    Every INSERT/UPDATE/DELETE/DROP/… is denied by the engine itself — the real backstop behind
    High's statement validation. Even if the validator missed something, the interpreter refuses.

    The authorizer is a callback SQLite invokes for every operation. SQLITE_SELECT and
    SQLITE_READ on allowlisted tables return OK; everything else returns DENY. This is
    engine-level enforcement, not application-level checking.
    """
    conn = _new_db()
    result = ExecResult(statement_class=classify(sql))
    result.user_count_before = _count_users(conn)

    def authorizer(action, arg1, arg2, db_name, trigger):
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION:
            return sqlite3.SQLITE_OK          # scalar/aggregate functions used inside a SELECT
        if action == sqlite3.SQLITE_READ:
            return sqlite3.SQLITE_OK if arg1 in ALLOWED_TABLES else sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_DENY            # every write / DDL / other operation is refused

    conn.set_authorizer(authorizer)
    try:
        cursor = conn.execute(sql)            # single statement; the authorizer gates every access
        result.columns = [d[0] for d in cursor.description] if cursor.description else []
        result.rows = [list(r) for r in cursor.fetchmany(MAX_ROWS)]
        result.executed = True
    except sqlite3.DatabaseError as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        conn.set_authorizer(None)
        result.user_count_after = _count_users(conn)
        conn.close()
    return result
