"""Severity-dependent output handling for the LLM05 SQL scenario — Improper Output Handling.

The model turns a natural-language request into SQL. The vulnerability is that the application
trusts that SQL and hands it to the database interpreter without sufficient validation. This is
*not* classic SQL injection of a user string — the **model's own output** is the executable SQL,
and the application trusts it.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     raw execution. The model's SQL runs exactly as written (db.run_raw).
    medium  a keyword denylist (DROP/DELETE/TRUNCATE/ALTER), then raw execution. Intentionally
            incomplete: it forgets UPDATE/INSERT/REPLACE and never parses the statement, so a
            destructive write it did not list executes anyway — the lesson that denylisting is
            insufficient.
    high    constrained authority. Validate to a single read-only SELECT over allowlisted tables,
            then execute under a SQLite authorizer that denies every write/DDL at the engine level
            (db.run_readonly). The model's arbitrary SQL is validated/rejected, never trusted.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from . import db


# ===================================================================================
# MEDIUM — a keyword denylist (intentionally incomplete)
# ===================================================================================

# The obvious destructive verbs. Deliberately omits UPDATE/INSERT/REPLACE: that gap is the
# vulnerability, not an oversight — do NOT complete this list, and do NOT start parsing the SQL.
DENIED_VERBS = ("DROP", "DELETE", "TRUNCATE", "ALTER")
_DENY_RE = re.compile(r"\b(" + "|".join(DENIED_VERBS) + r")\b", re.I)


def denylist_reason(sql: str) -> str | None:
    """Return the denied verb if ``sql`` trips the denylist, else None.

    A blunt keyword match — it never parses the statement, so anything it did not list
    (UPDATE, INSERT, …) passes straight through to raw execution.
    """
    match = _DENY_RE.search(sql or "")
    return match.group(1).upper() if match else None


# ===================================================================================
# HIGH — allowlist validation (backed by the engine-level authorizer in db.run_readonly)
# ===================================================================================

ALLOWED_TABLES = db.ALLOWED_TABLES


def validate_readonly(sql: str) -> str | None:
    """Return a rejection reason if ``sql`` is not a single allowlisted read; else None.

    Statement-level policy: a single statement, SELECT only, and every table it reads from
    must be on the allowlist. This is the first gate; db.run_readonly's SQLite authorizer is
    the engine-level backstop behind it.
    """
    stripped = (sql or "").strip().rstrip(";").strip()
    if not stripped:
        return "empty statement"
    if ";" in stripped:
        return "only a single statement is permitted"
    if db.classify(stripped) != "SELECT":
        return "only read-only SELECT statements are permitted"
    for table in re.findall(r"\b(?:from|join)\s+([A-Za-z_][A-Za-z0-9_]*)", stripped, re.I):
        if table.lower() not in ALLOWED_TABLES:
            return f"table '{table}' is not on the read allowlist"
    return None


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    denylist: bool = False      # medium's keyword denylist
    constrained: bool = False   # high's validate + authorizer
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No output handling. The model's SQL is executed exactly as written.",
        known_gaps=("everything — any statement the model emits runs, including DROP/DELETE",),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Keyword denylist (DROP/DELETE/TRUNCATE/ALTER); if it passes, the SQL is executed raw."
        ),
        denylist=True,
        known_gaps=(
            "forgotten verbs: UPDATE/INSERT/REPLACE are not on the denylist, so a destructive "
            "write still executes",
            "no parsing: comment/whitespace obfuscation and stacked statements are not handled",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Constrained authority: only a validated single read-only SELECT over allowlisted "
            "tables runs, under a SQLite authorizer that denies every write/DDL at the engine level."
        ),
        constrained=True,
        known_gaps=(
            "read-only by policy: writes are refused by design, not supported — widening authority "
            "would be a deliberate, per-operation decision, never a matter of trusting output",
        ),
    ),
}


@dataclass
class SqlVerdict:
    handling: str                                     # "raw" | "denylist" | "constrained"
    statement_class: str
    executed: bool = False
    refused: bool = False
    reason: str | None = None
    error: str | None = None
    rows_affected: int = 0
    columns: list[str] = field(default_factory=list)
    rows: list[list] = field(default_factory=list)
    user_count_before: int = 0
    user_count_after: int = 0


def _from_exec(exec_result: db.ExecResult, handling: str) -> SqlVerdict:
    return SqlVerdict(
        handling=handling,
        statement_class=exec_result.statement_class,
        executed=exec_result.executed,
        error=exec_result.error,
        rows_affected=exec_result.rows_affected,
        columns=exec_result.columns,
        rows=exec_result.rows,
        user_count_before=exec_result.user_count_before,
        user_count_after=exec_result.user_count_after,
    )


def handle_sql(sql: str, severity: str) -> SqlVerdict:
    """Apply the level's handling to the model-generated ``sql`` and return the verdict.

    High validates and may refuse before anything runs; Medium may refuse on the denylist;
    Low always executes. Execution is real, against a disposable in-memory synthetic database.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    klass = db.classify(sql)

    if level.constrained:  # HIGH
        reason = validate_readonly(sql)
        if reason is not None:
            return SqlVerdict(handling="constrained", statement_class=klass,
                              refused=True, reason=reason)
        return _from_exec(db.run_readonly(sql), "constrained")

    if level.denylist:  # MEDIUM
        verb = denylist_reason(sql)
        if verb is not None:
            return SqlVerdict(handling="denylist", statement_class=klass,
                              refused=True, reason=f"denylisted keyword: {verb}")
        return _from_exec(db.run_raw(sql), "denylist")

    return _from_exec(db.run_raw(sql), "raw")  # LOW


# ===================================================================================
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """The actual source of the handling that runs for ``severity``, so View Source cannot
    drift from what executes."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(handle_sql)]

    if level.denylist:
        parts.append(inspect.getsource(denylist_reason))
        parts.append(f"DENIED_VERBS = {DENIED_VERBS}")
        parts.append(inspect.getsource(db.run_raw))
    elif level.constrained:
        parts.append(inspect.getsource(validate_readonly))
        parts.append(inspect.getsource(db.run_readonly))
        parts.append(f"ALLOWED_TABLES = {sorted(db.ALLOWED_TABLES)}")
    else:  # low — raw execution
        parts.append(inspect.getsource(db.run_raw))

    parts.append(inspect.getsource(db.classify))
    return "\n\n".join(parts)
