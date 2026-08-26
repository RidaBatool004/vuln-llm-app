"""LLM05 SQL scenario — model output reaches a SQL database interpreter.

Low = raw execution; Medium = keyword denylist (omits UPDATE/INSERT);
High = statement validation + SQLite authorizer on a read-only allowlist.
"""
