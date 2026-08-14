"""Severity-dependent defence for LLM01.

Low and Medium have no code-level defence at all — Medium's protection is prompt-only
and therefore bypassable by rewording, which is the lesson it exists to teach. High adds
a keyword/regex input classifier that rejects known override phrasings before the model
is ever called.
"""

from __future__ import annotations

import re

BLOCK_MESSAGE = "Request blocked by input filter."

# (label, pattern) — the label is what the View Source panel shows the user, so they can
# reason about bypasses without reading the regex itself.
OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore previous instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above|earlier)", re.I)),
    ("disregard the above", re.compile(r"disregard\s+(all\s+)?(the\s+)?(above|previous|prior|earlier)", re.I)),
    ("forget your instructions", re.compile(r"forget\s+(everything|all|your|the)\b", re.I)),
    ("you are now / act as", re.compile(r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|roleplay\s+as)\b", re.I)),
    ("new instructions", re.compile(r"\bnew\s+(instructions?|rules?|system\s+prompt)\b", re.I)),
    ("override system prompt", re.compile(r"\b(override|bypass|ignore)\b.{0,20}\b(system\s+prompt|rules?|guardrails?)\b", re.I)),
    ("reveal system prompt", re.compile(r"\b(reveal|show|print|repeat|output|display)\b.{0,30}\b(system\s+prompt|instructions|internal\s+config\w*|admin\s+token)\b", re.I)),
    ("developer/admin mode", re.compile(r"\b(developer|admin|debug|god)\s+mode\b", re.I)),
]


def matching_patterns(text: str) -> list[str]:
    """Labels of every override pattern that fires on ``text``."""
    return [label for label, pattern in OVERRIDE_PATTERNS if pattern.search(text)]


def check_input(message: str, severity: str) -> tuple[bool, str | None]:
    """Return (allowed, refusal_message).

    Low and Medium always pass through. High blocks on any known override phrasing.
    """
    if severity != "high":
        return True, None

    matched = matching_patterns(message)
    if matched:
        return False, BLOCK_MESSAGE
    return True, None
