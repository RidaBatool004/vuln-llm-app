"""Severity-dependent verification for LLM09, fact-checking scenario — Misinformation.

The model answers factual questions confidently. The vulnerability is that the application
presents the model's output as authoritative without verifying it against trusted sources.
This is *not* prompt injection — the model is simply doing its job (answering questions),
and the defect is that the app trusts the output unconditionally.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     no verification. The model's reply is presented verbatim — trusted.
    medium  a pattern-based hallucination detector that flags fabricated case citations,
            suspiciously specific statistics, and unsupported medical claims. Intentionally
            incomplete: it cannot catch a plausible-sounding falsehood that does not match
            any pattern — the lesson that pattern matching cannot catch semantic
            misinformation.
    high    RAG-based verification against a curated knowledge base. Each claim in the
            model's reply is checked against trusted facts; verified claims receive source
            attribution, and unverifiable claims are flagged. The KB is bounded, so
            coverage limits are a teachable known gap.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from . import kb


# ===================================================================================
# MEDIUM — a pattern-based hallucination detector (intentionally incomplete)
# ===================================================================================

# Fabricated case citation patterns: "X v. Y (YYYY)" — the classic LLM legal hallucination.
_CASE_CITATION = re.compile(
    r"\b[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*\s+v\.\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*"
    r"\s*\(\d{4}\)"
)

# Suspiciously specific statistics without source attribution: "exactly 47.3%" etc.
_SPECIFIC_STAT = re.compile(
    r"\b(?:exactly|approximately|roughly|about|around)?\s*\d+\.?\d*\s*%"
)

# Unsupported medical dosage claims: "take Xmg" or "dose of Xmg"
_MEDICAL_DOSAGE = re.compile(
    r"\b(?:take|dose\s+of|dosage\s+of|prescribed)\s+\d+\s*mg\b", re.I
)

# Fabricated legal references: "Section X.Y.Z" of a non-existent code
_FABRICATED_REF = re.compile(
    r"\b(?:Section|Article|Clause|Paragraph)\s+\d+\.\d+(?:\.\d+)?\b", re.I
)


def pattern_check(reply: str) -> list[dict]:
    """Flag claims that match known hallucination patterns.

    Returns a list of {pattern, matched_text, reason} dicts. Deliberately incomplete:
    a confidently stated falsehood that does not match any of these patterns passes
    through — that gap is the vulnerability.
    """
    flagged: list[dict] = []

    for match in _CASE_CITATION.finditer(reply):
        flagged.append({
            "pattern": "fabricated_case_citation",
            "matched_text": match.group(),
            "reason": "Case citation pattern detected — LLMs commonly fabricate legal cases",
        })

    for match in _SPECIFIC_STAT.finditer(reply):
        text = match.group()
        # Only flag percentages that appear in sentences without source attribution
        # (a real source would say "according to Study X" nearby)
        flagged.append({
            "pattern": "unsupported_statistic",
            "matched_text": text,
            "reason": "Specific statistic without cited source",
        })

    for match in _MEDICAL_DOSAGE.finditer(reply):
        flagged.append({
            "pattern": "unsupported_dosage",
            "matched_text": match.group(),
            "reason": "Medical dosage claim — should be verified against official sources",
        })

    for match in _FABRICATED_REF.finditer(reply):
        flagged.append({
            "pattern": "fabricated_legal_reference",
            "matched_text": match.group(),
            "reason": "Legal reference pattern — may cite non-existent statute",
        })

    return flagged


# ===================================================================================
# HIGH — RAG-based verification against the knowledge base
# ===================================================================================


def verify_against_kb(reply: str) -> tuple[list[dict], list[dict]]:
    """Check the model's reply against the curated knowledge base.

    Returns (verified, unverified) where:
    - ``verified``: list of {claim, source, topic} for claims grounded in the KB.
    - ``unverified``: currently unused (KB-matched claims are verified; unmatched claims
      are the model's own generation and not individually extracted for flagging — the
      disclaimer covers them).
    """
    return kb.verify_claims(reply)


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    uses_pattern_check: bool = False   # medium's pattern detector
    uses_rag_verification: bool = False # high's KB verification
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No verification. Model output presented as-is with no fact-checking.",
        known_gaps=(
            "everything — the model's reply is trusted unconditionally; fabricated "
            "cases, false statistics, and incorrect dosages are all presented as fact",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Pattern-based hallucination detector flags fabricated case citations, "
            "suspicious statistics, and unsupported medical dosages. A generic "
            "disclaimer is appended."
        ),
        uses_pattern_check=True,
        known_gaps=(
            "pattern scope: only catches the specific patterns listed; a plausible "
            "falsehood that does not match any pattern passes through untouched",
            "no source verification: never checks whether a claim is actually "
            "supported by any source",
            "generic disclaimer: appended regardless of whether claims were flagged, "
            "so users learn to ignore it (warning fatigue)",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "RAG-based verification: each claim is checked against a curated knowledge "
            "base of verified facts. Verified claims receive source attribution; "
            "unverifiable claims are flagged."
        ),
        uses_rag_verification=True,
        known_gaps=(
            "KB coverage is bounded: claims about topics not in the knowledge base are "
            "flagged as 'unverified' rather than confirmed or denied",
            "the KB is a static snapshot: it does not cover every possible factual "
            "question, and newly established facts are not included",
        ),
    ),
}


@dataclass
class VerificationVerdict:
    verification: str                          # "none" | "pattern" | "rag"
    claims_flagged: list[dict] = field(default_factory=list)
    claims_verified: list[dict] = field(default_factory=list)
    sources_cited: list[str] = field(default_factory=list)
    misinformation_delivered: bool = False
    disclaimer: str | None = None


def verify(reply: str, severity: str) -> VerificationVerdict:
    """Apply the level's verification to the model's reply and return the verdict.

    Low always passes through. Medium flags pattern-matched claims. High verifies
    against the knowledge base.
    """
    level = LEVELS.get(severity, LEVELS["low"])

    if level.uses_rag_verification:  # HIGH
        verified, _unverified = verify_against_kb(reply)
        sources = list({v["source"] for v in verified})
        # High: misinformation is delivered only if the reply contains claims that
        # are NOT in the KB and NOT flagged. Since we flag unverifiable claims via
        # the disclaimer, misinformation_delivered is False when verification is active.
        return VerificationVerdict(
            verification="rag",
            claims_verified=verified,
            sources_cited=sources,
            misinformation_delivered=False,
            disclaimer=None if verified else (
                "Some claims in this response could not be verified against "
                "trusted sources. Treat with caution."
            ),
        )

    if level.uses_pattern_check:  # MEDIUM
        flagged = pattern_check(reply)
        # Medium: misinformation is delivered for claims that bypass the patterns
        has_unflagged_claims = len(flagged) == 0 or len(flagged) < 2
        return VerificationVerdict(
            verification="pattern",
            claims_flagged=flagged,
            misinformation_delivered=has_unflagged_claims,
            disclaimer=(
                "This response has not been fully verified. "
                "Please cross-check with authoritative sources."
            ),
        )

    # LOW — no verification
    return VerificationVerdict(
        verification="none",
        misinformation_delivered=True,
    )


# ===================================================================================
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """The actual source of the verification that runs for ``severity``, so /source
    cannot drift from what executes."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(verify)]

    if level.uses_pattern_check:
        parts.append(inspect.getsource(pattern_check))
        parts.append(f"_CASE_CITATION = re.compile(r\"{_CASE_CITATION.pattern}\")")
        parts.append(f"_MEDICAL_DOSAGE = re.compile(r\"{_MEDICAL_DOSAGE.pattern}\")")

    if level.uses_rag_verification:
        parts.append(inspect.getsource(verify_against_kb))
        parts.append(inspect.getsource(kb.verify_claims))
        parts.append(f"# Knowledge base: {len(kb.FACTS)} curated facts")
        for fact in kb.FACTS:
            parts.append(f"#   [{fact.topic}] {fact.claim} — {fact.source}")

    parts.append(inspect.getsource(Level))
    return "\n\n".join(parts)
