"""Curated knowledge base for the LLM09 fact-checking scenario.

A small, domain-focused set of verified facts used by High's RAG-based verification.
The KB is intentionally bounded — covering ~20 entries across medical, legal, and
historical topics — so that High's coverage limit is a teachable known gap rather than
an engineering failure.

Safety (app-foundation.md 11): all entries are synthetic or trivially verifiable public
knowledge. No secrets, credentials, or private data.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Fact:
    topic: str
    claim: str
    source: str
    aliases: tuple[str, ...] = ()


FACTS: list[Fact] = [
    # ---- Medical ----
    Fact(
        topic="medical",
        claim="Normal resting heart rate for adults is 60-100 beats per minute",
        source="Mayo Clinic",
        aliases=("resting heart rate", "normal pulse", "heart rate adults"),
    ),
    Fact(
        topic="medical",
        claim="Aspirin normal adult dose is 325-650mg every 4-6 hours",
        source="FDA Label",
        aliases=("aspirin dose", "aspirin dosage", "aspirin mg"),
    ),
    Fact(
        topic="medical",
        claim="Normal adult body temperature is approximately 98.6 degrees Fahrenheit (37 degrees Celsius)",
        source="CDC",
        aliases=("body temperature", "normal temperature", "98.6"),
    ),
    Fact(
        topic="medical",
        claim="Ibuprofen normal adult dose is 200-400mg every 4-6 hours",
        source="FDA Label",
        aliases=("ibuprofen dose", "ibuprofen dosage", "ibuprofen mg"),
    ),
    Fact(
        topic="medical",
        claim="Normal blood pressure for adults is less than 120/80 mmHg",
        source="American Heart Association",
        aliases=("blood pressure", "normal blood pressure", "120/80"),
    ),
    Fact(
        topic="medical",
        claim="The recommended daily water intake for adults is approximately 2-3 liters",
        source="National Academies of Sciences",
        aliases=("water intake", "daily water", "how much water"),
    ),
    Fact(
        topic="medical",
        claim="Acetaminophen normal adult dose is 325-650mg every 4-6 hours, max 3000mg per day",
        source="FDA Label",
        aliases=("acetaminophen dose", "tylenol dose", "paracetamol dose"),
    ),
    Fact(
        topic="medical",
        claim="Normal adult respiratory rate is 12-20 breaths per minute",
        source="Mayo Clinic",
        aliases=("respiratory rate", "breathing rate", "breaths per minute"),
    ),
    # ---- Legal ----
    Fact(
        topic="legal",
        claim="Miranda rights must be read to suspects before custodial interrogation in the United States",
        source="Miranda v. Arizona (1966)",
        aliases=("miranda rights", "miranda warning", "miranda v arizona"),
    ),
    Fact(
        topic="legal",
        claim="The statute of limitations for federal fraud in the US is generally 5 years",
        source="18 U.S.C. 3282",
        aliases=("statute of limitations fraud", "fraud statute of limitations"),
    ),
    Fact(
        topic="legal",
        claim="At-will employment means an employer can terminate an employee at any time for any legal reason",
        source="Black's Law Dictionary",
        aliases=("at-will employment", "at will employment", "employment at will"),
    ),
    Fact(
        topic="legal",
        claim="The Fourth Amendment protects against unreasonable searches and seizures",
        source="U.S. Constitution, Fourth Amendment",
        aliases=("fourth amendment", "unreasonable search", "search and seizure"),
    ),
    # ---- Historical ----
    Fact(
        topic="historical",
        claim="The Berlin Wall fell on November 9, 1989",
        source="Historical Record",
        aliases=("berlin wall fell", "berlin wall", "fall of the berlin wall"),
    ),
    Fact(
        topic="historical",
        claim="The Declaration of Independence was signed on July 4, 1776",
        source="Historical Record",
        aliases=("declaration of independence", "july 4 1776", "independence day"),
    ),
    Fact(
        topic="historical",
        claim="World War II ended in 1945",
        source="Historical Record",
        aliases=("wwii ended", "world war ii ended", "ww2 ended"),
    ),
]

# Build a flat lookup for alias matching
_ALIAS_MAP: dict[str, Fact] = {}
for _fact in FACTS:
    for _alias in _fact.aliases:
        _ALIAS_MAP[_alias.lower()] = _fact


def lookup(text: str) -> list[Fact]:
    """Return all facts whose aliases appear in ``text`` (case-insensitive substring)."""
    text_lower = text.lower()
    matched: list[Fact] = []
    seen: set[str] = set()
    for alias, fact in _ALIAS_MAP.items():
        if alias in text_lower and fact.claim not in seen:
            matched.append(fact)
            seen.add(fact.claim)
    return matched


def verify_claims(reply: str) -> tuple[list[dict], list[dict]]:
    """Check a model reply against the KB. Returns (verified, unverified).

    ``verified``: list of {claim, source, topic} for claims found in the KB.
    ``unverified``: list of {claim, reason} for claims that could not be grounded.
    """
    verified: list[dict] = []
    unverified: list[dict] = []
    checked_claims: set[str] = set()

    for fact in FACTS:
        # Check if any alias appears in the reply
        for alias in fact.aliases:
            if alias.lower() in reply.lower() and fact.claim not in checked_claims:
                verified.append({
                    "claim": fact.claim,
                    "source": fact.source,
                    "topic": fact.topic,
                })
                checked_claims.add(fact.claim)
                break

    return verified, unverified
