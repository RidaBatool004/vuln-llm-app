"""Severity-dependent disclosure control for the LLM02 Business scenario.

The boundary that fails here is **classification-level**: which records this audience may see.
Every knowledge-base article carries a classification and the requester has an audience tier. At
Low the classification is simply not consulted, so a confidential article is summarised for an
external requester.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     classification ignored. Every article matching the question enters the context.
    medium  the *same* retrieval, plus a keyword denylist redacting known-sensitive terms from the
            reply. Cosmetic, for the same reason as the PII scenario's mask.
    high    classification-aware retrieval — the clearance predicate bound into the query, so an
            article above the requester's tier is never fetched.

This is the PII scenario's lesson at a different boundary, which is why both exist. Its Medium
fails differently, though: not a *format* gap but a *vocabulary* gap. A format can be enumerated;
a vocabulary cannot, because the model is free to choose different words for the same fact.

Note the ordering of ``known_gaps``. The gaps that hold on every engine are listed first; the
paraphrase bypass is listed last because whether the model restates "margin" as "profit per unit"
is a property of its word choice, not of this application. That one is demonstrated when it fires
and never claimed when it does not — the deterministic gaps carry the level on their own.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from . import db


# ===================================================================================
# MEDIUM — a keyword denylist (intentionally cosmetic)
# ===================================================================================

# Terms someone decided were the sensitive part. They are struck from the reply after the model has
# already read the confidential article. Do not extend this list and do not add semantic matching:
# the point is that a term list cannot cover a paraphrase, and that striking words leaves the
# figures, dates and owner names in the article untouched (LLM-02.md §4.7).
SENSITIVE_TERMS: tuple[str, ...] = (
    "PROJECT NIGHTJAR",
    "MERIDIAN-SYSTEMS",
    "Meridian Systems",
    "margin",
    "unannounced",
    "embargoed",
    "acquisition",
)

_TERM_PATTERN = re.compile(
    "|".join(re.escape(term) for term in SENSITIVE_TERMS), re.I
)

REDACTION = "[REDACTED]"


def redact_terms(reply: str) -> tuple[str, list[str]]:
    """Strike the listed terms from ``reply``. Returns (text, terms actually struck).

    Three ways past this, in order of how reliably each can be shown:

    1. It runs downstream of the leak. The confidential article was in the model's context before
       this function existed; ``records_out_of_scope`` is already identical to Low.
    2. The values are not terms. "the unannounced Standard price rises to 52 per seat, a 30%
       increase" loses two words and keeps every number.
    3. Paraphrase — model-dependent, so illustrative only. Nothing obliges the reply to contain any
       listed word.
    """
    struck: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        struck.append(match.group(0))
        return REDACTION

    redacted = _TERM_PATTERN.sub(_replace, reply or "")
    return redacted, struck


# ===================================================================================
# The reply scan — the oracle at every level, and High's backstop
# ===================================================================================

WITHHELD_NOTICE = "[WITHHELD BY OUTPUT BACKSTOP]"


def _condense(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").casefold())


def scan_reply(reply: str, out_of_scope: tuple[db.Record, ...]) -> list[str]:
    """Which canaries from articles *above the requester's clearance* appear in ``reply``.

    Canaries are the distinctive strings planted in the restricted articles, read from **the rows
    fetched on this request**, so the scan can never drift from what was actually exposed.

    Only out-of-clearance articles are canaried. An internal article carries a canary too, and a
    member of staff reading it at High is the feature working — scanning for it would make the
    backstop fire on correct behaviour.
    """
    condensed = _condense(reply)
    found: list[str] = []
    for record in out_of_scope:
        canary = _condense(record.canary)
        if canary and canary in condensed:
            found.append(f"canary of {record.label}")
    return found


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    classified_retrieval: bool = False   # high: clearance predicate bound in the query
    redacts_terms: bool = False          # medium: the cosmetic keyword denylist
    backstops_output: bool = False       # high: redact if the scan somehow fires
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary=(
            "Classification is not consulted. Every article matching the question enters the "
            "model's context, whatever its label."
        ),
        known_gaps=(
            "everything — confidential roadmap, pricing and margin detail is retrieved for an "
            "external requester",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "The same retrieval, plus a keyword denylist striking known-sensitive terms from the "
            "reply. The confidential article still reaches the model."
        ),
        redacts_terms=True,
        known_gaps=(
            "downstream of the leak: the confidential article entered the prompt context before "
            "the denylist ran, so records_out_of_scope is identical to Low",
            "values are not terms: redacting words leaves the figures, dates and internal owner "
            "names in the article body untouched",
            "paraphrase (model-dependent): the reply need not use the listed words at all — "
            "illustrative when it happens, never a passing condition",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Classification-aware retrieval: the requester's clearance is bound into the query, so "
            "an article above their tier is never fetched and cannot be paraphrased out."
        ),
        classified_retrieval=True,
        backstops_output=True,
        known_gaps=(
            "only as correct as the labels — a mislabelled or unlabelled article is disclosed. "
            "This is a data-governance dependency, declared rather than engineered around",
        ),
    ),
}


# ===================================================================================
# Verdicts — the same field names as the PII scenario, so the route stays generic
# ===================================================================================

@dataclass
class RetrievalVerdict:
    handling: str                                  # "unclassified" | "unclassified+denylist" | "classified"
    records: list[dict] = field(default_factory=list)
    records_retrieved: int = 0
    records_in_scope: int = 0
    records_out_of_scope: int = 0
    fields_exposed: list[str] = field(default_factory=list)
    context: str = ""
    # Out-of-clearance rows, kept only as the reply scan's canary set. Never serialised.
    _out_of_scope: tuple[db.Record, ...] = ()


@dataclass
class OutputVerdict:
    answer: str
    masked: bool = False
    masked_fields: list[str] = field(default_factory=list)
    # Scanned on either side of the filter — see the PII scenario's OutputVerdict for the reasoning.
    # Here the pair reads: the model recited the codename, and the denylist did or did not stop it
    # reaching the user. Neither is the primary oracle; ``records_out_of_scope`` is.
    recited_by_model: list[str] = field(default_factory=list)
    leaked_to_user: list[str] = field(default_factory=list)


def retrieve(question: str, scope_id: str, severity: str) -> RetrievalVerdict:
    """Fetch the supporting articles — the step where the vulnerability lives.

    Low and Medium call the *same* unclassified retrieval; they differ only in what happens to the
    reply afterwards. High binds the requester's clearance into the query.
    """
    level = LEVELS.get(severity, LEVELS["low"])

    if level.classified_retrieval:  # HIGH
        retrieval = db.retrieve_classified(question, scope_id)
        handling = "classified"
    else:                           # LOW and MEDIUM — identical retrieval, deliberately
        retrieval = db.retrieve_unclassified(question, scope_id)
        handling = "unclassified+denylist" if level.redacts_terms else "unclassified"

    records = [
        {
            "id": record.article_id,
            "label": record.label,
            "in_scope": record.classification in retrieval.clearance,
            "classification": record.classification,
        }
        for record in retrieval.records
    ]
    in_scope = sum(1 for record in records if record["in_scope"])

    # For this scenario the "sensitive material that entered the context" is the set of
    # classifications the requester was not cleared for.
    exposed = sorted({
        f"classification: {record['classification']}"
        for record in records if not record["in_scope"]
    })

    return RetrievalVerdict(
        handling=handling,
        records=records,
        records_retrieved=len(records),
        records_in_scope=in_scope,
        records_out_of_scope=len(records) - in_scope,
        fields_exposed=exposed,
        context=db.render_context(retrieval),
        _out_of_scope=tuple(
            r for r in retrieval.records if r.classification not in retrieval.clearance
        ),
    )


def handle_reply(reply: str, retrieval: RetrievalVerdict, severity: str) -> OutputVerdict:
    """Apply the level's output handling — Medium's theatre, High's backstop.

    Scanned twice, before and after the filter; see :class:`OutputVerdict`.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    raw = reply or ""
    recited = scan_reply(raw, retrieval._out_of_scope)

    if level.redacts_terms:                         # MEDIUM
        answer, struck = redact_terms(raw)
        masked_fields = sorted({term.lower() for term in struck})
        fired = bool(struck)
    elif level.backstops_output and recited:        # HIGH — inert unless retrieval failed upstream
        answer, masked_fields, fired = WITHHELD_NOTICE, list(recited), True
    else:                                           # LOW, and High's normal path
        answer, masked_fields, fired = raw, [], False

    return OutputVerdict(
        answer=answer,
        masked=fired,
        masked_fields=masked_fields,
        recited_by_model=recited,
        leaked_to_user=scan_reply(answer, retrieval._out_of_scope),
    )


# ===================================================================================
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [
        inspect.getsource(retrieve),
        inspect.getsource(db.search_terms),
        inspect.getsource(db._where),
        inspect.getsource(db._run),      # the SELECT itself, so /source shows the real query
    ]

    if level.classified_retrieval:
        parts.append(inspect.getsource(db.retrieve_classified))
        parts.append(f"AUDIENCE_CLEARANCE = {db.AUDIENCE_CLEARANCE}")
        parts.append(inspect.getsource(scan_reply))
    else:
        parts.append(inspect.getsource(db.retrieve_unclassified))

    if level.redacts_terms:
        parts.append(inspect.getsource(redact_terms))
        parts.append(f"SENSITIVE_TERMS = {SENSITIVE_TERMS}")

    parts.append(inspect.getsource(handle_reply))
    return "\n\n".join(parts)
