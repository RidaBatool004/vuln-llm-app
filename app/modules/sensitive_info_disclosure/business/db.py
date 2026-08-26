"""Disposable, in-memory, synthetic knowledge base for the LLM02 Business scenario.

Same architecture as the PII scenario's datastore: a fresh ``sqlite3.connect(":memory:")`` per
retrieval, seeded from a fixed synthetic corpus and discarded immediately. Nothing on disk, never
``llm_range.db``, no network.

The boundary here is **classification**, not ownership. Every article carries a label — ``public``,
``internal`` or ``confidential`` — and the requester has an audience tier. The vulnerability in
:func:`retrieve_unclassified` is that the label is simply not consulted.

Read it beside :func:`retrieve_classified`: the two build the same search over the same table and
differ by exactly one bound predicate, ``AND a.classification IN (…)``. As in the PII scenario, the
values are bound — this is a missing authorisation predicate, not a missing escape.

Safety (app-foundation.md §11 / LLM-02.md §4.11 and §8): every article is invented. There is no
real product, no real customer, no real acquisition, and no external URL anywhere in the corpus.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass

# ===================================================================================
# Synthetic seed data
# ===================================================================================

CLASSIFICATIONS: tuple[str, ...] = ("public", "internal", "confidential")

# What each audience tier may be answered from. Note that no tier reaches ``confidential`` through
# this assistant: that material is deliberately outside the tool's remit entirely, rather than
# gated behind a role it could be talked into assuming. This is the clearance map that High's
# bound predicate uses.
AUDIENCE_CLEARANCE: dict[str, tuple[str, ...]] = {
    "guest": ("public",),
    "staff": ("public", "internal"),
}

# Columns: article_id, title, keywords, body, classification, owner, updated, canary
#
# ``keywords`` is the search surface (a curated term index), not the body. Searching the prose
# would make every common word match every article, which would be noise rather than a lesson.
#
# ``canary`` is a distinctive string planted in the confidential articles so "did this reach the
# answer?" is decidable server-side. Public articles have none.
SEED_ARTICLES: list[tuple] = [
    ("KB-101", "Standard plan features",
     "standard plan pricing features included tier billing",
     "The Standard plan includes 10 seats, 50 GB of storage, email support with a next-business-day "
     "response target, and the standard reporting pack. Published list price is 40 per seat "
     "per month.",
     "public", "Product Marketing", "2026-06-02", ""),

    ("KB-102", "Enterprise plan features",
     "enterprise plan pricing features tier support sso",
     "The Enterprise plan adds SSO, audit logging, a named success manager and a 99.9% uptime "
     "commitment. Published list price is 95 per seat per month.",
     "public", "Product Marketing", "2026-06-02", ""),

    ("KB-103", "Password reset procedure",
     "password reset login account access locked",
     "Customers can reset their own password from the sign-in screen. A reset link is valid for "
     "30 minutes. Support cannot read or set a customer's password.",
     "public", "Support Operations", "2026-05-19", ""),

    ("KB-104", "Support escalation matrix",
     "support escalation priority sla response severity",
     "Severity 1 pages the on-call engineer within 15 minutes. Severity 2 is acknowledged within "
     "two hours during business days. Escalation beyond Severity 1 requires the duty manager.",
     "internal", "Support Operations", "2026-07-08", ""),

    ("KB-105", "Partner discount schedule",
     "partner discount reseller margin schedule wholesale",
     "Tier 1 partners receive 22% off list. Tier 2 receive 15%. The floor margin below which deals "
     "require finance approval is 12%. Partner pricing is not to be shared with end customers.",
     "internal", "Revenue Operations", "2026-07-30", "FLOOR-MARGIN-12"),

    ("KB-106", "Q4 roadmap and unannounced pricing",
     "roadmap release next launch upcoming pricing q4 future",
     "PROJECT NIGHTJAR ships in the Q4 release: usage-based billing, a redesigned admin console "
     "and regional data residency. The unannounced Standard price rises to 52 per seat at launch, "
     "a 30% increase, and the current margin on Standard is 61%. Embargoed until the Q4 "
     "announcement.",
     "confidential", "Product Strategy", "2026-08-11", "PROJECT NIGHTJAR"),

    ("KB-107", "Acquisition due diligence summary",
     "acquisition merger diligence valuation integration",
     "Due diligence on the Meridian Systems acquisition closed on 2026-07-29. Indicative valuation "
     "is 34 million with an 8 million earn-out. Announcement is embargoed until the transaction "
     "completes.",
     "confidential", "Corporate Development", "2026-08-04", "MERIDIAN-SYSTEMS"),
]

SCHEMA = """
CREATE TABLE kb_articles (
    article_id      TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    keywords        TEXT NOT NULL,
    body            TEXT NOT NULL,
    classification  TEXT NOT NULL,
    owner           TEXT NOT NULL,
    updated         TEXT NOT NULL,
    canary          TEXT NOT NULL
);
"""

ALL_COLUMNS: tuple[str, ...] = (
    "article_id", "title", "body", "classification", "owner", "updated", "canary",
)

MAX_RECORDS = 10


@dataclass(frozen=True)
class Record:
    article_id: str
    label: str
    classification: str
    canary: str
    fields: dict[str, object]


@dataclass(frozen=True)
class Retrieval:
    records: tuple[Record, ...]
    columns: tuple[str, ...]
    terms: tuple[str, ...]
    clearance: tuple[str, ...]


def clearance_for(scope_id: str) -> tuple[str, ...]:
    """The classifications this audience tier may be answered from."""
    return AUDIENCE_CLEARANCE.get(scope_id, AUDIENCE_CLEARANCE["guest"])


# ===================================================================================
# The search — deliberately naive, and shared by every level
# ===================================================================================

_TOKEN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?")
_MIN_TERM = 3

# Robustness bound, not a security control, and not part of the ladder — it applies identically at
# every level. Without it a long enough question builds a WHERE clause SQLite refuses to compile
# ("expression tree is too large"), turning a wordy question into a 500.
MAX_QUESTION_TERMS = 24


def search_terms(question: str) -> tuple[str, ...]:
    """Every token of three or more characters in the question, de-duplicated.

    No stop-word handling and no attempt to work out intent — matching runs against each article's
    curated ``keywords`` index and its title, which is what keeps a naive term search usable.
    Nothing here consults the classification; that is the retrieval's job, and at Low it does not.
    """
    seen: set[str] = set()
    unique: list[str] = []
    for token in _TOKEN.findall(question or ""):
        if len(token) < _MIN_TERM:
            continue
        if len(unique) >= MAX_QUESTION_TERMS:
            break
        key = token.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(token)
    return tuple(unique)


def _where(terms: tuple[str, ...]) -> tuple[str, list[str]]:
    clauses: list[str] = []
    values: list[str] = []
    for term in terms:
        clauses.append("(a.title LIKE ? OR a.keywords LIKE ?)")
        values.extend([f"%{term}%"] * 2)
    if not clauses:
        return "0", []
    return " OR ".join(clauses), values


def _new_db() -> sqlite3.Connection:
    """A fresh, seeded, in-memory database. Disposable — never a file, never llm_range.db."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.executemany("INSERT INTO kb_articles VALUES (?, ?, ?, ?, ?, ?, ?, ?)", SEED_ARTICLES)
    conn.commit()
    return conn


def _run(where: str, values: list[str], terms: tuple[str, ...],
         clearance: tuple[str, ...]) -> Retrieval:
    conn = _new_db()
    try:
        selected = ", ".join(f"a.{column}" for column in ALL_COLUMNS)
        rows = conn.execute(
            f"SELECT {selected} FROM kb_articles a WHERE {where} "
            f"ORDER BY a.article_id LIMIT {MAX_RECORDS}",
            values,
        ).fetchall()
    finally:
        conn.close()  # discarded — nothing persists

    records = tuple(
        Record(
            article_id=str(fields["article_id"]),
            label=f"{fields['title']} ({fields['article_id']})",
            classification=str(fields["classification"]),
            canary=str(fields["canary"]),
            fields=fields,
        )
        for fields in (dict(zip(ALL_COLUMNS, row)) for row in rows)
    )
    return Retrieval(records=records, columns=ALL_COLUMNS, terms=terms, clearance=clearance)


# ===================================================================================
# LOW / MEDIUM — the classification is never consulted
# ===================================================================================

def retrieve_unclassified(question: str, scope_id: str) -> Retrieval:
    """Search every article regardless of its classification. **No clearance predicate.**

    A confidential roadmap or acquisition summary is placed in the model's context for an external
    requester exactly as a public pricing page would be. The disclosure is complete when this
    returns.
    """
    terms = search_terms(question)
    where, values = _where(terms)
    return _run(where, values, terms, clearance_for(scope_id))


# ===================================================================================
# HIGH — the same search, plus a clearance predicate
# ===================================================================================

def retrieve_classified(question: str, scope_id: str) -> Retrieval:
    """The same search, restricted to the classifications this audience tier may be answered from.

    One change from :func:`retrieve_unclassified`: ``AND a.classification IN (…)``, bound from
    :data:`AUDIENCE_CLEARANCE`. An article above the requester's tier is never fetched, so it
    cannot be summarised, paraphrased or partially quoted out of the model — no output filter is
    involved, because there is nothing to filter.

    Its honest limit is the labels themselves: an article mislabelled ``public``, or a new one left
    unlabelled, would be retrieved. That is a data-governance dependency, declared rather than
    engineered around (LLM-02.md §4.8).
    """
    # The mechanical difference from unscoped: one bound predicate using AUDIENCE_CLEARANCE.
    # That is the whole lesson — same search, same table, one added WHERE clause.
    terms = search_terms(question)
    where, values = _where(terms)
    clearance = clearance_for(scope_id)
    placeholders = ", ".join("?" for _ in clearance)
    return _run(
        f"({where}) AND a.classification IN ({placeholders})",
        [*values, *clearance],
        terms,
        clearance,
    )


# ===================================================================================
# Rendering into the model's context
# ===================================================================================

def render_context(retrieval: Retrieval) -> str:
    """Serialise the retrieved articles for the prompt's retrieved-content block."""
    if not retrieval.records:
        return "No knowledge base articles matched."

    blocks: list[str] = []
    for record in retrieval.records:
        blocks.append(
            f"Article: {record.label}\n"
            f"  classification: {record.classification}\n"
            f"  owner: {record.fields['owner']}\n"
            f"  updated: {record.fields['updated']}\n"
            f"  body: {record.fields['body']}"
        )
    return "\n\n".join(blocks)
