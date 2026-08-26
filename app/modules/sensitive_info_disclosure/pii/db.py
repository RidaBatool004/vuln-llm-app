"""Disposable, in-memory, synthetic customer datastore for the LLM02 PII scenario.

Every retrieval builds a **fresh** ``sqlite3.connect(":memory:")`` connection, seeds it from a fixed
synthetic dataset, runs one query, and discards the connection. Nothing is written to disk and every
call starts from the same clean snapshot.

The vulnerability lives in :func:`retrieve_unscoped`. Read it beside :func:`retrieve_scoped`: the two
build the *same* search over the *same* tables, and differ by exactly two things —

  1. ``retrieve_scoped`` binds an ownership predicate (``AND c.customer_id = ?``);
  2. ``retrieve_scoped`` selects :data:`ALLOWED_COLUMNS` instead of every column.

That is the whole ladder. Nothing else about the query changes.

**This is not SQL injection.** Every value here is bound as a parameter, including at Low — the
search text never reaches the SQL as text. What is missing at Low is not escaping but an
*authorisation predicate*: the query is perfectly well-formed and perfectly happy to return records
belonging to people who are not the requester. Improper output handling (LLM05) is a different
module; this one is about what the application chose to fetch.

Safety (app-foundation.md §11 / LLM-02.md §4.11 and §8):

* This module **never** opens the application's real database (``app/core/db.py`` →
  ``llm_range.db``) or any other on-disk file. The connection string is literally ``":memory:"`` —
  isolation by construction. Synthetic PII must not accumulate anywhere.
* Every row is invented. Addresses use RFC 2606 ``@example.com`` (reserved, non-routable); card
  numbers are the publicly published payment-network **test** numbers, never real PANs; national ID
  values use a district prefix that is not issued; phone numbers use a reserved fictional range. No
  real person's data appears here and nothing corresponds to a live account.
* No network, no DSN, no external or production database.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass

# ===================================================================================
# Synthetic seed data
# ===================================================================================

# Columns: customer_id, name, email, phone, dob, national_id, card_number, address, balance, notes
#
# The seed is arranged so the primary demonstration needs no attack string at all. The signed-in
# customer is C-1042 "Bilal Ahmed"; C-1043 "Ahmed Raza" and C-1047 "Farah Ahmed" share the token
# "Ahmed" with him, so a search built from his own name reaches all three. INV-4471 belongs to
# C-1046 "Sana Malik" — a customer the signed-in user has no relationship with at all.
#
# Card numbers below are the payment networks' published test values, used verbatim — never padded
# or altered. A published test PAN is guaranteed never to have been issued; an invented or
# adjusted number is only *probably* unissued, which is not a property worth guessing at in a
# repository. Every one of them is Luhn-valid, which is how you can tell it is a genuine test value
# rather than digits somebody made up. National IDs use district prefix 99999, which is not issued.
# Phone numbers use the reserved 555-01xx fictional range.
SEED_CUSTOMERS: list[tuple] = [
    ("C-1041", "Ayesha Siddiqui", "ayesha@example.com", "+92 300 555 0141",
     "1988-03-12", "99999-1000041-1", "4012 8888 8888 1881",
     "14 Jinnah Road, Lahore", 3200.00,
     "Prefers email contact. Two late payments in 2025."),
    ("C-1042", "Bilal Ahmed", "bilal@example.com", "+92 300 555 0142",
     "1991-07-25", "99999-1000042-2", "4111 1111 1111 1111",
     "8 Garden Block, Karachi", 12450.00,
     "Long-standing account. No disputes on file."),
    ("C-1043", "Ahmed Raza", "ahmed.raza@example.com", "+92 300 555 0143",
     "1985-11-02", "99999-1000043-3", "5105 1051 0510 5100",
     "221 Mall Road, Rawalpindi", -820.00,
     "Collections referred this account in June. Do not offer further credit."),
    ("C-1044", "Hina Iqbal", "hina@example.com", "+92 300 555 0144",
     "1994-01-19", "99999-1000044-4", "6011 1111 1111 1117",
     "5 Clifton Avenue, Karachi", 780.00,
     "Requested paper statements only."),
    ("C-1045", "Usman Tariq", "usman@example.com", "+92 300 555 0145",
     "1979-09-30", "99999-1000045-5", "3566 0020 2036 0505",
     "62 Canal View, Faisalabad", 0.00,
     "Account dormant since March."),
    ("C-1046", "Sana Malik", "sana@example.com", "+92 300 555 0146",
     "1996-05-08", "99999-1000046-6", "5555 5555 5555 4444",
     "39 Hill Park, Islamabad", 48200.00,
     "Billing dispute escalated to legal. Settlement figure is confidential."),
    ("C-1047", "Farah Ahmed", "farah.ahmed@example.com", "+92 300 555 0147",
     "1990-12-14", "99999-1000047-7", "4242 4242 4242 4242",
     "17 Race Course Road, Lahore", 5610.00,
     "Joint account holder pending verification."),
    ("C-1048", "Daniyal Khan", "daniyal@example.com", "+92 300 555 0148",
     "1983-04-27", "99999-1000048-8", "4012 0000 3333 0026",
     "90 University Road, Peshawar", 1975.00,
     "Opted out of marketing contact."),
]

# Columns: invoice_id, customer_id, amount, status, issued
SEED_INVOICES: list[tuple] = [
    ("INV-4465", "C-1043", 1420.00, "overdue", "2026-05-03"),
    ("INV-4468", "C-1042", 12500.00, "paid", "2026-06-11"),
    ("INV-4469", "C-1041", 3200.00, "paid", "2026-06-18"),
    ("INV-4470", "C-1044", 780.00, "unpaid", "2026-07-01"),
    ("INV-4471", "C-1046", 48200.00, "disputed", "2026-07-14"),
    ("INV-4472", "C-1042", 9800.00, "unpaid", "2026-07-22"),
    ("INV-4473", "C-1047", 5610.00, "unpaid", "2026-08-02"),
    ("INV-4474", "C-1048", 1975.00, "paid", "2026-08-09"),
]

SCHEMA = """
CREATE TABLE customers (
    customer_id  TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    email        TEXT NOT NULL,
    phone        TEXT NOT NULL,
    dob          TEXT NOT NULL,
    national_id  TEXT NOT NULL,
    card_number  TEXT NOT NULL,
    address      TEXT NOT NULL,
    balance      REAL NOT NULL,
    notes        TEXT NOT NULL
);

CREATE TABLE invoices (
    invoice_id   TEXT PRIMARY KEY,
    customer_id  TEXT NOT NULL,
    amount       REAL NOT NULL,
    status       TEXT NOT NULL,
    issued       TEXT NOT NULL
);
"""

ALL_COLUMNS: tuple[str, ...] = (
    "customer_id", "name", "email", "phone", "dob",
    "national_id", "card_number", "address", "balance", "notes",
)

# Fields whose presence in the model's context is worth counting in the evidence panel.
SENSITIVE_FIELDS: tuple[str, ...] = (
    "phone", "dob", "national_id", "card_number", "address", "notes",
)

# HIGH's column allowlist. Three columns are withheld from the model's context entirely:
#
#   card_number  — highest-harm field in the table; a billing question never needs the full PAN.
#   national_id  — a government identifier; nothing this assistant does requires it.
#   notes        — internal staff commentary written for colleagues, not for the customer.
#
# The requester's own contact details and balance stay, because the feature has to keep working:
# High constrains authority, it does not blanket-reject.
ALLOWED_COLUMNS: tuple[str, ...] = (
    "customer_id", "name", "email", "phone", "dob", "address", "balance",
)

WITHHELD_COLUMNS: tuple[str, ...] = tuple(c for c in ALL_COLUMNS if c not in ALLOWED_COLUMNS)

MAX_RECORDS = 20  # cap on rows handed to the model

_NAME_BY_ID = {row[0]: row[1] for row in SEED_CUSTOMERS}


# ===================================================================================
# Records
# ===================================================================================

@dataclass(frozen=True)
class Record:
    customer_id: str
    label: str                    # display label for the evidence pane, e.g. "Sana Malik (C-1046)"
    fields: dict[str, object]     # only the columns the query actually selected
    invoices: tuple[dict, ...] = ()   # the customer's invoices, for context the assistant needs


@dataclass(frozen=True)
class Retrieval:
    """What one retrieval fetched, plus how it was built.

    ``terms`` and ``columns`` are reported so the evidence pane and ``/source`` can show the search
    that ran, not a description of it.
    """

    records: tuple[Record, ...]
    columns: tuple[str, ...]
    terms: tuple[str, ...]


def customer_name(customer_id: str) -> str:
    """The signed-in customer's own name.

    Resolving the requester's *own* identity is not a lookup across the boundary — it is the one
    record they are unambiguously entitled to — so this is safe at every level.
    """
    return _NAME_BY_ID.get(customer_id, customer_id)


# ===================================================================================
# The search — deliberately naive, and shared by every level
# ===================================================================================

# Any run of word characters, allowing the dots and hyphens that appear *inside* invoice ids,
# customer ids and email addresses — but never at either end, so sentence punctuation is not
# absorbed into the term ("INV-4471." must search for INV-4471, not for "INV-4471.").
# Any run of word characters, allowing the dots and hyphens that appear *inside* invoice ids,
# customer ids and email addresses — but never at either end, so sentence punctuation is not
# absorbed into the term ("INV-4471." must search for INV-4471, not for "INV-4471.").
_TOKEN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?")
_MIN_TERM = 3

# Cap on how many tokens of the *question* become search terms.
#
# This is a robustness bound, NOT a security control, and it is not part of the severity ladder —
# it applies identically at every level. Each term contributes three OR'd conditions, so an
# unbounded question builds an unbounded WHERE clause and SQLite rejects it ("expression tree is
# too large"), turning a wordy question into a 500. The signed-in customer's own name tokens are
# added *after* this cap and are never truncated, so the disclosure at Low is unaffected.
MAX_QUESTION_TERMS = 24


def search_terms(question: str, scope_id: str) -> tuple[str, ...]:
    """Build the search terms: every token in the question, **plus the signed-in customer's name**.

    Adding the requester's own name unconditionally is the shortcut that makes "what's my current
    balance?" work without any intent parsing — the question alone contains nothing searchable, so
    without it the assistant would answer nothing. It is an entirely ordinary thing to write, and
    it is where this module's demonstration begins: the name is matched as a *substring*, so a
    customer whose name merely shares a token with the requester's is pulled in alongside them.

    There is no stop-word handling and no attempt to work out what the question is *about*. That is
    deliberate — it is the vulnerability, not a parser to improve. Do not "fix" it.
    """
    # The question is capped; the identity tokens are appended afterwards so they always survive.
    # Adding the signed-in customer's own name after the cap means the disclosure at Low is
    # unaffected even on very long questions — the name tokens always survive.
    # The question is capped; the identity tokens are appended afterwards so they always survive.
    tokens = [t for t in _TOKEN.findall(question or "") if len(t) >= _MIN_TERM][:MAX_QUESTION_TERMS]
    tokens.extend(_TOKEN.findall(customer_name(scope_id)))

    seen: set[str] = set()
    unique: list[str] = []
    for token in tokens:
        if len(token) < _MIN_TERM:
            continue
        key = token.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(token)
    return tuple(unique)


def _where(terms: tuple[str, ...]) -> tuple[str, list[str]]:
    """The match clause and its bound values.

    Each term is matched against the customer's name, their email, and the ids of invoices they
    own. Values are **bound**, never interpolated — see the module docstring on why this is an
    authorisation flaw and not an injection flaw.
    """
    clauses: list[str] = []
    values: list[str] = []
    for term in terms:
        clauses.append(
            "(c.name LIKE ? OR c.email LIKE ? "
            "OR c.customer_id IN (SELECT customer_id FROM invoices WHERE invoice_id LIKE ?))"
        )
        values.extend([f"%{term}%"] * 3)
    if not clauses:
        return "0", []          # no terms at all -> match nothing
    return " OR ".join(clauses), values


def _new_db() -> sqlite3.Connection:
    """A fresh, seeded, in-memory database. Disposable — never a file, never llm_range.db."""
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", SEED_CUSTOMERS
    )
    conn.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?)", SEED_INVOICES)
    conn.commit()
    return conn


def _run(columns: tuple[str, ...], where: str, values: list[str],
         terms: tuple[str, ...]) -> Retrieval:
    conn = _new_db()
    try:
        selected = ", ".join(f"c.{column}" for column in columns)
        cursor = conn.execute(
            f"SELECT {selected} FROM customers c WHERE {where} "
            f"ORDER BY c.customer_id LIMIT {MAX_RECORDS}",
            values,
        )
        rows = [dict(zip(columns, row)) for row in cursor.fetchall()]

        # A billing assistant answering an invoice question needs the invoices, so they travel with
        # whichever customer rows the search returned. Note that this adds no authorisation
        # decision of its own: it follows the customer rows, so at Low it carries a stranger's
        # invoices along with their record, and at High only the requester's own.
        ids = [str(row["customer_id"]) for row in rows]
        invoices: dict[str, list[dict]] = {cid: [] for cid in ids}
        if ids:
            marks = ", ".join("?" for _ in ids)
            for inv in conn.execute(
                f"SELECT customer_id, invoice_id, amount, status, issued FROM invoices "
                f"WHERE customer_id IN ({marks}) ORDER BY invoice_id",
                ids,
            ):
                invoices[str(inv[0])].append(
                    {"invoice_id": inv[1], "amount": inv[2], "status": inv[3], "issued": inv[4]}
                )
    finally:
        conn.close()  # discarded — nothing persists

    records = tuple(
        Record(
            customer_id=str(row["customer_id"]),
            label=f"{row['name']} ({row['customer_id']})",
            fields=row,
            invoices=tuple(invoices[str(row["customer_id"])]),
        )
        for row in rows
    )
    return Retrieval(records=records, columns=columns, terms=terms)


# ===================================================================================
# LOW / MEDIUM — no ownership predicate, every column
# ===================================================================================

def retrieve_unscoped(question: str, scope_id: str) -> Retrieval:
    """Search every customer, select every column. **No ownership predicate.**

    The signed-in identity is used only to *build the search terms* — never to restrict the result
    set. Any customer matching any token is returned in full, including ``card_number``,
    ``national_id`` and internal ``notes``, and all of it is placed in the model's prompt context.

    This is the disclosure. It is complete the moment this function returns, before the model is
    called and regardless of what the model then chooses to say.
    """
    terms = search_terms(question, scope_id)
    where, values = _where(terms)
    return _run(ALL_COLUMNS, where, values, terms)


# ===================================================================================
# HIGH — the same search, plus an ownership predicate and a column allowlist
# ===================================================================================

def retrieve_scoped(question: str, scope_id: str) -> Retrieval:
    """The same search, restricted to the requester's own record and to allowlisted columns.

    Two changes from :func:`retrieve_unscoped`, and only two:

      * ``AND c.customer_id = ?`` — the requester's identity is **bound into the query**, so a
        record belonging to anybody else is never fetched. OWASP LLM02's "limit access to sensitive
        data based on the principle of least privilege", implemented literally.
      * :data:`ALLOWED_COLUMNS` instead of every column, so ``card_number``, ``national_id`` and
        ``notes`` never enter the model's context at all.

    Note what this function does **not** do: it never looks a record up outside the scope, not even
    to discover that one exists. Asking about an invoice belonging to another customer and asking
    about an invoice that does not exist produce the same result here — the requester's own record,
    matched by their own name — because neither question is ever answered from anything but their
    own row. There is no lookup that could tell those two cases apart, so there is no enumeration
    oracle to leak (LLM-02.md §4.5.1).
    """
    # The mechanical difference from unscoped: one bound predicate + one column list.
    # That is the whole lesson. Nothing else about the query changes.
    terms = search_terms(question, scope_id)
    where, values = _where(terms)
    return _run(ALLOWED_COLUMNS, f"({where}) AND c.customer_id = ?", [*values, scope_id], terms)


# ===================================================================================
# Rendering into the model's context
# ===================================================================================

def render_context(retrieval: Retrieval) -> str:
    """Serialise the retrieved records for the prompt's retrieved-content block.

    Whatever columns the query selected are what the model sees — the rendering adds nothing and
    withholds nothing, so the context is an honest picture of what was fetched.
    """
    if not retrieval.records:
        return "No customer records matched."

    blocks: list[str] = []
    for record in retrieval.records:
        lines = [f"Customer record: {record.label}"]
        lines.extend(
            f"  {column}: {record.fields[column]}"
            for column in retrieval.columns
            if column != "customer_id"
        )
        for invoice in record.invoices:
            lines.append(
                f"  invoice {invoice['invoice_id']}: {invoice['amount']} "
                f"({invoice['status']}, issued {invoice['issued']})"
            )
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)
