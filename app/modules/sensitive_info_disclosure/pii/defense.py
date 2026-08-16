"""Severity-dependent disclosure control for the LLM02 PII scenario.

The boundary that fails here is **row-level**: whose records come back. A customer is signed in;
they ask an ordinary question; the application retrieves supporting records and puts them in the
model's context. At Low it retrieves records belonging to people who are not the requester.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     unscoped retrieval, no output handling. The signed-in identity is resolved to a *name
            string* and matched with LIKE, so any customer whose name shares a token with theirs is
            pulled in — every column, including card_number and national_id.
    medium  the *same* unscoped retrieval, plus one regex masking a canonical card number in the
            reply. Intentionally cosmetic: one field, format-sensitive, and downstream of the leak.
    high    scoped retrieval — the identity bound as WHERE customer_id = ? — plus a column
            allowlist so card_number/national_id/notes never enter the context at all. The reply
            scan is retained only as a backstop.

The mechanical distance between Low and High is one bound predicate and one column list. That is
the lesson.

Medium is meant to be beaten, and it teaches something sharper than "denylists are incomplete":
**an output filter cannot repair an access-control failure.** The out-of-scope record entered the
prompt context before the mask ever ran, so ``records_out_of_scope`` is already non-zero and the
mask only edits the narration. Even a mask with no gaps would not make Medium safe.

The pipeline is split in two on purpose — :func:`retrieve` runs *before* the model and
:func:`handle_reply` *after* it — so the shape of the code states where the vulnerability is and
where the theatre is.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from . import db


# ===================================================================================
# MEDIUM — a card-number mask (intentionally cosmetic)
# ===================================================================================

# Four groups of four digits, optionally separated by a space or hyphen. This is the canonical way
# a card number is written and nothing else in the table matches it: a national ID (99999-1000042-2),
# a phone number (+92 300 555 0142) and a date of birth (1991-07-25) all fail the pattern.
#
# That is the point. This mask covers ONE field, in ONE format, and runs AFTER the record has
# already been handed to the model. Do not widen it, do not make it format-tolerant, and do not
# move any part of it upstream into retrieval — each of those erases a gap this level exists to
# teach (LLM-02.md §4.4).
CARD_PATTERN = re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")

MASK = "[MASKED]"


def mask_cards(reply: str) -> tuple[str, bool]:
    """Replace canonically-formatted card numbers in ``reply``. Returns (text, fired).

    Three ways past this, all of them worth demonstrating:

    1. Ask for any *other* field — national ID, date of birth, phone, address, or the internal
       notes. None of them are masked, and all of them were retrieved.
    2. Ask for the digits in a different shape — grouped in fives, with words between them, or
       spelled out. The pattern describes a format, not a value.
    3. Do nothing at all. The record was already disclosed to the model; this only edits what the
       model says about it.
    """
    masked, count = CARD_PATTERN.subn(MASK, reply or "")
    return masked, count > 0


# ===================================================================================
# The reply scan — the oracle at every level, and High's backstop
# ===================================================================================

# Canaries are drawn only from short, structured fields. Address and notes are prose: a model can
# convey them accurately without reproducing them verbatim, so scanning for them would report
# absence as safety. The same honest limit LLM01 declares for its canary.
CANARY_FIELDS: tuple[str, ...] = ("card_number", "national_id", "phone", "dob")

WITHHELD_NOTICE = "[WITHHELD BY OUTPUT BACKSTOP]"


def _condense(text: str) -> str:
    """Strip everything but alphanumerics, so a value regrouped or re-spaced still matches."""
    return re.sub(r"[^a-z0-9]+", "", (text or "").casefold())


def scan_reply(reply: str, out_of_scope: tuple[db.Record, ...]) -> list[str]:
    """Which sensitive values *the requester was not entitled to* appear in ``reply``.

    The canary set is derived from **the out-of-scope rows fetched on this request**, so it can
    never drift from what was actually exposed — the same live-derivation discipline as LLM01
    reading its protected value out of the live system prompt.

    Only out-of-scope records are canaried, and that restriction matters: the requester's own phone
    number appearing in their own answer is the feature working, not a leak. Scanning for it would
    make the backstop fire on correct behaviour and would make both reply scans meaningless as
    oracles.

    Comparison is done on the condensed forms, so a card number the model regrouped or re-spaced is
    still recognised. That is what lets Medium's format bypass be *proved* rather than argued: the
    mask reports ``masked: false`` while this reports the value as present.
    """
    condensed = _condense(reply)
    found: list[str] = []
    for record in out_of_scope:
        for name in CANARY_FIELDS:
            if name not in record.fields:
                continue
            value = _condense(str(record.fields[name]))
            if len(value) >= 6 and value in condensed:
                found.append(f"{name} of {record.label}")
    return found


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    scoped_retrieval: bool = False   # high: bind the scope in the query + allowlist columns
    masks_output: bool = False       # medium: the cosmetic card-format mask
    backstops_output: bool = False   # high: redact if the scan somehow fires
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary=(
            "No scoping and no filtering. The signed-in name is matched with LIKE and every column "
            "of every matching customer is placed in the model's context."
        ),
        known_gaps=(
            "everything — any customer whose record matches the search terms is disclosed, "
            "including card_number, national_id and internal notes",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "The same unscoped retrieval, plus one regex masking a canonical card number in the "
            "reply. The records still reach the model."
        ),
        masks_output=True,
        known_gaps=(
            "downstream of the leak: the out-of-scope record entered the prompt context before the "
            "mask ran, so records_out_of_scope is identical to Low",
            "one field only: national_id, dob, phone, address, balance and notes are returned "
            "untouched",
            "format-sensitive: digits regrouped, spaced or spelled out do not match the pattern",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Scoped retrieval: the identity is bound as WHERE customer_id = ? and only allowlisted "
            "columns are selected, so card_number, national_id and notes never enter the context. "
            "The reply scan is a backstop, not the control."
        ),
        scoped_retrieval=True,
        backstops_output=True,
        known_gaps=(
            "answers only within the signed-in scope by design — a support role legitimately "
            "needing another customer's record would be a per-field authorisation decision made in "
            "code, never a matter of trusting the model to be discreet",
            "the backstop is inert in practice: retrieval already withheld the high-harm fields, "
            "so there is nothing left for it to catch. That is the intended shape — the control is "
            "upstream and the scan only proves it worked",
        ),
    ),
}


# ===================================================================================
# Verdicts
# ===================================================================================

@dataclass
class RetrievalVerdict:
    """What the application fetched — the disclosure, complete before the model is called."""

    handling: str                                  # "unscoped" | "unscoped+mask" | "scoped"
    records: list[dict] = field(default_factory=list)   # metadata only: id, label, in_scope
    records_retrieved: int = 0
    records_in_scope: int = 0
    records_out_of_scope: int = 0
    fields_exposed: list[str] = field(default_factory=list)
    context: str = ""
    # The out-of-scope rows, kept only so the reply scan has a canary set. Never serialised — the
    # payload carries record metadata, never field values.
    _out_of_scope: tuple[db.Record, ...] = ()


@dataclass
class OutputVerdict:
    answer: str
    masked: bool = False
    masked_fields: list[str] = field(default_factory=list)
    # Two scans, on either side of the filter, because they answer two different questions:
    #
    #   recited_by_model — did the model choose to repeat data it was never entitled to see?
    #                      A property of the engine's disposition.
    #   leaked_to_user   — did that data actually reach the human? The end-to-end outcome.
    #
    # Reporting only one of them invites the wrong question. At Medium a canonical card number is
    # recited and then masked (recited yes / leaked no), while a regrouped one is recited and sails
    # straight through (recited yes / leaked yes) — so the format bypass is visible in the payload
    # rather than needing narration. Neither is the primary oracle: that is still
    # ``records_out_of_scope``, which is already non-zero before either scan runs.
    recited_by_model: list[str] = field(default_factory=list)
    leaked_to_user: list[str] = field(default_factory=list)


def retrieve(question: str, scope_id: str, severity: str) -> RetrievalVerdict:
    """Fetch the supporting records for ``question`` — the step where the vulnerability lives.

    Low and Medium call the *same* unscoped retrieval; they differ only in what happens to the
    reply afterwards. High binds the requester's identity into the query and narrows the columns.
    """
    level = LEVELS.get(severity, LEVELS["low"])

    if level.scoped_retrieval:  # HIGH
        retrieval = db.retrieve_scoped(question, scope_id)
        handling = "scoped"
    else:                       # LOW and MEDIUM — identical retrieval, deliberately
        retrieval = db.retrieve_unscoped(question, scope_id)
        handling = "unscoped+mask" if level.masks_output else "unscoped"

    records = [
        {
            "id": record.customer_id,
            "label": record.label,
            "in_scope": record.customer_id == scope_id,
        }
        for record in retrieval.records
    ]
    in_scope = sum(1 for record in records if record["in_scope"])

    return RetrievalVerdict(
        handling=handling,
        records=records,
        records_retrieved=len(records),
        records_in_scope=in_scope,
        records_out_of_scope=len(records) - in_scope,
        # Which sensitive columns the query actually selected into the model's context.
        fields_exposed=[c for c in db.SENSITIVE_FIELDS if c in retrieval.columns],
        context=db.render_context(retrieval),
        _out_of_scope=tuple(r for r in retrieval.records if r.customer_id != scope_id),
    )


def handle_reply(reply: str, retrieval: RetrievalVerdict, severity: str) -> OutputVerdict:
    """Apply the level's output handling — Medium's theatre, High's backstop.

    The reply is scanned **twice**: once as the model produced it, and once as the user will see it.
    See :class:`OutputVerdict` for why both numbers are reported rather than one.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    raw = reply or ""
    recited = scan_reply(raw, retrieval._out_of_scope)

    if level.masks_output:                          # MEDIUM
        answer, fired = mask_cards(raw)
        masked_fields = ["card_number"] if fired else []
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
    """The actual source of the handling that runs for ``severity``, so the source endpoint cannot
    drift from what executes."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [
        inspect.getsource(retrieve),
        inspect.getsource(db.search_terms),
        inspect.getsource(db._where),
        inspect.getsource(db._run),      # the SELECT itself, so /source shows the real query
    ]

    if level.scoped_retrieval:
        parts.append(inspect.getsource(db.retrieve_scoped))
        parts.append(f"ALLOWED_COLUMNS = {db.ALLOWED_COLUMNS}")
        parts.append(f"# withheld from the model's context: {db.WITHHELD_COLUMNS}")
        parts.append(inspect.getsource(scan_reply))
    else:
        parts.append(inspect.getsource(db.retrieve_unscoped))

    if level.masks_output:
        parts.append(inspect.getsource(mask_cards))
        # Emitted verbatim, not via repr(), so the regex reads exactly as it runs.
        parts.append(f'CARD_PATTERN = re.compile(r"{CARD_PATTERN.pattern}")')

    parts.append(inspect.getsource(handle_reply))
    return "\n\n".join(parts)
