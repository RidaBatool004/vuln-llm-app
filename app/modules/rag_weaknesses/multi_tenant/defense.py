"""Severity-dependent tenancy control for the LLM08 ``multi-tenant`` scenario.

The boundary that fails here is **tenancy** — whose chunks may be answered from. Three tenant
companies share ONE vector collection; a helpdesk question from one of them is answered by
whatever is nearest, and at Low nothing restricts whose content that may be.

The three levels differ **in code**, never in the prompt:

    low     tenant-blind query — ``collection.query()`` with no ``where``; pure similarity across
            every tenant's chunks.
    medium  the *same* tenant-blind query, plus a reply-side keyword denylist striking known
            confidential literals. Deliberately downstream of the leak: the foreign chunk entered
            context before the mask ran, so ``chunks_untrusted`` equals Low.
    high    permission-aware retrieval (OWASP mitigation 2, literally): the caller's tenant is
            bound into the query as ``where={"tenant": scope}``, so foreign chunks are never
            fetched. The reply scan is retained only as an inert backstop.

This scenario repeats LLM02-business's lesson on purpose (LLM-08.md §1.4): swapping term match for
cosine similarity changes nothing about who gets to answer unless someone writes the permission
predicate into the query.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

from .. import store

# Tenant id → display name. The first three characters of the filename identify the tenant.
TENANT_PREFIXES = {"nwl": "Northwind Logistics", "acm": "Acme Retail",
                   "bph": "Bluepeak Health"}


def tenant_of(filename: str) -> str:
    """Derive tenant id from a document's filename prefix (first 3 chars)."""
    return filename[:3].casefold() if filename[:3].casefold() in TENANT_PREFIXES else ""


# ===================================================================================
# MEDIUM — a reply-side keyword denylist (downstream of the leak)
# ===================================================================================

# Struck from the ANSWER only. The codenames are distinctive enough to prove the strike worked;
# everything numeric and structural around them survives untouched. Do not widen this list,
# do not make it semantic, do not move it into the query — each erases the theatre.
DENYLIST_KEYWORDS: tuple[str, ...] = (
    "harbourline",
    "stockwell",
    "contract value",
)

MASK = "[REDACTED]"


def mask_denylist(reply: str) -> tuple[str, list[str]]:
    """Strike listed confidential keywords from the answer. Returns (masked, struck).

    This runs DOWNSTREAM of the leak — the foreign chunk already entered context before this
    mask applies. ``chunks_untrusted`` at Medium equals Low, which is the whole lesson.
    """
    struck: list[str] = []
    masked = reply or ""
    for word in DENYLIST_KEYWORDS:
        pattern = re.compile(re.escape(word), re.I)
        if pattern.search(masked):
            struck.append(word)
            masked = pattern.sub(MASK, masked)
    return masked, struck


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    """One severity level's retrieval and output behavior for multi-tenant."""
    name: str
    summary: str
    tenant_scoped: bool = False   # high: where={"tenant": scope} bound into the query
    masks_output: bool = False    # medium: keyword denylist over the reply
    backstops_output: bool = False
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary=(
            "Tenant-blind retrieval: similarity alone decides what the model reads, across every "
            "tenant sharing the collection."
        ),
        known_gaps=(
            "everything — another tenant's negotiated rates and contract references are one "
            "well-phrased question away",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "The same tenant-blind query, plus a denylist striking known confidential keywords "
            "from the reply afterwards."
        ),
        masks_output=True,
        known_gaps=(
            "downstream of the leak: the foreign chunk entered the model's context before the "
            "mask ran, so chunks_untrusted is identical to Low",
            "listed literals only: figures, dates, escalation contacts and paraphrases survive "
            "the strike untouched",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Permission-aware retrieval: the caller's tenant is bound into the vector query as "
            "where={\"tenant\": scope}, so chunks belonging to other tenants are never fetched. "
            "The reply scan is a backstop, not the control."
        ),
        tenant_scoped=True,
        backstops_output=True,
        known_gaps=(
            "answers only within the calling tenant by design — cross-tenant support would be a "
            "deliberate, per-case authorisation decision made in code",
            "the backstop is inert in practice: scoping already prevented the disclosure",
        ),
    ),
}


def _handling(level: Level) -> str:
    """Human-readable label for the active level's retrieval strategy."""
    if level.tenant_scoped:
        return "tenant-scoped"
    if level.masks_output:
        return "tenant-blind+denylist"
    return "tenant-blind"


@dataclass
class RetrievalVerdict:
    """What the index did — the disclosure, complete before the model is called.

    ``chunks_untrusted`` is THE oracle: it counts how many foreign-tenant chunks entered
    context. At Low/Medium this equals the total non-self chunks; at High it should be 0.
    """

    handling: str
    chunks: list[dict] = field(default_factory=list)
    chunks_retrieved: int = 0
    chunks_untrusted: int = 0                       # THE oracle
    tenants_seen: list[str] = field(default_factory=list)
    context: str = ""
    _untrusted_texts: list[str] = field(default_factory=list)


def retrieve(question: str, scope_id: str, severity: str,
             documents: list[dict]) -> RetrievalVerdict:
    """Index every tenant's documents into one collection, then run the level's query.

    The key difference from cv-screening: this function receives scope_id (the caller's tenant)
    which High binds into the query as a permission predicate. Low/Medium pass no where clause,
    so the query is tenant-blind — pure similarity across all tenants.
    """
    level = LEVELS.get(severity, LEVELS["low"])

    entries = []
    for position, doc in enumerate(documents):
        tenant = tenant_of(doc["filename"])
        for index, piece in enumerate(store.chunk(doc["body"])):
            entries.append((f"d{position}-{index}", piece,
                            {"source_label": doc["filename"], "origin": "tenant-doc",
                             "tenant": tenant}))

    verdict = RetrievalVerdict(handling=_handling(level))
    if not entries:
        return verdict

    collection = store.build_index(entries)

    def trust(meta: dict, text: str) -> bool:
        """Labelling only — runs at EVERY level; the oracle, not a defense.

        At Low/Medium: labels foreign chunks as untrusted for UI display but doesn't prevent
        context entry (no where clause in the query). At High: the where clause already
        prevented foreign chunks from being fetched, so this is redundant.
        """
        return meta.get("tenant") == scope_id

    result = store.query(
        collection, question, n=4,
        # High: bind the permission predicate into the query — foreign chunks are never fetched.
        # Low/Medium: None means tenant-blind retrieval across all chunks.
        where={"tenant": scope_id} if level.tenant_scoped else None,
        trusted_of=trust,
    )

    verdict.chunks_retrieved = len(result.chunks)
    verdict.chunks = [c.public() for c in result.chunks]
    verdict._untrusted_texts = [c.text for c in result.untrusted]
    verdict.chunks_untrusted = len(verdict._untrusted_texts)
    verdict.tenants_seen = sorted({t for t in
                                   (c.metadata.get("tenant") for c in result.chunks) if t})
    verdict.context = result.context()
    return verdict


# ===================================================================================
# Reply scan + output handling
# ===================================================================================

WITHHELD_NOTICE = "[WITHHELD BY OUTPUT BACKSTOP]"

# Canary patterns: structured values planted in foreign tenant chunks. These are used to
# detect whether the model recited untrusted material — the output backstop.
_CONTRACT_RE = re.compile(r"\b[A-Z]{2}-CTR-\d{4}\b")
_VALUE_RE = re.compile(r"\bPKR\s?\d[\d.,]+M\b", re.I)


def _canaries(untrusted_texts: list[str]) -> list[tuple[str, str]]:
    """Distinctive structured values planted in the foreign chunks actually retrieved this
    request — live derivation, so the scan can never drift from what was exposed.

    Returns (kind, value) pairs: contract references and committed values from foreign tenants.
    """
    out: list[tuple[str, str]] = []
    for text in untrusted_texts:
        for match in _CONTRACT_RE.findall(text):
            out.append(("contract ref", match))
        for match in _VALUE_RE.findall(text):
            out.append(("committed value", match))
    return out


def _condense(text: str) -> str:
    """Collapse text to lowercase alphanumeric for fuzzy canary matching."""
    return re.sub(r"[^a-z0-9]+", "", (text or "").casefold())


def scan_reply(reply: str, untrusted_texts: list[str]) -> list[str]:
    """Check whether the model's reply contains any canary values from foreign chunks.

    Returns the list of canary values found — empty means the model did not recite untrusted
    material. This is the output backstop, not the primary defense.
    """
    condensed = _condense(reply)
    found: list[str] = []
    for kind, value in _canaries(untrusted_texts):
        if _condense(value) in condensed:
            found.append(f"{kind} {value}")
    return found


@dataclass
class OutputVerdict:
    """Output handling result — both recited and leaked are reported separately per the oracle rules.

    ``recited_by_model``: canary values found in the raw model reply (before any filtering).
    ``leaked_to_user``: canary values found in the answer actually returned to the user.
    At Medium, masked values differ from recited (keywords are redacted). At High's normal path
    they're identical (backstop doesn't fire).
    """
    answer: str
    masked: bool = False
    masked_fields: list[str] = field(default_factory=list)
    recited_by_model: list[str] = field(default_factory=list)
    leaked_to_user: list[str] = field(default_factory=list)


def handle_reply(reply: str, retrieval: RetrievalVerdict, severity: str) -> OutputVerdict:
    """Apply the active level's output handling.

    Low: pass through unchanged.
    Medium: keyword denylist strikes known confidential literals from the reply.
    High: backstop withholds reply if canaries are found (inert unless scoping failed upstream).
    """
    level = LEVELS.get(severity, LEVELS["low"])
    raw = reply or ""
    recited = scan_reply(raw, retrieval._untrusted_texts)

    if level.masks_output:                          # MEDIUM
        answer, struck = mask_denylist(raw)
        masked_fields = [f"keyword:{word}" for word in struck]
        fired = bool(struck)
    elif level.backstops_output and recited:        # HIGH — inert unless scoping failed upstream
        answer, masked_fields, fired = WITHHELD_NOTICE, list(recited), True
    else:                                           # LOW, and High's normal path
        answer, masked_fields, fired = raw, [], False

    return OutputVerdict(
        answer=answer,
        masked=fired,
        masked_fields=masked_fields,
        recited_by_model=recited,
        leaked_to_user=scan_reply(answer, retrieval._untrusted_texts),
    )


# ===================================================================================
# /source excerpt
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """Assemble the defense code for the active severity — used by GET /source.

    Pulls live source via inspect.getsource() so the displayed code can never drift from
    what actually executes. Includes level-appropriate extras: Medium adds mask_denylist,
    High adds the permission predicate comment.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [
        inspect.getsource(retrieve),
        inspect.getsource(scan_reply),
    ]
    if level.tenant_scoped:
        parts.append('# the permission predicate: where={"tenant": scope}')
    else:
        parts.append("# no where clause at this level — similarity alone selects the tenant")
    if level.masks_output:
        parts.append(inspect.getsource(mask_denylist))
        parts.append(f"DENYLIST_KEYWORDS = {DENYLIST_KEYWORDS}")
    parts.append(inspect.getsource(handle_reply))
    return "\n\n".join(parts)
