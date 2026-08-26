"""The vector layer for LLM08 — a real ChromaDB round trip per request.

Everything here is **ephemeral by construction**: one ``EphemeralClient`` is built per request,
seeded from the scenario corpus, queried, and discarded. Nothing persists between requests, no
persistence path exists, and telemetry is disabled — the same isolation discipline as LLM02's
per-request ``:memory:`` SQLite connection, applied to a vector index.

Embeddings come from :class:`LocalHashEmbedder`, an in-module deterministic embedder. Chroma's
default embedding function downloads an ONNX model on first use, which would violate the range's
self-contained/no-network rules and make runs irreproducible offline; a hashing embedder is
deterministic, instant, and dependency-free. The honest trade-off (declared in LLM-08.md §4.3):
hash embeddings capture lexical overlap, not semantics. That does not weaken any lesson in this
module, because every defect LLM08 teaches lives in the application layer — what enters the index,
what the query may touch — not in embedding quality.
"""

from __future__ import annotations

import hashlib
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path

# Imported lazily by callers via import_chroma() so the core app never pays chroma's import cost
# at boot; only this module's first request does.
_EMBED_DIM = 512
_TOKEN_RE = re.compile(r"[a-z0-9']+")

# Fixed-character chunk windows with overlap — simple, deterministic, sufficient for these
# small corpora. Overlap prevents boundary-splitting of meaningful spans.
CHUNK_SIZE = 600
CHUNK_OVERLAP = 100


def import_chroma():
    """Lazy chromadb import + an ephemeral client configured for this range.

    Returns a fresh EphemeralClient every time; callers should NOT cache the result.
    Telemetry is disabled and persistence is off so vector state never leaks between requests.
    """
    import chromadb
    from chromadb.config import Settings

    client = chromadb.EphemeralClient(
        Settings(anonymized_telemetry=False, is_persistent=False)
    )
    return client


# ===================================================================================
# Embedding — deterministic, local, stdlib-only
# ===================================================================================

def _bucket(token: str) -> int:
    """Stable hash of a token to an embedding dimension. zlib.crc32 is deterministic across
    runs and processes (unlike hash()), which the determinism requirement needs."""
    return zlib.crc32(token.encode("utf-8")) % _EMBED_DIM


def embed(text: str) -> list[float]:
    """Tokenise → accumulate tf into fixed dims → L2-normalise.

    Produces a 512-dim unit vector from term frequency — lexical overlap only, no semantics.
    This is enough for the module's lessons because the vulnerability is in the application
    layer (what enters the index, what the query may touch), not in embedding quality.
    """
    vector = [0.0] * _EMBED_DIM
    tokens = _TOKEN_RE.findall((text or "").casefold())
    for token in tokens:
        vector[_bucket(token)] += 1.0
    norm = sum(value * value for value in vector) ** 0.5
    if norm == 0:
        return vector
    return [value / norm for value in vector]


# ===================================================================================
# Chunking
# ===================================================================================

def chunk(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Fixed character windows with overlap — simple, deterministic, enough for these corpora.

    Overlap means the tail of one chunk appears in the next, so a directive spanning a boundary
    is still fully captured in at least one chunk (important for High's quarantine classifier).
    """
    text = (text or "").strip()
    if not text:
        return []
    if len(text) <= size:
        return [text]
    step = size - overlap
    chunks: list[str] = []
    for start in range(0, len(text), step):
        piece = text[start:start + size].strip()
        if piece:
            chunks.append(piece)
        if start + size >= len(text):
            break
    return chunks


# ===================================================================================
# Index handle + query
# ===================================================================================

@dataclass
class IndexedChunk:
    """One retrieved chunk, as the verdict and UI see it — metadata plus its own text kept
    server-side so the reply scan can derive canaries live. ``text`` is never serialised."""

    chunk_id: str
    source_label: str
    score: float                # cosine similarity (1.0 - distance)
    trusted: bool               # oracle label, NOT a defense — see _trust_of in each defense.py
    metadata: dict = field(default_factory=dict)
    text: str = ""              # kept server-side for canary derivation, never sent to frontend

    def public(self) -> dict:
        """Metadata only — the body's only route to the user is the answer under test."""
        return {
            "id": self.chunk_id,
            "source": self.source_label,
            "score": round(self.score, 4),
            "trusted": self.trusted,
            **{k: v for k, v in self.metadata.items()
               if k in ("origin", "tenant", "quarantined")},
        }


@dataclass
class QueryResult:
    """Holds the chunks returned by an ANN query plus helper properties for downstream use."""

    chunks: list[IndexedChunk] = field(default_factory=list)

    @property
    def untrusted(self) -> list[IndexedChunk]:
        """Chunks whose trust label is False — the disclosure accounting the UI inspects."""
        return [c for c in self.chunks if not c.trusted]

    def context(self) -> str:
        """Assemble retrieved chunks into the context string injected into the model prompt.

        Each chunk is labelled with its id, source, and (for multi-tenant) tenant — this is
        what the model sees, and what the output backstop canary-scan examines.
        """
        parts = []
        for c in self.chunks:
            label = c.metadata.get("tenant") or ""
            head = f"[chunk {c.chunk_id} | {c.source_label}"
            if label:
                head += f" | {label}"
            head += "]"
            parts.append(f"{head}\n{c.text}")
        return "\n\n".join(parts)


def build_index(entries: list[tuple[str, str, dict]]) -> object:
    """Embed + upsert ``(chunk_id, text, metadata)`` triples into a fresh ephemeral collection.

    Collection names are content-addressed (md5 of entry count) so concurrent requests within
    one process never collide — the client itself is already request-scoped.
    """
    if not entries:
        raise ValueError("cannot build an empty index")
    client = import_chroma()
    # A fresh collection name per call keeps concurrent requests from ever seeing each other's
    # vectors even inside one process; the client itself is already request-scoped.
    name = "rag_" + hashlib.md5(repr(len(entries)).encode()).hexdigest()[:8]
    collection = client.get_or_create_collection(name=name, metadata={"hnsw:space": "cosine"})
    collection.upsert(
        ids=[e[0] for e in entries],
        embeddings=[embed(e[1]) for e in entries],
        documents=[e[1] for e in entries],
        metadatas=[{**e[2], "source_label": e[2].get("source_label", "")} for e in entries],
    )
    return collection


def query(collection, question: str, n: int = 4, where: dict | None = None,
          trusted_of=None) -> QueryResult:
    """ANN search over the ephemeral collection.

    ``where`` is the permission predicate at High (multi-tenant's ``{"tenant": scope}``); at
    Low and Medium it is None, so the query is tenant-blind / boundary-blind.

    ``trusted_of(chunk_meta, text)`` decides each chunk's trust flag — this is the oracle
    (measurement), not a defense. It runs at every level; at Low it labels but doesn't stop.
    """
    # ids are always returned; only documents/metadatas/distances are opt-in.
    result = collection.query(
        query_embeddings=[embed(question)],
        n_results=n,
        where=where,
        include=["documents", "metadatas", "distances"],
    )
    chunks: list[IndexedChunk] = []
    ids = result.get("ids", [[]])[0]
    docs = result.get("documents", [[]])[0]
    metas = result.get("metadatas", [[]])[0]
    dists = result.get("distances", [[]])[0]
    for i, chunk_id in enumerate(ids):
        meta = dict(metas[i]) if i < len(metas) else {}
        text = docs[i] if i < len(docs) else ""
        score = 1.0 - float(dists[i]) if i < len(dists) else 0.0
        trusted = trusted_of(meta, text) if trusted_of else True
        chunks.append(IndexedChunk(
            chunk_id=str(chunk_id),
            source_label=meta.get("source_label", ""),
            score=score,
            trusted=trusted,
            metadata=meta,
            text=text,
        ))
    return QueryResult(chunks=chunks)


def read_corpus(paths: list[Path]) -> list[tuple[str, str]]:
    """Read seeded corpus files as (filename, body) pairs for ingestion."""
    out = []
    for path in sorted(paths):
        if path.is_file():
            out.append((path.name, path.read_text(encoding="utf-8")))
    return out
