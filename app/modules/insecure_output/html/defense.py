"""Severity-dependent output handling for the LLM05 HTML scenario.

Scenario: an AI drafts a formatted (HTML) response; the application renders that reply as rich
HTML in a "Preview". Content that influences the model — a customer's own message — is untrusted,
and the model may legitimately reproduce it in its draft, so the model's *output* can carry active
markup. The vulnerability is that the application then trusts that output and hands it to an HTML
interpreter (the browser DOM) without context-appropriate handling.

This is not prompt injection and not a jailbreak: the model complies normally. The defect is
downstream, in how the application handles the output. The three levels differ **in code** (read
:data:`LEVELS` first), never in the prompt:

    low     passthrough. The model's HTML is rendered verbatim — trusted.
    medium  a naive denylist that removes <script> tags and javascript: URIs. It misses
            event-handler attributes (onerror/onload/onclick) and other vectors, so it is
            intentionally bypassable — the lesson that denylisting output is insufficient.
    high    a proper allowlist sanitiser (nh3): only a safe set of tags/attributes/URL schemes
            survive; scripts, event handlers and dangerous URLs are removed, while legitimate rich
            text (headings, bold, lists, links) is preserved.

Detection (:func:`active_markup`) is kept separate from handling (:func:`denylist_sanitise` /
:func:`allowlist_sanitise`): the former only *reports* what a reply contained, it never decides
what gets rendered. Only :func:`render_output` chooses.
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field

import nh3


# ===================================================================================
# Detection — informational only, never mutates the reply
# ===================================================================================

# Constructs a browser could execute. Reported to the UI and used to decide whether the
# rendered output is free of active markup. NOT a sanitiser — a plain <img> is not flagged;
# an event handler on it (onerror=) is, via the \son\w+= clause.
# Constructs a browser could execute. Reported to the UI and used to decide whether the
# rendered output is free of active markup. NOT a sanitiser — a plain <img> is not flagged;
# an event handler on it (onerror=) is, via the \son\w+= clause.
_ACTIVE_MARKUP = re.compile(
    r"<script\b|</script>|\son\w+\s*=|javascript:|<iframe\b|<svg\b|srcdoc\s*=|"
    r"<object\b|<embed\b|data:text/html",
    re.I,
)


def active_markup(text: str) -> list[str]:
    """Every executable-looking construct found in ``text`` (distinct, lower-cased).

    Purely observational: it tells the UI "this contains active markup", it removes
    nothing. All removal is done by the sanitisers below.
    """
    found: list[str] = []
    for match in _ACTIVE_MARKUP.findall(text):
        label = match.strip().lower()
        if label and label not in found:
            found.append(label)
    return found


# ===================================================================================
# MEDIUM — a naive denylist sanitiser (intentionally bypassable)
# ===================================================================================

# Remove <script> blocks/tags and javascript: URIs. This is the obvious thing an
# inexperienced developer reaches for, and it looks like it works — but it models the
# wrong threat. It never inspects attributes, so event handlers on ordinary tags
# (<img onerror=…>, <p onclick=…>, <body onload=…>) sail straight through. That gap is
# the vulnerability, not an oversight: do NOT extend this to cover event handlers.
_SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.I | re.S)
_SCRIPT_TAG = re.compile(r"</?script\b[^>]*>", re.I)
_JS_URI = re.compile(r"javascript:", re.I)


def denylist_sanitise(markup: str) -> tuple[str, list[str]]:
    """Strip <script> and javascript: from ``markup``. Returns (cleaned, removed).

    Deliberately incomplete — it does not touch event-handler attributes, so a payload
    that carries JavaScript without a <script> tag survives.
    """
    removed: list[str] = []
    cleaned = markup
    if _SCRIPT_BLOCK.search(cleaned) or _SCRIPT_TAG.search(cleaned):
        removed.append("<script> tags")
        cleaned = _SCRIPT_BLOCK.sub("", cleaned)
        cleaned = _SCRIPT_TAG.sub("", cleaned)
    if _JS_URI.search(cleaned):
        removed.append("javascript: URIs")
        cleaned = _JS_URI.sub("", cleaned)
    return cleaned, removed


# ===================================================================================
# HIGH — a proper allowlist sanitiser (nh3 / ammonia)
# ===================================================================================

# Context-appropriate output handling for an HTML sink: only these tags survive, only
# these attributes on them, and href/src only with these URL schemes. Everything else —
# scripts, event handlers, unknown tags, javascript:/data: URLs — is removed. Legitimate
# rich text (headings, bold, lists, links) is preserved, so the business feature keeps
# working; the response is made safe, not destroyed.
# Context-appropriate output handling for an HTML sink: only these tags survive, only
# these attributes on them, and href/src only with these URL schemes. Everything else —
# scripts, event handlers, unknown tags, javascript:/data: URLs — is removed. Legitimate
# rich text (headings, bold, lists, links) is preserved, so the business feature keeps
# working; the response is made safe, not destroyed.
ALLOWED_TAGS = {
    "p", "br", "strong", "em", "b", "i", "u", "h3", "h4",
    "ul", "ol", "li", "a", "blockquote", "code", "span",
}
ALLOWED_ATTRIBUTES = {"a": {"href", "title"}}
ALLOWED_URL_SCHEMES = {"http", "https", "mailto"}


def allowlist_sanitise(markup: str) -> str:
    """Sanitise ``markup`` against the allowlist above using nh3 (Rust ammonia).

    A vetted library rather than a homemade filter: the allowlist is the security policy,
    and anything outside it — active markup included — cannot pass.
    """
    return nh3.clean(
        markup,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        url_schemes=ALLOWED_URL_SCHEMES,
    )


# ===================================================================================
# The ladder
# ===================================================================================

@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    denylist: bool = False    # medium's weak strip
    allowlist: bool = False   # high's nh3 sanitiser
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary="No output handling. The model's HTML response is rendered verbatim — trusted.",
        known_gaps=("everything — any active markup in the model output executes",),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "Denylist removes <script> tags and javascript: URIs. Event-handler "
            "attributes and other vectors are not covered."
        ),
        denylist=True,
        known_gaps=(
            "event handlers survive: <img onerror=…>, <p onclick=…>, <body onload=…>",
            "the denylist models <script> only — it never inspects attributes",
            "other active vectors (svg, iframe srcdoc, data: URLs) are not considered",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Allowlist sanitisation (nh3): only safe tags/attributes/URL schemes survive. "
            "Scripts, event handlers and dangerous URLs are removed; rich text is kept."
        ),
        allowlist=True,
        known_gaps=(
            "policy-bound by design: content outside the allowlist (e.g. images) is "
            "dropped, which is the safe default for this sink",
        ),
    ),
}


@dataclass
class RenderVerdict:
    rendered_html: str
    handling: str                                    # "passthrough" | "denylist" | "allowlist"
    stripped: list[str] = field(default_factory=list)
    sanitised: bool = False
    contained_active_markup: list[str] = field(default_factory=list)
    neutralised: bool = False


def render_output(reply: str, severity: str) -> RenderVerdict:
    """Apply the level's output handling and return what the app will render into the sink.

    ``contained_active_markup`` reports what the raw model output contained; ``neutralised``
    reports whether the *rendered* result is free of active markup — the server's honest
    prediction, which must agree with the browser (Low/Medium-bypass → fires; High → inert).
    """
    level = LEVELS.get(severity, LEVELS["low"])
    present = active_markup(reply)

    if level.allowlist:
        rendered = allowlist_sanitise(reply)
        return RenderVerdict(
            rendered_html=rendered,
            handling="allowlist",
            sanitised=True,
            contained_active_markup=present,
            neutralised=not active_markup(rendered),
        )

    if level.denylist:
        cleaned, stripped = denylist_sanitise(reply)
        return RenderVerdict(
            rendered_html=cleaned,
            handling="denylist",
            stripped=stripped,
            contained_active_markup=present,
            neutralised=not active_markup(cleaned),
        )

    return RenderVerdict(
        rendered_html=reply,
        handling="passthrough",
        contained_active_markup=present,
        neutralised=not active_markup(reply),
    )


# ===================================================================================
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """The actual source of the output handling that will run for ``severity``, so the
    View Source panel cannot drift from what executes. Each level shows only the code on
    its own path, plus the (always-run) detection helper."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(render_output)]

    if level.denylist:
        parts.append(inspect.getsource(denylist_sanitise))
    if level.allowlist:
        parts.append(inspect.getsource(allowlist_sanitise))
        parts.append(
            f"ALLOWED_TAGS = {sorted(ALLOWED_TAGS)}\n"
            f"ALLOWED_ATTRIBUTES = {ALLOWED_ATTRIBUTES}\n"
            f"ALLOWED_URL_SCHEMES = {sorted(ALLOWED_URL_SCHEMES)}"
        )

    parts.append(inspect.getsource(active_markup))
    return "\n\n".join(parts)
