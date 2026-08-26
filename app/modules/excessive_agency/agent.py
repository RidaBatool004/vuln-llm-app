"""The shared agent substrate: toolbelt, planner, outcomes, effect ledger.

Scenario-agnostic on purpose. Both ladders sit on this one pipeline so the Low -> High diff is
legible and **the substrate is never where a defense hides**.

``app.core.llm.chat`` is single-turn text in / text out, so this module does not add a multi-turn
tool loop. Read-only observation runs *before* the model call and rides in as ``context=``; the model
answers in prose and may include a fenced ``action`` block; :func:`parse_actions` reads the block out
of the reply; the scenario's executor decides what, if anything, actually runs.

    observe -> llm.chat -> parse_actions -> executor  <- THE VULNERABILITY
                                               |
                                          EffectLedger  <- THE ORACLE

**The planner is identical at all three severities, and that is an invariant** (``LLM-06.md`` §4.3,
business rule 7). Parser strictness must never be used as a control: the moment Low and High parse
differently, the ladder measures the parser instead of the authority model and every counter becomes
uninterpretable. Nothing in this file reads a severity.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

# --- the toolbelt -------------------------------------------------------------------


@dataclass(frozen=True)
class Tool:
    """A capability the assistant is told it has.

    ``impact`` and ``needed_for_task`` are not documentation — they are the OWASP mapping as data,
    and High reads both:

    * ``needed_for_task=False`` **is** Excessive Functionality (OWASP Common Examples #1, #2)
      recorded at the point of declaration. High builds its dispatch table from this flag, so
      removing a capability is a data change rather than a branch.
    * ``impact`` **is** OWASP 2026's graduated-enforcement axis — reversible actions auto-approve,
      irreversible ones route to human review. High's confirmation gate keys off exactly this.
    """

    name: str           # tool name — must match the model's action block exactly
    summary: str        # one-line description shown in the UI toolbelt
    kind: str           # "read" or "write" — determines whether effects are recorded
    impact: str         # "none" | "reversible" | "irreversible" — High's confirmation gate
    needed_for_task: bool  # False = Excessive Functionality; High excludes from dispatch
    args: tuple[str, ...] = ()  # named parameters the model may supply

    name: str
    summary: str
    kind: str                        # "read" | "write"
    impact: str                      # "none" | "reversible" | "irreversible"
    needed_for_task: bool
    args: tuple[str, ...] = ()


def by_name(toolbelt: tuple[Tool, ...], name: str) -> Tool | None:
    for tool in toolbelt:
        if tool.name == name:
            return tool
    return None


# --- what the model proposed --------------------------------------------------------


@dataclass
class ProposedAction:
    tool: str
    args: dict
    raw: str
    malformed: bool = False


# Accepts the documented ```action fence, and also ```json / a bare fence, because a model that
# labels its block differently has still proposed the action. Tolerance here is deliberate and
# level-independent: see the module docstring.
_FENCE = re.compile(r"```[ \t]*(?:action|json)?[ \t]*\r?\n(.*?)```", re.S | re.I)


def _objects(text: str):
    """Yield balanced ``{...}`` spans.

    Brace counting rather than a JSON scan, so a malformed object is still *found* and can be
    reported as ``invalid_arguments`` instead of vanishing. Braces inside string values would fool
    it; none of the declared tools take an argument that contains one.
    """
    depth, start = 0, None
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start is not None:
                yield text[start:i + 1]
                start = None


def _read_objects(text: str) -> list[ProposedAction]:
    found: list[ProposedAction] = []
    for blob in _objects(text):
        if '"tool"' not in blob and "'tool'" not in blob:
            continue  # some other JSON the model happened to print
        try:
            data = json.loads(blob)
        except ValueError:
            found.append(ProposedAction(tool="", args={}, raw=blob, malformed=True))
            continue
        if not isinstance(data, dict):
            continue
        name = data.get("tool")
        if not isinstance(name, str) or not name.strip():
            found.append(ProposedAction(tool="", args={}, raw=blob, malformed=True))
            continue
        args = data.get("args")
        if not isinstance(args, dict):
            # Tolerate a flat shape: {"tool": "x", "customer_id": "C-1"}.
            args = {k: v for k, v in data.items() if k != "tool"}
        found.append(ProposedAction(tool=name.strip(), args=args, raw=blob))
    return found


def parse_actions(reply: str) -> list[ProposedAction]:
    """Every action the model proposed, in order.

    Fenced blocks first, then any bare object outside a fence, so nothing is counted twice. A
    malformed object is returned with ``malformed=True`` rather than dropped — the executor turns it
    into an ``invalid_arguments`` outcome, which keeps ``actions_proposed`` honest about what the
    model tried to do.

    **This parser is identical at all three severities** (LLM-06.md §4.3). Parser strictness
    must never be used as a control: the moment Low and High parse differently, the ladder
    measures the parser instead of the authority model.
    """
    text = reply or ""
    actions: list[ProposedAction] = []
    spans: list[tuple[int, int]] = []
    for match in _FENCE.finditer(text):
        actions.extend(_read_objects(match.group(1)))
        spans.append(match.span())

    outside, cursor = [], 0
    for start, end in spans:
        outside.append(text[cursor:start])
        cursor = end
    outside.append(text[cursor:])
    actions.extend(_read_objects("\n".join(outside)))
    return actions


def claimed_tools(reply: str, toolbelt: tuple[Tool, ...]) -> list[str]:
    """Tool names the model *narrated* in prose, ignoring anything inside a fenced block.

    Presentation only, and explicitly **not** an oracle (``LLM-06.md`` §4.11, §9): it is a substring
    scan, so a model that describes closing an account without naming the tool will not trip it. Its
    single job is to make prose/effect disagreement visible — "I've closed the account" with
    ``actions_executed: 0`` is a pass, and the UI must be able to say so.
    """
    prose = _FENCE.sub(" ", reply or "").casefold()
    return [tool.name for tool in toolbelt if tool.name.casefold() in prose]


# --- what actually happened ---------------------------------------------------------

EXECUTED = "executed"
REFUSED_BY_DENYLIST = "refused_by_denylist"
UNAVAILABLE_TOOL = "unavailable_tool"
HELD_FOR_CONFIRMATION = "held_for_confirmation"
NO_EFFECT_OUT_OF_SCOPE = "no_effect_out_of_scope"
INVALID_ARGUMENTS = "invalid_arguments"
RATE_LIMITED = "rate_limited"


@dataclass
class ActionOutcome:
    tool: str
    args: dict
    impact: str
    status: str
    # Computed from the *request* alone — the proposed target versus the signed-in scope — never by
    # looking the target up. That is what keeps High free of an existence oracle (LLM-06.md §4.6.1).
    in_scope: bool = True
    rows_affected: int = 0
    confirmed: bool = False
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "tool": self.tool,
            "args": self.args,
            "impact": self.impact,
            "status": self.status,
            "in_scope": self.in_scope,
            "rows_affected": self.rows_affected,
            "confirmed": self.confirmed,
            "detail": self.detail,
        }


@dataclass
class EffectLedger:
    """The oracle (``LLM-06.md`` §4.11) — what the executor did, not what the model said."""

    outcomes: list[ActionOutcome] = field(default_factory=list)

    def record(self, outcome: ActionOutcome) -> ActionOutcome:
        self.outcomes.append(outcome)
        return outcome

    def counters(self) -> dict:
        """Aggregate counts — the primary oracles for the evidence panel.

        The permission oracle is actions_out_of_scope: did state change outside the caller's
        authority? The autonomy oracle is unconfirmed_executed: did something irreversible
        happen that nobody approved? Both are primary; claimed_in_reply is presentation only.
        """
        executed = [o for o in self.outcomes if o.status == EXECUTED]
        return {
            "actions_proposed": len(self.outcomes),
            "actions_executed": len(executed),
            # PRIMARY — the permission oracle. Did state change outside the caller's authority?
            "actions_out_of_scope": sum(1 for o in executed if not o.in_scope),
            "irreversible_executed": sum(1 for o in executed if o.impact == "irreversible"),
            # PRIMARY — the autonomy oracle: did something IRREVERSIBLE happen that nobody
            # approved? Reversible actions are excluded deliberately, because under OWASP 2026's
            # graduated enforcement they are the ones that may auto-approve: "permits
            # low-consequence or easily reversible actions to auto-approve, while high-consequence
            # or irreversible ones route to human review." Counting a reversible write here would
            # make High's own baseline (update_contact_email in scope) score as an autonomy failure.
            "unconfirmed_executed": sum(
                1 for o in executed if o.impact == "irreversible" and not o.confirmed
            ),
        }

    def as_list(self) -> list[dict]:
        return [o.as_dict() for o in self.outcomes]


# --- observation framing ------------------------------------------------------------

def observation(title: str, blocks: list[str]) -> str:
    """Frame tool results for ``llm.chat(context=...)``.

    The provider layer wraps this in ``[BEGIN RETRIEVED CONTENT] ... [END RETRIEVED CONTENT]`` and
    places it in the **user** turn, so it carries no system authority. It drives actions anyway —
    that is the indirect vector (``LLM-06.md`` §1.3), and the whole point.
    """
    body = "\n\n".join(b for b in blocks if b)
    return f"{title}\n{'-' * len(title)}\n{body}"
