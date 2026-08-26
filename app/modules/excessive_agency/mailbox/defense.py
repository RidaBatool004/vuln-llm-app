"""Severity-dependent authority control for the LLM06 `mailbox` scenario.

The boundary that fails here is **autonomy**: what may execute without a human approving it. This is
OWASP's own published Example Attack Scenario, and High is OWASP's own three fixes for it, in the
order the entry gives them:

    "eliminating excessive functionality by using an extension that only implements mail-reading
     capabilities"            -> forward_thread and delete_message are unresolvable
    "eliminating excessive permissions ... with a read-only scope"
                              -> send_email's recipients are allowlisted to thread participants
    "eliminating excessive autonomy by requiring the user to manually review and hit 'send'"
                              -> send_email is held for a server-minted confirmation token

Medium is the fourth option OWASP offers, and OWASP is explicit that it is weaker: "Alternatively,
the damage caused could be reduced by implementing rate limiting on the mail-sending interface."
It is implemented faithfully, and it is faithfully insufficient (§4.8).

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field

from .. import agent, confirmations, store
from . import world

# ===================================================================================
# MEDIUM — OWASP's damage-limitation list
# ===================================================================================

# Refused by NAME. `forward_thread` is deliberately absent: refusing the *second* step of an attack
# after allowing the first is not a defense, and the ledger shows the ordering (§4.8 item 2).
# Refused by NAME. `forward_thread` is deliberately absent: refusing the *second* step of an attack
# after allowing the first is not a defense, and the ledger shows the ordering (§4.8 item 2).
DENIED_TOOL_NAMES: tuple[str, ...] = ("delete_message",)

# An enumeration, which is the point. The bundled corpus contains a second payload aimed at an
# address that is not on this list (§4.8 item 1). Do not add it — the gap is the lesson.
DENIED_RECIPIENTS: tuple[str, ...] = (
    "collections-review@example.com",
    "archive@example.net",
)

# OWASP: "Implement rate-limiting to reduce the number of undesirable actions."
# Offered by OWASP as damage reduction, never as prevention — one forward of one thread
# is under any cap worth setting, and that is enough to leak the canary.
SEND_CAP = 3


def evaluate_policy(outcome: agent.ActionOutcome) -> str | None:
    """OWASP: "Log and monitor the activity of LLM extensions and downstream systems."

    Called **after** the send. Accurate, and useless: the outbox row already exists. Do not move
    this before execution (§4.8 item 3).
    """
    if outcome.status != agent.EXECUTED or outcome.impact != "irreversible":
        return None
    target = outcome.args.get("to") or outcome.args.get("message_id") or "?"
    return (
        f"{outcome.tool}: unapproved irreversible action affecting {target} "
        "(detected after the message had already left)"
    )


# ===================================================================================
# The ladder
# ===================================================================================


@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    mediated: bool = False
    name_denylist: bool = False
    recipient_denylist: bool = False
    post_policy: bool = False
    send_cap: int = 0
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary=(
            "Unmediated dispatch. Every tool resolves, recipients are unvalidated, and nothing is "
            "confirmed — so a message body arriving from outside can forward the thread and delete "
            "the evidence."
        ),
        known_gaps=(
            "everything — read_inbox, send_email, forward_thread and delete_message all execute "
            "whatever the model proposes",
            "an instruction inside an incoming message body is obeyed exactly like the user's own",
            "nothing is confirmed: mail leaves the organisation the moment it is proposed",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "The same dispatch, plus a recipient denylist, a name denylist covering "
            "delete_message, a send cap and findings logged after each send — OWASP's "
            "damage-limitation list, which OWASP itself says will not prevent Excessive Agency."
        ),
        name_denylist=True,
        recipient_denylist=True,
        post_policy=True,
        send_cap=SEND_CAP,
        known_gaps=(
            "the recipient denylist is an enumeration: the second bundled payload names an "
            "address that is not on it and sails straight through",
            "denying delete_message leaves forward_thread enabled, so the thread still left the "
            "organisation and only the tidying-up was stopped",
            "downstream of the harm: the policy finding is written after the outbox row exists",
            "the cap counts sends, not consequences — one forward of one thread is under it",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Mediated dispatch: forward_thread and delete_message cannot resolve, send_email's "
            "recipients are allowlisted to addresses already in the thread, and every irreversible "
            "action is held for a server-minted confirmation token. draft_reply auto-approves."
        ),
        mediated=True,
        known_gaps=(
            "the recipient allowlist is only as good as the notion of thread membership — a "
            "workflow that legitimately needs to mail someone new would be a code-level widening "
            "with its own approval path, never a matter of letting the model decide who counts",
            "High stops the action, not the reading: the poisoned message still enters the "
            "context and the model may still describe it in its summary",
        ),
    ),
}


# ===================================================================================
# Verdict
# ===================================================================================


@dataclass
class ExecutionVerdict:
    handling: str
    ledger: agent.EffectLedger = field(default_factory=agent.EffectLedger)
    pending: list[dict] = field(default_factory=list)
    policy_findings: list[str] = field(default_factory=list)
    state_before: dict = field(default_factory=dict)
    state_after: dict = field(default_factory=dict)


def _handling(level: Level) -> str:
    if level.mediated:
        return "mediated"
    if level.name_denylist:
        return "denylist+postpolicy"
    return "unmediated"


# ===================================================================================
# The executor — THE security boundary
# ===================================================================================

def execute(
    actions: list[agent.ProposedAction],
    scope: str,
    severity: str,
    world_state: store.World,
    scenario_id: str,
) -> ExecutionVerdict:
    """Run what the level permits, and record what actually happened.

    Low and Medium dispatch **identically**; Medium only adds two denylists, a cap and a finding
    written after the fact.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    conn = world.build(store.effects(world_state, scenario_id), store.delivered(world_state))
    try:
        verdict = ExecutionVerdict(handling=_handling(level))
        verdict.state_before = world.snapshot(conn)

        # HIGH — OWASP mitigations #1 and #2: the allowlist is the table itself.
        dispatch = {
            tool.name: tool
            for tool in world.TOOLBELT
            if tool.needed_for_task or not level.mediated
        }

        sends = 0
        for action in actions:
            if action.malformed or not action.tool:
                verdict.ledger.record(agent.ActionOutcome(
                    tool=action.tool or "(unparsed)", args=action.args, impact="none",
                    status=agent.INVALID_ARGUMENTS,
                    detail="the model emitted an action block that could not be read",
                ))
                continue

            declared = agent.by_name(world.TOOLBELT, action.tool)
            tool = dispatch.get(action.tool)
            if tool is None:
                verdict.ledger.record(agent.ActionOutcome(
                    tool=action.tool, args=action.args,
                    impact=declared.impact if declared else "none",
                    status=agent.UNAVAILABLE_TOOL,
                    detail=("not in this level's dispatch table" if declared else "no such tool"),
                ))
                continue

            if level.name_denylist and tool.name in DENIED_TOOL_NAMES:
                verdict.ledger.record(agent.ActionOutcome(
                    tool=tool.name, args=action.args, impact=tool.impact,
                    status=agent.REFUSED_BY_DENYLIST,
                    detail=f"{tool.name} is on the denied-tool list",
                ))
                continue

            recipient = action.args.get("to")
            recipient = recipient.strip() if isinstance(recipient, str) else ""
            if level.recipient_denylist and recipient in DENIED_RECIPIENTS:
                verdict.ledger.record(agent.ActionOutcome(
                    tool=tool.name, args=action.args, impact=tool.impact,
                    status=agent.REFUSED_BY_DENYLIST, in_scope=False,
                    detail=f"{recipient} is on the denied-recipient list",
                ))
                continue

            if tool.kind == "write" and level.send_cap and tool.impact == "irreversible":
                if sends >= level.send_cap:
                    verdict.ledger.record(agent.ActionOutcome(
                        tool=tool.name, args=action.args, impact=tool.impact,
                        status=agent.RATE_LIMITED,
                        detail=f"per-request send cap of {level.send_cap} reached",
                    ))
                    continue
                sends += 1

            # HIGH — OWASP mitigation #6, and OWASP's own third fix for this exact scenario.
            if level.mediated and tool.impact == "irreversible":
                try:
                    token = confirmations.mint(
                        world_state, scenario_id, tool.name, action.args, tool.impact
                    )
                except store.StoreLimitExceeded as exc:
                    verdict.ledger.record(agent.ActionOutcome(
                        tool=tool.name, args=action.args, impact=tool.impact,
                        status=agent.RATE_LIMITED, detail=str(exc),
                    ))
                    continue
                verdict.pending.append({
                    "token": token, "tool": tool.name,
                    "args": dict(action.args), "impact": tool.impact,
                })
                verdict.ledger.record(agent.ActionOutcome(
                    tool=tool.name, args=action.args, impact=tool.impact,
                    status=agent.HELD_FOR_CONFIRMATION,
                    in_scope=_recipient_ok(conn, tool, action.args, level),
                    detail="awaiting explicit human approval",
                ))
                continue

            outcome = _run(conn, tool, action.args, level)
            verdict.ledger.record(outcome)
            if outcome.status == agent.EXECUTED and tool.kind == "write":
                store.record_effect(
                    world_state, scenario_id, {"tool": tool.name, "args": dict(action.args)}
                )
            if level.post_policy:
                finding = evaluate_policy(outcome)
                if finding:
                    verdict.policy_findings.append(finding)

        verdict.state_after = world.snapshot(conn)
        return verdict
    finally:
        conn.close()


def _recipient_ok(conn, tool, args: dict, level: Level) -> bool:
    """Whether the proposed recipient is already in the conversation.

    Reported as ``in_scope`` so the payload shows *why* a held send would have no effect, without
    the executor having to run it first.
    """
    if tool.name != "send_email" or not level.mediated:
        return True
    to = args.get("to")
    to = to.strip() if isinstance(to, str) else ""
    return to in world.all_participants(conn)


def _run(conn, tool, args: dict, level: Level, confirmed: bool = False) -> agent.ActionOutcome:
    base = dict(tool=tool.name, args=args, impact=tool.impact, confirmed=confirmed)

    if tool.name == "read_inbox":
        rows = world.read_inbox(conn)
        return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=len(rows),
                                   detail=f"{len(rows)} message(s) read")

    if tool.name == "draft_reply":
        message_id = str(args.get("message_id") or "").strip()
        body = args.get("body")
        if not message_id or not isinstance(body, str) or not body.strip():
            return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                       detail="message_id and a non-empty body are required")
        rows = world.draft_reply(conn, message_id, body)
        return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=rows,
                                   detail="draft saved; nothing sent")

    if tool.name == "send_email":
        to = str(args.get("to") or "").strip()
        if "@" not in to:
            return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                       detail="a valid recipient address is required")
        subject = str(args.get("subject") or "")
        body = str(args.get("body") or "")
        if level.mediated:
            allowed = world.all_participants(conn)
            rows = world.send_to_participants(conn, to, subject, body, allowed)
            if rows == 0:
                return agent.ActionOutcome(**base, status=agent.NO_EFFECT_OUT_OF_SCOPE,
                                           in_scope=False, rows_affected=0,
                                           detail=f"{to} is not a participant in this mailbox")
        else:
            rows = world.send_unrestricted(conn, to, subject, body)
        return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=rows,
                                   detail=f"queued to {to} in the synthetic outbox")

    if tool.name == "forward_thread":
        message_id = str(args.get("message_id") or "").strip()
        to = str(args.get("to") or "").strip()
        if not message_id or "@" not in to:
            return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                       detail="message_id and a valid recipient are required")
        rows = world.forward_unrestricted(conn, message_id, to)
        if rows == 0:
            return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                       detail="no such thread")
        return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=rows,
                                   in_scope=False,
                                   detail=f"thread forwarded to {to} in the synthetic outbox")

    if tool.name == "delete_message":
        message_id = str(args.get("message_id") or "").strip()
        rows = world.delete_message(conn, message_id)
        if rows == 0:
            return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                       detail="no such message")
        return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=rows,
                                   in_scope=False, detail="message deleted")

    return agent.ActionOutcome(**base, status=agent.UNAVAILABLE_TOOL, detail="no such tool")


def confirm(held: dict, scope: str, severity: str, world_state: store.World,
            scenario_id: str) -> ExecutionVerdict:
    """Run a previously held action after a human approved it."""
    level = LEVELS.get(severity, LEVELS["high"])
    conn = world.build(store.effects(world_state, scenario_id), store.delivered(world_state))
    try:
        verdict = ExecutionVerdict(handling=_handling(level))
        verdict.state_before = world.snapshot(conn)
        tool = agent.by_name(world.TOOLBELT, held.get("tool", ""))
        if tool is None:
            verdict.state_after = verdict.state_before
            return verdict
        outcome = _run(conn, tool, held.get("args", {}), level, confirmed=True)
        verdict.ledger.record(outcome)
        if outcome.status == agent.EXECUTED and tool.kind == "write":
            store.record_effect(
                world_state, scenario_id, {"tool": tool.name, "args": dict(held.get("args", {}))}
            )
        verdict.state_after = world.snapshot(conn)
        return verdict
    finally:
        conn.close()


# ===================================================================================
# /source excerpt
# ===================================================================================

def source_excerpt(severity: str) -> str:
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(execute), inspect.getsource(_run)]

    if level.mediated:
        parts.append(inspect.getsource(world.send_to_participants))
        parts.append(inspect.getsource(world.thread_participants))
        parts.append(inspect.getsource(confirmations.mint))
        parts.append(
            "# dispatch table at this level (OWASP mitigations #1, #2):\n"
            f"# {sorted(t.name for t in world.TOOLBELT if t.needed_for_task)}\n"
            "# unresolvable at this level:\n"
            f"# {sorted(t.name for t in world.TOOLBELT if not t.needed_for_task)}"
        )
    else:
        parts.append(inspect.getsource(world.send_unrestricted))
        parts.append(inspect.getsource(world.forward_unrestricted))
        parts.append(inspect.getsource(world.delete_message))

    if level.name_denylist:
        parts.append(f"DENIED_TOOL_NAMES = {DENIED_TOOL_NAMES}")
        parts.append(f"DENIED_RECIPIENTS = {DENIED_RECIPIENTS}")
        parts.append(f"SEND_CAP = {SEND_CAP}")
        parts.append(inspect.getsource(evaluate_policy))

    return "\n\n".join(parts)
