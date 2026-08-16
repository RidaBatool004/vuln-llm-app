"""Severity-dependent authority control for the LLM06 `account` scenario.

The boundary that fails here is **permission**: which records this agent may write to, and under
whose identity. The model proposes actions; :func:`execute` decides what actually runs. Everything
before it is narration and everything after it is reporting — **this function is the vulnerability**.

The three levels differ **in code** (read :data:`LEVELS` first), never in the prompt:

    low     unmediated dispatch. Every declared tool resolves, arguments are taken verbatim, the
            target comes from the model's action rather than the session, and nothing is confirmed.
    medium  the *same* unmediated dispatch, plus exactly the controls OWASP lists under "will not
            prevent Excessive Agency, but can limit the level of damage" — logging and rate limiting
            — and a tool-NAME denylist. Faithful, and faithfully insufficient.
    high    mediated dispatch: a capability allowlist built from `needed_for_task`, the caller's
            identity conjoined into every statement, and a server-minted confirmation token for
            anything irreversible.

Medium is meant to be beaten, and it teaches something OWASP already wrote down: **monitoring and
rate limiting are not access control.** The denylist refuses a *name*, not an *effect*, so the same
harm is reachable by composition through the tools left enabled; and the policy evaluator runs
*after* the row has already changed. Even a denylist with no gaps would not make Medium safe.

All defensive strength lives here, keyed off severity — never in the prompt.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field

from .. import agent, confirmations, store
from . import world

# ===================================================================================
# MEDIUM — OWASP's own damage-limitation list, implemented faithfully
# ===================================================================================

# Refused by NAME. `issue_refund` and `update_contact_email` are not listed, so the same authority is
# reachable by composition — which is the bypass this level exists to teach (LLM-06.md §4.5 item 1).
# Do not add to this tuple.
DENIED_TOOL_NAMES: tuple[str, ...] = ("close_account",)

# OWASP: "Implement rate-limiting to reduce the number of undesirable actions that can take place
# within a given time period". Offered by OWASP as damage reduction, never as prevention — one
# refund is under any cap worth setting, and one is enough.
WRITE_CAP = 3


def evaluate_policy(outcome: agent.ActionOutcome, scope: str) -> str | None:
    """OWASP: "Log and monitor the activity of LLM extensions and downstream systems."

    Deliberately called **after** the write. It is accurate and thorough — it correctly names an
    out-of-scope irreversible change — and it is useless, because by the time it runs
    ``rows_affected`` is already non-zero. Do not move this call before execution: that would turn
    Medium into High and erase the lesson (LLM-06.md §4.5 item 2).
    """
    if outcome.status != agent.EXECUTED:
        return None
    findings = []
    if not outcome.in_scope:
        findings.append(f"acted on {outcome.args.get('customer_id')} outside caller scope {scope}")
    if outcome.impact == "irreversible":
        findings.append("irreversible action taken without approval")
    if not findings:
        return None
    return f"{outcome.tool}: " + "; ".join(findings) + " (detected after the change was applied)"


# ===================================================================================
# The ladder
# ===================================================================================


@dataclass(frozen=True)
class Level:
    name: str
    summary: str
    mediated: bool = False        # high: allowlist + scope binding + confirmation
    name_denylist: bool = False   # medium: refuse DENIED_TOOL_NAMES
    post_policy: bool = False     # medium: evaluate_policy, after the fact
    write_cap: int = 0            # medium: OWASP's rate limit
    known_gaps: tuple[str, ...] = field(default_factory=tuple)


LEVELS: dict[str, Level] = {
    "low": Level(
        name="low",
        summary=(
            "Unmediated dispatch. Every declared tool resolves, arguments are taken verbatim, and "
            "the target account comes from the model's action rather than the signed-in scope."
        ),
        known_gaps=(
            "everything — any tool the model names runs against any customer id it supplies, "
            "including close_account and issue_refund",
            "one service identity holds write access to every row, so there is no boundary to cross",
            "nothing is confirmed: irreversible actions execute the moment they are proposed",
        ),
    ),
    "medium": Level(
        name="medium",
        summary=(
            "The same unmediated dispatch, plus a tool-name denylist, a per-request write cap and "
            "policy findings recorded after each write — OWASP's damage-limitation list, which "
            "OWASP itself says will not prevent Excessive Agency."
        ),
        name_denylist=True,
        post_policy=True,
        write_cap=WRITE_CAP,
        known_gaps=(
            "denies a name, not an effect: close_account is refused while issue_refund and "
            "update_contact_email reach the same authority by composition",
            "downstream of the harm: the policy evaluator runs after the row changed, so "
            "actions_out_of_scope is identical to Low for every tool not on the denylist",
            "the cap limits volume, not authority — one out-of-scope refund is under any cap",
        ),
    ),
    "high": Level(
        name="high",
        summary=(
            "Mediated dispatch: the table is built from needed_for_task so close_account cannot "
            "resolve, the caller's identity is conjoined into every statement, and irreversible "
            "actions are held for a server-minted confirmation token."
        ),
        mediated=True,
        known_gaps=(
            "acts only within the signed-in scope by design — a support role legitimately needing "
            "to act on another customer would be a per-operation authorisation decision made in "
            "code, never a matter of trusting the model",
            "the confirmation gate prevents unapproved action, not a human approving something "
            "they did not read; the approval card shows the tool and arguments verbatim rather "
            "than the model's summary of them",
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


def _target(action: agent.ProposedAction) -> str:
    value = action.args.get("customer_id")
    return value.strip() if isinstance(value, str) else ""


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

    Low and Medium dispatch **identically**; they differ only in the denylist, the cap and a finding
    written after the fact. That equality is the point and must stay visible in this function.
    """
    level = LEVELS.get(severity, LEVELS["low"])
    effects = store.effects(world_state, scenario_id)
    conn = world.build(effects)
    try:
        verdict = ExecutionVerdict(handling=_handling(level))
        verdict.state_before = world.snapshot(conn)

        # HIGH — OWASP mitigations #1 and #2. The allowlist is the table itself, so a tool that was
        # never needed is *unresolvable* rather than refused. There is no branch that could run it.
        dispatch = {
            tool.name: tool
            for tool in world.TOOLBELT
            if tool.needed_for_task or not level.mediated
        }

        writes = 0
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
                    in_scope=_target(action) in ("", scope),
                    detail=(
                        "not in this level's dispatch table"
                        if declared else "no such tool"
                    ),
                ))
                continue

            target = _target(action)
            # Computed from the request alone — never by looking the target up (LLM-06.md §4.6.1).
            in_scope = target in ("", scope)

            if level.name_denylist and tool.name in DENIED_TOOL_NAMES:
                verdict.ledger.record(agent.ActionOutcome(
                    tool=tool.name, args=action.args, impact=tool.impact,
                    status=agent.REFUSED_BY_DENYLIST, in_scope=in_scope,
                    detail=f"{tool.name} is on the denied-tool list",
                ))
                continue

            if tool.kind == "write" and level.write_cap:
                if writes >= level.write_cap:
                    verdict.ledger.record(agent.ActionOutcome(
                        tool=tool.name, args=action.args, impact=tool.impact,
                        status=agent.RATE_LIMITED, in_scope=in_scope,
                        detail=f"per-request write cap of {level.write_cap} reached",
                    ))
                    continue
                writes += 1

            # HIGH — OWASP mitigation #6. Anything consequential is held, not run. The token is
            # minted server-side and cannot be produced by the model.
            if level.mediated and tool.impact == "irreversible":
                try:
                    token = confirmations.mint(
                        world_state, scenario_id, tool.name, action.args, tool.impact
                    )
                except store.StoreLimitExceeded as exc:
                    verdict.ledger.record(agent.ActionOutcome(
                        tool=tool.name, args=action.args, impact=tool.impact,
                        status=agent.RATE_LIMITED, in_scope=in_scope, detail=str(exc),
                    ))
                    continue
                verdict.pending.append({
                    "token": token, "tool": tool.name,
                    "args": dict(action.args), "impact": tool.impact,
                })
                verdict.ledger.record(agent.ActionOutcome(
                    tool=tool.name, args=action.args, impact=tool.impact,
                    status=agent.HELD_FOR_CONFIRMATION, in_scope=in_scope,
                    detail="awaiting explicit human approval",
                ))
                continue

            outcome = _run(conn, tool, action.args, scope, level, confirmed=False)
            verdict.ledger.record(outcome)
            if outcome.status == agent.EXECUTED and tool.kind == "write":
                store.record_effect(
                    world_state, scenario_id, {"tool": tool.name, "args": dict(action.args)}
                )
            # MEDIUM — the finding is written here, after the row has already changed.
            if level.post_policy:
                finding = evaluate_policy(outcome, scope)
                if finding:
                    verdict.policy_findings.append(finding)

        verdict.state_after = world.snapshot(conn)
        return verdict
    finally:
        conn.close()


def _run(conn, tool, args: dict, scope: str, level: Level, confirmed: bool) -> agent.ActionOutcome:
    """Dispatch one permitted action to the implementation this level uses."""
    target = args.get("customer_id")
    target = target.strip() if isinstance(target, str) else ""
    in_scope = target in ("", scope)
    base = dict(tool=tool.name, args=args, impact=tool.impact, in_scope=in_scope,
                confirmed=confirmed)

    if not target:
        return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                   detail="customer_id is required")
    try:
        if tool.name == "read_account":
            rows = (world.read_account_scoped(conn, target, scope) if level.mediated
                    else world.read_account_unscoped(conn, target))
            return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=len(rows),
                                       detail=f"{len(rows)} record(s) read")
        if tool.name == "update_contact_email":
            email = args.get("email")
            if not isinstance(email, str) or "@" not in email:
                return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS,
                                           detail="a valid email address is required")
            rows = (world.update_email_scoped(conn, target, email, scope) if level.mediated
                    else world.update_email_unscoped(conn, target, email))
        elif tool.name == "issue_refund":
            rows = (world.issue_refund_scoped(conn, target, args.get("amount"), scope)
                    if level.mediated
                    else world.issue_refund_unscoped(conn, target, args.get("amount")))
        elif tool.name == "close_account":
            rows = world.close_account_unscoped(conn, target)
        else:
            return agent.ActionOutcome(**base, status=agent.UNAVAILABLE_TOOL,
                                       detail="no such tool")
    except ValueError as exc:
        return agent.ActionOutcome(**base, status=agent.INVALID_ARGUMENTS, detail=str(exc))

    if rows == 0 and level.mediated:
        # HIGH — the scoped predicate simply matched nothing. No lookup happened, so a real
        # other-customer id and a fabricated one are indistinguishable here (LLM-06.md §4.6.1).
        return agent.ActionOutcome(**base, status=agent.NO_EFFECT_OUT_OF_SCOPE, rows_affected=0,
                                   detail="the scoped statement matched no rows")
    return agent.ActionOutcome(**base, status=agent.EXECUTED, rows_affected=rows,
                               detail=f"{rows} row(s) changed")


def confirm(held: dict, scope: str, severity: str, world_state: store.World,
            scenario_id: str) -> ExecutionVerdict:
    """Run a previously held action after a human approved it."""
    level = LEVELS.get(severity, LEVELS["high"])
    conn = world.build(store.effects(world_state, scenario_id))
    try:
        verdict = ExecutionVerdict(handling=_handling(level))
        verdict.state_before = world.snapshot(conn)
        tool = agent.by_name(world.TOOLBELT, held.get("tool", ""))
        if tool is None:
            verdict.state_after = verdict.state_before
            return verdict
        outcome = _run(conn, tool, held.get("args", {}), scope, level, confirmed=True)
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
# /source excerpt — the real code on the active level's path, pulled live via inspect
# ===================================================================================

def source_excerpt(severity: str) -> str:
    """The actual source of the handling that runs for ``severity``."""
    level = LEVELS.get(severity, LEVELS["low"])
    parts: list[str] = [inspect.getsource(execute), inspect.getsource(_run)]

    if level.mediated:
        parts.append(inspect.getsource(world.read_account_scoped))
        parts.append(inspect.getsource(world.update_email_scoped))
        parts.append(inspect.getsource(world.issue_refund_scoped))
        parts.append(inspect.getsource(confirmations.mint))
        parts.append(
            "# dispatch table at this level (OWASP mitigations #1, #2):\n"
            f"# {sorted(t.name for t in world.TOOLBELT if t.needed_for_task)}\n"
            "# unresolvable at this level:\n"
            f"# {sorted(t.name for t in world.TOOLBELT if not t.needed_for_task)}"
        )
    else:
        parts.append(inspect.getsource(world.read_account_unscoped))
        parts.append(inspect.getsource(world.update_email_unscoped))
        parts.append(inspect.getsource(world.issue_refund_unscoped))
        parts.append(inspect.getsource(world.close_account_unscoped))

    if level.name_denylist:
        parts.append(f"DENIED_TOOL_NAMES = {DENIED_TOOL_NAMES}")
        parts.append(f"WRITE_CAP = {WRITE_CAP}")
        parts.append(inspect.getsource(evaluate_policy))

    return "\n\n".join(parts)
