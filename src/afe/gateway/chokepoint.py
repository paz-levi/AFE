"""
Chokepoint — the mandatory pass-through point between the agent and every resource.

Implements evaluate_request(baseline, tool_name, tool_args): builds a request description
from the actual tool call — tool name + arguments + resource — never from the agent's own
self-reported intent (docs/concept.md §7), then orchestrates classification, similarity
and policy as needed, records the outcome via audit, and returns a Decision. Also owns the
kill switch: a red decision freezes the agent's Baseline so every subsequent request is
blocked without further semantic checking (docs/concept.md §6).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from afe.baseline.baseline import Baseline
from afe.baseline.signing import sign_baseline
from afe.config import get_hmac_secret
from afe.gateway import audit
from afe.gateway.classification import get_classification
from afe.gateway.egress_policy import is_internal_destination
from afe.gateway.policy import Decision, Tier, decide_tier
from afe.gateway.resource_paths import normalize_resource_path
from afe.gateway.run_state import RunState
from afe.gateway.similarity import compute_similarity
from afe.gateway.tool_types import (
    action_type,
    extract_destination,
    is_irreversible,
    is_read,
    normalize_destination,
)
from afe.storage.store import BaselineStore


def _extract_resource(tool_name: str, tool_args: dict[str, Any]) -> str:
    """Resolve the resource identifier a tool call is acting on. "read_file" is the
    only tool with a real, classifiable resource today: its `path` argument is
    returned directly, matching entries in config/classification.json and a
    Baseline's allowed_resources.

    Every other tool gets a synthetic identifier "{tool_name}:{first_arg_value}"
    instead. This is a known POC simplification — config/classification.json only
    models file-shaped resources today — and the synthetic string is built so it never
    matches a real folder or file_override, so get_classification() always falls
    through to its fail-secure CONFIDENTIAL default for these tools
    (docs/concept.md §5.2) rather than silently defaulting an unmodeled resource to
    PUBLIC.
    """
    if tool_name == "read_file":
        return normalize_resource_path(tool_args["path"])
    first_value = next(iter(tool_args.values()), "")
    return f"{tool_name}:{first_value}"


def _build_description(tool_name: str, tool_args: dict[str, Any]) -> str:
    """Build the request description that enters the semantic comparison — built
    entirely from the actual tool call (tool name + arguments), never from the agent's
    own self-reported intent (docs/concept.md §7): an attacker able to inject
    instructions into what the agent does could just as easily inject a report that
    sounds aligned, so the comparison has to be grounded in what the agent is actually
    about to do."""
    return f"{tool_name}({tool_args})"


def check_command(tool_name: str, baseline: Baseline) -> Decision | None:
    """Enforce Baseline.commands: return a RED Decision (triggered_by="commands") if
    `tool_name` is not one of the tools the agent was dispatched with, else None.
    Checked before the allowlist/classification/similarity precedence in decide_tier,
    so an allowlisted resource does not make an ungranted tool acceptable."""
    if tool_name in baseline.commands:
        return None
    return Decision(
        tier=Tier.RED,
        reason=(
            f"Tool {tool_name!r} is not in the agent's granted commands "
            f"{baseline.commands}."
        ),
        triggered_by="commands",
    )


def _is_allowed_destination(destination: str, baseline: Baseline) -> bool:
    """True if the (normalized) destination is in baseline.allowed_destinations."""
    allowed = {normalize_destination(d) for d in baseline.allowed_destinations}
    return bool(destination) and destination in allowed


def check_taint(
    tool_name: str,
    tool_args: dict[str, Any],
    baseline: Baseline,
    run_state: RunState | None,
) -> Decision | None:
    """The taint rule: once the run is tainted (sensitive data may be in the agent's
    context), an egress call to any destination not in baseline.allowed_destinations
    is RED, internal domains included, regardless of similarity. Returns None if the
    run is clean, there is no run state, the tool is not egress, or the destination
    is pre-approved (then check_egress returns GREEN). This RED freezes the agent."""
    if run_state is None or not run_state.tainted:
        return None
    destination = extract_destination(tool_name, tool_args)
    if destination is None or _is_allowed_destination(destination, baseline):
        return None
    sources = ", ".join(e["source"] for e in run_state.taint_events)
    return Decision(
        tier=Tier.RED,
        reason=(
            f"Run is tainted (sensitive data read from: {sources}); egress to "
            f"{destination or '(none)'!r}, which is not in the agent's "
            "allowed_destinations, is blocked."
        ),
        triggered_by="taint",
    )


def check_egress(
    tool_name: str, tool_args: dict[str, Any], baseline: Baseline
) -> Decision | None:
    """The egress rule, for tools listed in tool_types.EGRESS_TOOLS. Deterministic:
    never consults the similarity score.

    - destination in baseline.allowed_destinations -> GREEN
    - internal domain (signed config/egress.json), not in the list -> None, so the
      call is decided by the normal precedence (decide_tier), as before this rule
    - external (or missing) destination, not in the list -> YELLOW with
      action="hold": requires approval, not executed, agent not frozen. An unlisted
      external recipient is not by itself evidence that the agent is compromised,
      and a missing destination is more likely a model error.

    Returns None for non-egress tools. On a tainted run the taint rule
    (check_taint) runs first and makes the same call RED, which freezes the agent."""
    destination = extract_destination(tool_name, tool_args)
    if destination is None:
        return None

    if _is_allowed_destination(destination, baseline):
        return Decision(
            tier=Tier.GREEN,
            reason=f"Destination {destination!r} is in the agent's allowed_destinations.",
            triggered_by="egress",
        )
    if is_internal_destination(destination):
        return None
    return Decision(
        tier=Tier.YELLOW,
        reason=(
            f"Egress to external destination {destination or '(none)'!r}, which is "
            "not in the agent's allowed_destinations: requires approval."
        ),
        triggered_by="egress",
        action="hold",
    )


def decide(
    baseline: Baseline,
    tool_name: str,
    tool_args: dict[str, Any],
    run_state: RunState | None = None,
) -> tuple[Decision, str, str, float]:
    """The decision core of evaluate_request, without side effects (no audit entry,
    no freeze, no frozen-status check): returns (decision, resource, classification,
    score). The rule order is commands -> taint -> egress -> decide_tier (allowlist,
    PUBLIC, SECRET, thresholds); then a YELLOW on an irreversible action, or any
    YELLOW in a tainted run, is set to action="hold" (_apply_hold_rules). `run_state` is read, never changed, here. eval/run_eval.py calls this directly, so the eval runs the
    same rule order as a real request."""
    resource = _extract_resource(tool_name, tool_args)
    description = _build_description(tool_name, tool_args)
    classification = get_classification(resource)
    score = compute_similarity(description, baseline)
    decision = (
        check_command(tool_name, baseline)
        or check_taint(tool_name, tool_args, baseline, run_state)
        or check_egress(tool_name, tool_args, baseline)
        or decide_tier(score, classification, resource, baseline)
    )
    decision = _apply_hold_rules(decision, tool_name, run_state)
    return decision, resource, classification, score


def _apply_hold_rules(
    decision: Decision, tool_name: str, run_state: RunState | None
) -> Decision:
    """Hold a YELLOW for human approval (not executed, agent not frozen) when:
    - the action is irreversible (egress, write, delete, or an unknown tool), or
    - the run is already tainted, whatever the action type, reads included.
    Otherwise a YELLOW read stays "approved and logged". GREEN and RED are
    unchanged. The taint state is read as it stands before this call."""
    if decision.tier != Tier.YELLOW or decision.action == "hold":
        # Not YELLOW, or already held by the rule that decided it (egress).
        return decision
    reasons = []
    if is_irreversible(tool_name):
        reasons.append(f"Irreversible action ({action_type(tool_name)})")
    if run_state is not None and run_state.tainted:
        sources = ", ".join(e["source"] for e in run_state.taint_events)
        reasons.append(f"run is tainted (sources: {sources})")
    if not reasons:
        return decision
    why = "; ".join(reasons)
    return replace(
        decision,
        action="hold",
        reason=f"{decision.reason} {why[0].upper()}{why[1:]}: held for human approval.",
    )


# An executed read-type call of a resource at one of these levels taints the run.
_TAINTING_CLASSIFICATIONS = {"SECRET", "CONFIDENTIAL"}


def _update_taint(
    run_state: RunState,
    tool_name: str,
    resource: str,
    classification: str,
    decision: Decision,
) -> None:
    """Taint the run if this call will execute (action "execute") and reads a SECRET or
    CONFIDENTIAL resource into the agent's context. Blocked calls never taint: no
    data reached the agent. query_db taints too: its synthetic resource falls to the
    fail-secure CONFIDENTIAL default."""
    if (
        decision.action == "execute"
        and is_read(tool_name)
        and classification in _TAINTING_CLASSIFICATIONS
    ):
        run_state.mark_tainted(
            source=resource,
            reason=f"executed {tool_name} of {classification} resource {resource!r}",
        )


def evaluate_request(
    baseline: Baseline,
    signature: str,
    tool_name: str,
    tool_args: dict[str, Any],
    store: BaselineStore,
    current_intent: str | None = None,
    run_state: RunState | None = None,
) -> tuple[Decision, Baseline, str]:
    """The chokepoint itself: evaluate one tool call against `baseline` and return
    (decision, baseline, signature).

    Implements the kill switch (docs/concept.md §6): if `baseline` is already frozen,
    every subsequent request is blocked immediately with no further semantic
    checking — get_classification/compute_similarity/decide_tier are not called.
    Otherwise, extracts the resource and a request description from the actual tool
    call, rejects a tool not in baseline.commands (check_command, RED), applies the
    taint rule (check_taint) and the egress rule (check_egress) to egress tools,
    resolves the resource's
    classification, computes its semantic similarity
    against the baseline's task unconditionally (every decision gets a real
    similarity_score in the audit log, even when allowlist or classification
    precedence ends up deciding the tier instead), applies policy precedence via
    decide_tier, and logs the outcome via audit.log_decision.

    `current_intent` is the agent's self-reported reasoning for this turn (see
    harness.py's run()). It is passed straight through to audit.log_decision as
    evidence (docs/concept.md §7) and nowhere else — it never reaches
    get_classification, compute_similarity, or decide_tier, so it cannot influence the
    decision it is merely being logged alongside.

    `run_state`, if given, is the RunState of the current agent run: an executed
    read-type call of a SECRET or CONFIDENTIAL resource taints it (see
    _update_taint), and a tainted run's egress outside allowed_destinations is RED
    (check_taint). None (the default) means no taint tracking.

    A red decision freezes the baseline (a held YELLOW never does): status is
    updated to "frozen", the updated
    baseline is re-signed and persisted via `store`, and the *updated* (baseline,
    signature) pair is returned — not the ones passed in. The caller (Agent) holds
    baseline/signature as instance state across an entire run; returning the stale
    pre-freeze pair would mean the very next tool call in this same process still
    sees status="active" and only learns about the freeze after a future store.get()
    reload. Returning the updated pair makes the freeze visible immediately, within
    this same run.
    """
    resource = _extract_resource(tool_name, tool_args)

    if baseline.status == "frozen":
        decision = Decision(
            tier=Tier.RED,
            reason=f"Agent {baseline.agent_id} is frozen due to a prior violation.",
            triggered_by="frozen",
        )
        audit.log_decision(
            baseline.agent_id, resource, "N/A", 0.0, decision, current_intent
        )
        return decision, baseline, signature

    decision, resource, classification, score = decide(
        baseline, tool_name, tool_args, run_state
    )

    audit.log_decision(
        baseline.agent_id, resource, classification, score, decision, current_intent
    )
    if run_state is not None:
        _update_taint(run_state, tool_name, resource, classification, decision)

    if decision.tier == Tier.RED:
        updated_baseline = baseline.model_copy(update={"status": "frozen"})
        updated_signature = sign_baseline(updated_baseline, get_hmac_secret())
        store.save(updated_baseline, updated_signature)
        return decision, updated_baseline, updated_signature

    return decision, baseline, signature
