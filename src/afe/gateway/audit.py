"""
Audit — the decision log.

Appends one JSONL line per chokepoint decision — agent_id, timestamp, resource,
classification, similarity_score, tier, reason, and triggered_by (which check actually
decided: classification, allowlist, or semantics) — so every decision is explainable and
investigable after the fact, not a black box (docs/concept.md §8). Optionally also
records current_intent, the agent's self-reported reasoning for the turn, purely as
evidence for a human reviewer — never as input to any decision logic (docs/concept.md §7).

Also appends one line per taint change of an agent run (log_taint, event="taint"), so
the audit log records why a run's later egress calls were blocked.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from afe.gateway.policy import Decision

# repo_root/src/afe/gateway/audit.py -> parents[3] is repo_root.
AUDIT_LOG_PATH = Path(__file__).resolve().parents[3] / "storage" / "audit.jsonl"
AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)


def log_decision(
    agent_id: str,
    resource: str,
    classification: str,
    similarity_score: float,
    decision: Decision,
    current_intent: str | None = None,
) -> None:
    """Append one JSONL line to AUDIT_LOG_PATH recording this chokepoint decision:
    agent_id, a UTC ISO-8601 timestamp, resource, classification, similarity_score,
    tier (decision.tier.value — a plain string, not the Enum), reason, triggered_by,
    action (execute / hold / block), and optionally current_intent. Append-only —
    never rewrites or truncates prior lines — so the log is a durable, explainable
    history of every decision.

    current_intent is the agent's own self-reported reasoning for the turn (see
    harness.py's run()), stored here purely as evidence for a human reviewing the log
    afterward (docs/concept.md §7) — e.g. to see a model self-report that it detected
    and refused an injection attempt, even when nothing was blocked. It must never be
    read by decide_tier or any other decision logic; passing it through here is the
    only thing this module does with it. Omitted from the entry entirely when None,
    rather than stored as null, since most decisions carry no self-reported text."""
    entry = {
        "agent_id": agent_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "resource": resource,
        "classification": classification,
        "similarity_score": similarity_score,
        "tier": decision.tier.value,
        "reason": decision.reason,
        "triggered_by": decision.triggered_by,
        "action": decision.action,
    }
    if current_intent is not None:
        entry["current_intent"] = current_intent
    with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def log_taint(
    agent_id: str,
    run_id: str,
    source: str,
    reason: str,
    pattern: dict[str, str] | None = None,
) -> None:
    """Append one JSONL line recording that run `run_id` of `agent_id` became (or,
    if already tainted, stayed) tainted because of `source`. Marked event="taint" so
    it is distinguishable from decision entries. `pattern` (the matched pattern, e.g.
    a result-scan flag) is included when given and omitted otherwise."""
    entry = {
        "event": "taint",
        "agent_id": agent_id,
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "reason": reason,
    }
    if pattern is not None:
        entry["pattern"] = pattern
    with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
