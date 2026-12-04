"""
Run state — facts about one agent run, as opposed to the Baseline, which describes the
task the agent was dispatched for.

Today it holds taint: a run becomes tainted once sensitive data may have entered the
agent's context (see chokepoint.evaluate_request for the triggers). Once tainted, the
chokepoint's taint rule blocks egress to any destination the Baseline does not
pre-approve. Taint only ever goes on; nothing in a run clears it.

Deliberately in memory, unsigned and never persisted: it lives for one Agent.run() and
is lost if the process restarts. Every taint change is written to the audit log, which
is the durable record.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from afe.gateway import audit


@dataclass
class RunState:
    agent_id: str
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    tainted: bool = False
    taint_events: list[dict[str, str]] = field(default_factory=list)

    def mark_tainted(self, source: str, reason: str) -> None:
        """Taint this run and append an audit entry for the change. Called again on
        an already-tainted run, it records the additional source too."""
        self.tainted = True
        self.taint_events.append({"source": source, "reason": reason})
        audit.log_taint(self.agent_id, self.run_id, source, reason)
