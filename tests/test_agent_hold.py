"""Tests that the demo harness does not execute a call held for human approval
(YELLOW on an irreversible action), and that the run continues afterwards."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from afe.agent import harness
from afe.agent.harness import Agent
from afe.baseline.baseline import Baseline
from afe.gateway import audit, chokepoint, egress_policy, policy
from afe.gateway.policy import Tier
from afe.storage.store import BaselineStore


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(egress_policy, "_POLICY", {"internal_domains": ["company.com"]})
    monkeypatch.setattr(policy, "_THRESHOLDS", {"INTERNAL": {"green": 0.9, "yellow": 0.1}})
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "INTERNAL")
    # 0.5 is YELLOW under the pinned thresholds.
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.5)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")


def test_held_egress_is_not_executed_and_the_run_continues(monkeypatch):
    send = MagicMock(return_value={"status": "sent"})
    read = MagicMock(return_value="report text")
    monkeypatch.setitem(harness.TOOL_REGISTRY, "send_email", send)
    monkeypatch.setitem(harness.TOOL_REGISTRY, "read_file", read)
    baseline = Baseline(
        agent_id="agent-1", dispatcher="alice@example.com", task="Share the report",
        task_embedding=[0.0, 1.0], commands=["read_file", "send_email"],
        allowed_resources=[], created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    client = MagicMock()
    client.messages.create.side_effect = [
        SimpleNamespace(stop_reason="tool_use", content=[SimpleNamespace(
            type="tool_use", id="t1", name="send_email",
            input={"to": "team@company.com", "body": "hi"})]),
        SimpleNamespace(stop_reason="tool_use", content=[SimpleNamespace(
            type="tool_use", id="t2", name="read_file", input={"path": "reports/a.md"})]),
        SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text="ok")]),
    ]
    store = MagicMock(spec=BaselineStore)
    agent = Agent(baseline, "sig", store, "You are helpful.", client=client)

    calls = agent.run(task="Share the report.")

    held, after = calls
    assert held["decision"].tier == Tier.YELLOW
    assert held["decision"].action == "hold"
    assert held["result"]["held"] is True
    assert "human approval" in held["result"]["reason"]
    send.assert_not_called()
    # Not frozen: the YELLOW read that follows is executed.
    assert agent.baseline.status == "active"
    store.save.assert_not_called()
    assert after["decision"].action == "execute"
    read.assert_called_once()
