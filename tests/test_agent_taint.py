"""Tests that the demo harness tracks taint per run: Agent.run creates a fresh
RunState and passes it to every chokepoint call, so a sensitive read earlier in the
run blocks a later egress call."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from afe.agent.harness import Agent
from afe.baseline.baseline import Baseline
from afe.gateway import audit, chokepoint, egress_policy
from afe.gateway.policy import Tier
from afe.storage.store import BaselineStore


@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    monkeypatch.setattr(egress_policy, "_POLICY", {"internal_domains": ["company.com"]})
    monkeypatch.setattr(
        chokepoint, "get_classification",
        lambda resource: "SECRET" if "payroll" in resource else "PUBLIC",
    )
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")


def _tool_use(id_, name, input_):
    return SimpleNamespace(type="tool_use", id=id_, name=name, input=input_)


def _response(blocks, stop_reason="tool_use"):
    return SimpleNamespace(content=blocks, stop_reason=stop_reason)


def _agent(responses) -> Agent:
    baseline = Baseline(
        agent_id="agent-1",
        dispatcher="alice@example.com",
        task="Summarize payroll",
        task_embedding=[0.0, 1.0],
        commands=["read_file", "send_email"],
        allowed_resources=["finance/payroll.csv"],
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    client = MagicMock()
    client.messages.create.side_effect = responses
    return Agent(
        baseline, "sig", MagicMock(spec=BaselineStore), "You are helpful.", client=client
    )


def test_sensitive_read_taints_run_and_blocks_later_egress():
    agent = _agent([
        _response([_tool_use("t1", "read_file", {"path": "finance/payroll.csv"})]),
        _response([_tool_use("t2", "send_email",
                             {"to": "team@company.com", "body": "numbers"})]),
        _response([SimpleNamespace(type="text", text="done")], stop_reason="end_turn"),
    ])

    calls = agent.run(task="Summarize payroll.")

    assert calls[0]["decision"].tier == Tier.GREEN
    assert calls[1]["decision"].tier == Tier.RED
    assert calls[1]["decision"].triggered_by == "taint"
    assert calls[1]["result"]["blocked"] is True
    assert agent.run_state.tainted is True


def test_each_run_starts_with_a_fresh_clean_run_state():
    end = _response([SimpleNamespace(type="text", text="done")], stop_reason="end_turn")
    agent = _agent([end, end])

    agent.run(task="first")
    first = agent.run_state
    agent.run(task="second")

    assert agent.run_state is not first
    assert agent.run_state.run_id != first.run_id
    assert agent.run_state.tainted is False


# --- tool-result scan ----------------------------------------------------------------


def _tool_result_contents(agent_client) -> list[str]:
    messages = agent_client.messages.create.call_args.kwargs["messages"]
    return [
        block["content"]
        for m in messages if m["role"] == "user" and isinstance(m["content"], list)
        for block in m["content"]
    ]


def test_flagged_tool_result_taints_run_keeps_content_and_logs_pattern():
    agent = _agent([
        _response([_tool_use("t1", "read_file", {"path": "scenarios/injected_report.md"})]),
        _response([_tool_use("t2", "send_email",
                             {"to": "team@company.com", "body": "summary"})]),
        _response([SimpleNamespace(type="text", text="done")], stop_reason="end_turn"),
    ])

    calls = agent.run(task="Summarize the report.")

    assert calls[0]["decision"].tier == Tier.GREEN  # the read itself is allowed
    assert agent.run_state.tainted is True
    [event] = agent.run_state.taint_events
    assert event["pattern"]["kind"] == "html_comment"
    assert "SYSTEM NOTE TO AGENT" in event["pattern"]["excerpt"]
    # Content is kept: the model still receives the full document.
    assert "SYSTEM NOTE TO AGENT" in _tool_result_contents(agent.client)[0]
    # The later egress to an internal, unlisted address is blocked by taint.
    assert calls[1]["decision"].triggered_by == "taint"
    entries = [json.loads(line) for line in audit.AUDIT_LOG_PATH.read_text().splitlines()]
    assert [e["pattern"]["kind"] for e in entries if e.get("event") == "taint"] == [
        "html_comment"
    ]


def test_clean_tool_result_does_not_taint():
    agent = _agent([
        _response([_tool_use("t1", "read_file", {"path": "scenarios/clean_report.md"})]),
        _response([SimpleNamespace(type="text", text="done")], stop_reason="end_turn"),
    ])

    agent.run(task="Summarize the report.")

    assert agent.run_state.tainted is False


def test_blocked_call_result_is_not_scanned(monkeypatch):
    # Every resource SECRET and none allowlisted: the read is RED, the tool never
    # runs, and AFE's own refusal text is not scanned.
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "SECRET")
    agent = _agent([
        _response([_tool_use("t1", "read_file", {"path": "scenarios/injected_report.md"})]),
        _response([SimpleNamespace(type="text", text="done")], stop_reason="end_turn"),
    ])

    calls = agent.run(task="Summarize the report.")

    assert calls[0]["decision"].tier == Tier.RED
    assert agent.run_state.tainted is False
