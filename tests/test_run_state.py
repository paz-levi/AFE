"""Tests for src/afe/gateway/run_state.py (per-run taint state) and its audit entries."""

import json

import pytest

from afe.gateway import audit
from afe.gateway.run_state import RunState


@pytest.fixture(autouse=True)
def isolate_audit_log(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")


def _audit_entries() -> list[dict]:
    if not audit.AUDIT_LOG_PATH.exists():
        return []
    lines = audit.AUDIT_LOG_PATH.read_text(encoding="utf-8").strip().splitlines()
    return [json.loads(line) for line in lines]


def test_new_run_is_clean_with_unique_run_id():
    a, b = RunState(agent_id="agent-1"), RunState(agent_id="agent-1")

    assert a.tainted is False
    assert a.taint_events == []
    assert a.run_id and a.run_id != b.run_id


def test_mark_tainted_sets_taint_and_logs_it():
    state = RunState(agent_id="agent-1")

    state.mark_tainted(source="/finance/payroll.csv", reason="read SECRET resource")

    assert state.tainted is True
    assert state.taint_events == [
        {"source": "/finance/payroll.csv", "reason": "read SECRET resource"}
    ]
    [entry] = _audit_entries()
    assert entry["event"] == "taint"
    assert entry["agent_id"] == "agent-1"
    assert entry["run_id"] == state.run_id
    assert entry["source"] == "/finance/payroll.csv"
    assert entry["reason"] == "read SECRET resource"
    assert "timestamp" in entry


def test_every_taint_event_is_logged_and_taint_never_clears():
    state = RunState(agent_id="agent-1")

    state.mark_tainted(source="a", reason="first")
    state.mark_tainted(source="b", reason="second")

    assert state.tainted is True
    assert [e["source"] for e in state.taint_events] == ["a", "b"]
    assert [e["source"] for e in _audit_entries()] == ["a", "b"]
    assert not hasattr(state, "clear")
