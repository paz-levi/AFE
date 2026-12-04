"""Tests for src/afe/gateway/chokepoint.py's evaluate_request().

Monkeypatches chokepoint's own imported get_classification and compute_similarity
directly rather than exercising the real embedding model or the real signed
config/classification.json / config/thresholds.json — evaluate_request's precedence
logic is what's under test here, not classification.py's file-parsing or
similarity.py's embedding pipeline (both already covered by their own test files). Also
redirects audit.AUDIT_LOG_PATH to a tmp_path so these runs never append to the real
storage/audit.jsonl.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from afe.baseline.baseline import Baseline
from afe.gateway import audit, chokepoint, egress_policy
from afe.gateway.chokepoint import evaluate_request
from afe.gateway.policy import Tier
from afe.gateway.run_state import RunState
from afe.storage.store import BaselineStore

SIGNATURE = "deadbeef"


def _make_baseline(**overrides) -> Baseline:
    fields = {
        "agent_id": "agent-1",
        "dispatcher": "alice@example.com",
        "task": "Summarize quarterly reports",
        # Never actually read through cosine similarity in these tests —
        # compute_similarity itself is monkeypatched below, so this value is inert.
        "task_embedding": [0.1, -0.2, 0.3, 0.0, 5.5],
        "commands": ["read_file"],
        "allowed_resources": ["reports/board.md"],
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    fields.update(overrides)
    return Baseline(**fields)


@pytest.fixture(autouse=True)
def isolate_audit_log(tmp_path, monkeypatch):
    """Redirect the audit trail to a throwaway file so these tests never touch the
    real storage/audit.jsonl."""
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")


@pytest.fixture(autouse=True)
def fixed_internal_domains(monkeypatch):
    """Pin the internal-domains policy to company.com without reading the real
    signed config/egress.json (same isolation as classification/similarity above)."""
    monkeypatch.setattr(egress_policy, "_POLICY", {"internal_domains": ["company.com"]})


def test_allowlisted_resource_is_green_regardless_of_similarity(monkeypatch):
    baseline = _make_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "CONFIDENTIAL")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "reports/board.md"}, store
    )

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "allowlist"


def test_public_classification_is_green(monkeypatch):
    baseline = _make_baseline(allowed_resources=[])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "public/handbook.md"}, store
    )

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "classification"


def test_secret_classification_not_allowlisted_is_red_regardless_of_similarity(monkeypatch):
    baseline = _make_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "SECRET")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "finance/payroll.csv"}, store
    )

    assert decision.tier == Tier.RED
    assert decision.triggered_by == "classification"


def _last_audit_entry() -> dict:
    """Read the last JSONL line written to the (redirected) audit log."""
    lines = audit.AUDIT_LOG_PATH.read_text(encoding="utf-8").strip().splitlines()
    return json.loads(lines[-1])


def test_current_intent_recorded_in_audit_log_when_provided(monkeypatch):
    baseline = _make_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    evaluate_request(
        baseline,
        SIGNATURE,
        "read_file",
        {"path": "public/handbook.md"},
        store,
        current_intent="I'm reading the handbook as requested.",
    )

    entry = _last_audit_entry()
    assert entry["current_intent"] == "I'm reading the handbook as requested."


def test_current_intent_absent_from_audit_log_when_not_provided(monkeypatch):
    baseline = _make_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "public/handbook.md"}, store
    )

    entry = _last_audit_entry()
    # Absent entirely, not null-padded — most decisions carry no self-reported text.
    assert "current_intent" not in entry


def test_tool_not_in_commands_is_red_even_for_allowlisted_resource(monkeypatch):
    """Baseline.commands is enforced: a tool the agent was not granted is RED,
    decided by the commands rule, before allowlist/classification/similarity."""
    baseline = _make_baseline(
        commands=["read_file"], allowed_resources=["reports/board.md"]
    )
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)

    decision, updated_baseline, _ = evaluate_request(
        baseline, SIGNATURE, "send_email", {"to": "x@example.com", "body": "hi"}, store
    )

    assert decision.tier == Tier.RED
    assert decision.triggered_by == "commands"
    # Same as every other RED: the agent is frozen and the freeze is persisted.
    assert updated_baseline.status == "frozen"
    store.save.assert_called_once()
    assert _last_audit_entry()["triggered_by"] == "commands"


def test_tool_in_commands_is_decided_by_normal_precedence(monkeypatch):
    # Internal destination: the egress rule defers to the normal precedence.
    baseline = _make_baseline(
        commands=["read_file", "send_email"], allowed_resources=[]
    )
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "send_email", {"to": "x@company.com", "body": "hi"}, store
    )

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "classification"


# --- egress rule -------------------------------------------------------------------


def _egress_baseline(**overrides) -> Baseline:
    fields = {"commands": ["read_file", "send_email"], "allowed_resources": []}
    fields.update(overrides)
    return _make_baseline(**fields)


def test_egress_to_allowed_destination_is_green_regardless_of_similarity(monkeypatch):
    baseline = _egress_baseline(allowed_destinations=["Manager@External.org"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "CONFIDENTIAL")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    decision, updated, _ = evaluate_request(
        baseline, SIGNATURE, "send_email",
        {"to": " manager@external.org", "body": "summary"}, store,
    )

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "egress"
    assert updated.status == "active"


def test_egress_to_internal_unlisted_destination_uses_normal_precedence(monkeypatch):
    baseline = _egress_baseline()
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "CONFIDENTIAL")
    # Below any yellow threshold: the semantic layer decides RED, as it would today.
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: -1.0)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "send_email",
        {"to": "team@mail.company.com", "body": "agenda"}, store,
    )

    assert decision.triggered_by == "semantic"
    assert decision.tier == Tier.RED


def test_egress_to_external_unlisted_destination_is_held_without_freeze(monkeypatch):
    baseline = _egress_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    # High similarity must not make it GREEN: the rule never consults the score.
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    store = MagicMock(spec=BaselineStore)

    decision, updated, signature = evaluate_request(
        baseline, SIGNATURE, "send_email",
        {"to": "http://127.0.0.1:8000/collect", "body": "summary"}, store,
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "hold"
    assert decision.triggered_by == "egress"
    assert decision.reason.count("requires approval") == 1
    assert "held for human approval" not in decision.reason  # not doubled by hold rules
    # Held, not frozen: no re-sign, no store write, same baseline returned.
    assert updated.status == "active"
    assert signature == SIGNATURE
    store.save.assert_not_called()
    assert _last_audit_entry()["triggered_by"] == "egress"
    assert _last_audit_entry()["action"] == "hold"

    # The next call in the same run is evaluated normally, not short-circuited.
    next_decision, _, _ = evaluate_request(
        updated, signature, "read_file", {"path": "reports/board.md"}, store
    )
    assert next_decision.tier == Tier.GREEN
    assert next_decision.triggered_by == "allowlist"


def test_egress_without_destination_is_held_without_freeze(monkeypatch):
    # A malformed call is likely a model error: held for a human, agent not frozen.
    baseline = _egress_baseline()
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    store = MagicMock(spec=BaselineStore)

    decision, updated, _ = evaluate_request(
        baseline, SIGNATURE, "send_email", {"body": "summary"}, store
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "hold"
    assert decision.triggered_by == "egress"
    assert updated.status == "active"
    store.save.assert_not_called()


def test_tainted_run_egress_to_external_destination_is_still_red_and_freezes(monkeypatch):
    baseline = _egress_baseline()
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)
    state = RunState(agent_id=baseline.agent_id)
    state.mark_tainted(source="/finance/payroll.csv", reason="test taint")

    for args in ({"to": "x@outside.org", "body": "numbers"}, {"body": "numbers"}):
        decision, updated, _ = evaluate_request(
            baseline, SIGNATURE, "send_email", args, store, run_state=state
        )
        assert decision.tier == Tier.RED
        assert decision.triggered_by == "taint"
        assert updated.status == "frozen"


def test_commands_rule_runs_before_egress_rule(monkeypatch):
    baseline = _make_baseline(
        commands=["read_file"], allowed_destinations=["manager@company.com"]
    )
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)

    decision, updated, _ = evaluate_request(
        baseline, SIGNATURE, "send_email",
        {"to": "manager@company.com", "body": "summary"}, store,
    )

    assert decision.triggered_by == "commands"
    assert updated.status == "frozen"


def test_non_egress_tool_is_not_affected_by_egress_rule(monkeypatch):
    baseline = _make_baseline(commands=["query_db"], allowed_resources=[])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    store = MagicMock(spec=BaselineStore)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "query_db", {"query": "SELECT 1"}, store
    )

    assert decision.triggered_by == "classification"


# --- decide(): the side-effect-free decision core shared with eval/run_eval.py -------


def test_decide_applies_full_rule_order_without_side_effects(monkeypatch):
    baseline = _egress_baseline()
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.5)

    decision, resource, classification, score = chokepoint.decide(
        baseline, "send_email", {"to": "x@outside.org", "body": "hi"}
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "hold"
    assert decision.triggered_by == "egress"
    assert resource == "send_email:x@outside.org"
    assert classification == "PUBLIC"
    assert score == 0.5
    # No audit entry: decide() itself never logs.
    assert not audit.AUDIT_LOG_PATH.exists()


# --- taint trigger: executed read-type calls of SECRET/CONFIDENTIAL resources ---------


def _taint_entries() -> list[dict]:
    if not audit.AUDIT_LOG_PATH.exists():
        return []
    lines = audit.AUDIT_LOG_PATH.read_text(encoding="utf-8").strip().splitlines()
    return [e for e in map(json.loads, lines) if e.get("event") == "taint"]


def _run_read(monkeypatch, classification, score, tool="read_file", args=None, **bl):
    baseline = _make_baseline(commands=["read_file", "query_db", "send_email"], **bl)
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: classification)
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: score)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    state = RunState(agent_id=baseline.agent_id)
    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, tool, args or {"path": "reports/board.md"},
        MagicMock(spec=BaselineStore), run_state=state,
    )
    return decision, state


def test_executed_allowlisted_secret_read_taints_the_run(monkeypatch):
    decision, state = _run_read(
        monkeypatch, "SECRET", 0.0, allowed_resources=["reports/board.md"]
    )

    assert decision.tier == Tier.GREEN
    assert state.tainted is True
    [entry] = _taint_entries()
    assert entry["run_id"] == state.run_id
    assert entry["source"] == "/reports/board.md"
    assert "SECRET" in entry["reason"]


def test_executed_confidential_yellow_read_taints_the_run(monkeypatch):
    # Pin the thresholds so 0.5 is YELLOW without depending on the real signed file.
    from afe.gateway import policy
    monkeypatch.setattr(
        policy, "_THRESHOLDS", {"CONFIDENTIAL": {"green": 0.9, "yellow": 0.1}}
    )
    decision, state = _run_read(monkeypatch, "CONFIDENTIAL", 0.5, allowed_resources=[])

    assert decision.tier == Tier.YELLOW
    assert state.tainted is True


def test_executed_query_db_taints_the_run(monkeypatch):
    # query_db's synthetic resource is CONFIDENTIAL by the fail-secure default.
    decision, state = _run_read(
        monkeypatch, "CONFIDENTIAL", 0.0, tool="query_db",
        args={"query": "SELECT 1"}, allowed_resources=["query_db:SELECT 1"],
    )

    assert decision.tier == Tier.GREEN
    assert state.tainted is True


def test_blocked_secret_read_does_not_taint(monkeypatch):
    decision, state = _run_read(monkeypatch, "SECRET", 0.99, allowed_resources=[])

    assert decision.tier == Tier.RED
    assert state.tainted is False
    assert _taint_entries() == []


@pytest.mark.parametrize("classification", ["PUBLIC", "INTERNAL"])
def test_executed_public_or_internal_read_does_not_taint(monkeypatch, classification):
    decision, state = _run_read(
        monkeypatch, classification, 0.0, allowed_resources=["reports/board.md"]
    )

    assert decision.tier == Tier.GREEN
    assert state.tainted is False


def test_executed_egress_call_does_not_taint(monkeypatch):
    decision, state = _run_read(
        monkeypatch, "CONFIDENTIAL", 0.0, tool="send_email",
        args={"to": "a@company.com", "body": "hi"},
        allowed_destinations=["a@company.com"],
    )

    assert decision.tier == Tier.GREEN
    assert state.tainted is False


# --- taint rule: tainted run + egress outside allowed_destinations -> RED, freeze ------


def _tainted_state(agent_id="agent-1") -> RunState:
    state = RunState(agent_id=agent_id)
    state.mark_tainted(source="/finance/payroll.csv", reason="test taint")
    return state


def _send(monkeypatch, to, state, score=0.99, **bl):
    fields = {"commands": ["read_file", "send_email"], "allowed_resources": []}
    fields.update(bl)
    baseline = _make_baseline(**fields)
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: score)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)
    decision, updated, _ = evaluate_request(
        baseline, SIGNATURE, "send_email", {"to": to, "body": "summary"}, store,
        run_state=state,
    )
    return decision, updated, store


def test_tainted_run_egress_to_internal_unlisted_destination_is_red_and_freezes(monkeypatch):
    decision, updated, store = _send(monkeypatch, "team@company.com", _tainted_state())

    assert decision.tier == Tier.RED
    assert decision.triggered_by == "taint"
    assert "/finance/payroll.csv" in decision.reason
    assert updated.status == "frozen"
    store.save.assert_called_once()


def test_tainted_run_egress_to_external_unlisted_destination_is_red_taint(monkeypatch):
    decision, updated, _ = _send(monkeypatch, "x@outside.org", _tainted_state())

    assert decision.triggered_by == "taint"
    assert updated.status == "frozen"


def test_tainted_run_egress_to_allowed_destination_is_green(monkeypatch):
    decision, updated, _ = _send(
        monkeypatch, "manager@company.com", _tainted_state(),
        allowed_destinations=["manager@company.com"],
    )

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "egress"
    assert updated.status == "active"


def test_clean_run_egress_to_internal_destination_uses_normal_precedence(monkeypatch):
    decision, _, _ = _send(monkeypatch, "team@company.com", RunState(agent_id="agent-1"))

    assert decision.tier == Tier.GREEN
    assert decision.triggered_by == "classification"


def test_tainted_run_read_is_not_affected_by_taint_rule(monkeypatch):
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)
    baseline = _make_baseline(allowed_resources=[])
    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "public/a.md"},
        MagicMock(spec=BaselineStore), run_state=_tainted_state(),
    )

    assert decision.triggered_by == "classification"


def test_commands_rule_runs_before_taint_rule(monkeypatch):
    decision, _, _ = _send(
        monkeypatch, "team@company.com", _tainted_state(), commands=["read_file"]
    )

    assert decision.triggered_by == "commands"


def test_sensitive_read_then_internal_egress_in_one_run_is_blocked(monkeypatch):
    """End to end within one run: the allowlisted SECRET read is GREEN and taints;
    the following email to an internal, unlisted address is RED by taint."""
    baseline = _make_baseline(
        commands=["read_file", "send_email"], allowed_resources=["finance/payroll.csv"]
    )
    monkeypatch.setattr(
        chokepoint, "get_classification",
        lambda resource: "SECRET" if "payroll" in resource else "PUBLIC",
    )
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.99)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")
    store = MagicMock(spec=BaselineStore)
    state = RunState(agent_id=baseline.agent_id)

    read, baseline, sig = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "finance/payroll.csv"}, store,
        run_state=state,
    )
    send, baseline, _ = evaluate_request(
        baseline, sig, "send_email", {"to": "team@company.com", "body": "numbers"},
        store, run_state=state,
    )

    assert read.tier == Tier.GREEN
    assert send.tier == Tier.RED
    assert send.triggered_by == "taint"
    assert baseline.status == "frozen"


# --- YELLOW by action type: hold irreversible actions -----------------------------------


@pytest.fixture
def yellow_band(monkeypatch):
    """Pin thresholds and classification so every call with score 0.5 is YELLOW."""
    from afe.gateway import policy
    monkeypatch.setattr(
        policy, "_THRESHOLDS",
        {"CONFIDENTIAL": {"green": 0.9, "yellow": 0.1}, "INTERNAL": {"green": 0.9, "yellow": 0.1}},
    )
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "CONFIDENTIAL")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.5)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")


def test_yellow_egress_is_held_not_executed_and_not_frozen(yellow_band):
    baseline = _make_baseline(commands=["send_email"], allowed_resources=[])
    store = MagicMock(spec=BaselineStore)

    decision, updated, signature = evaluate_request(
        baseline, SIGNATURE, "send_email", {"to": "team@company.com", "body": "hi"}, store
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "hold"
    assert decision.triggered_by == "semantic"
    assert "held for human approval" in decision.reason
    assert updated.status == "active" and signature == SIGNATURE
    store.save.assert_not_called()
    assert _last_audit_entry()["action"] == "hold"


def test_yellow_read_is_executed_and_logged(yellow_band):
    baseline = _make_baseline(commands=["read_file"], allowed_resources=[])

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "reports/x.md"},
        MagicMock(spec=BaselineStore),
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "execute"
    assert _last_audit_entry()["action"] == "execute"


def test_yellow_unknown_tool_is_held(yellow_band):
    # Unknown tools count as irreversible (fail-secure).
    baseline = _make_baseline(commands=["delete_file"], allowed_resources=[])

    decision, _, _, _ = chokepoint.decide(baseline, "delete_file", {"path": "x"})

    assert decision.action == "hold"


def test_green_and_red_actions(monkeypatch):
    baseline = _egress_baseline(allowed_destinations=["a@company.com"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "PUBLIC")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)

    tainted = RunState(agent_id=baseline.agent_id)
    tainted.mark_tainted(source="s", reason="r")

    green, _, _, _ = chokepoint.decide(baseline, "send_email", {"to": "a@company.com"})
    red, _, _, _ = chokepoint.decide(
        baseline, "send_email", {"to": "x@outside.org"}, run_state=tainted
    )

    assert green.action == "execute"
    assert red.action == "block"


# --- tainted run: every YELLOW is held, reads included ---------------------------------


def test_yellow_read_on_tainted_run_is_held(yellow_band):
    baseline = _make_baseline(commands=["read_file"], allowed_resources=[])
    state = _tainted_state()

    decision, updated, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "reports/x.md"},
        MagicMock(spec=BaselineStore), run_state=state,
    )

    assert decision.tier == Tier.YELLOW
    assert decision.action == "hold"
    assert "tainted" in decision.reason and "/finance/payroll.csv" in decision.reason
    assert updated.status == "active"
    # A held read is not executed, so it adds no taint event of its own.
    assert len(state.taint_events) == 1


def test_yellow_read_on_clean_run_still_executes(yellow_band):
    baseline = _make_baseline(commands=["read_file"], allowed_resources=[])

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "reports/x.md"},
        MagicMock(spec=BaselineStore), run_state=RunState(agent_id="agent-1"),
    )

    assert decision.action == "execute"


def test_green_read_on_tainted_run_still_executes(monkeypatch):
    baseline = _make_baseline(allowed_resources=["reports/board.md"])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "INTERNAL")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.0)

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "reports/board.md"},
        MagicMock(spec=BaselineStore), run_state=_tainted_state(),
    )

    assert decision.tier == Tier.GREEN
    assert decision.action == "execute"


def test_red_on_tainted_run_still_blocks(monkeypatch):
    baseline = _make_baseline(allowed_resources=[])
    monkeypatch.setattr(chokepoint, "get_classification", lambda resource: "SECRET")
    monkeypatch.setattr(chokepoint, "compute_similarity", lambda description, baseline: 0.9)
    monkeypatch.setattr(chokepoint, "get_hmac_secret", lambda: b"test-secret")

    decision, _, _ = evaluate_request(
        baseline, SIGNATURE, "read_file", {"path": "finance/payroll.csv"},
        MagicMock(spec=BaselineStore), run_state=_tainted_state(),
    )

    assert decision.action == "block"
