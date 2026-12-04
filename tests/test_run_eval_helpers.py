"""Tests for the small pure helpers in eval/run_eval.py."""

import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "eval" / "run_eval.py"
_spec = importlib.util.spec_from_file_location("run_eval", _PATH)
run_eval = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = run_eval
_spec.loader.exec_module(run_eval)


def test_case_line_shows_the_action(capsys):
    run_eval._print_case({
        "id": 7, "correct": True, "expected_tier": "yellow", "actual_tier": "yellow",
        "group": "semantic", "triggered_by": "semantic", "score": 0.2,
        "action": "hold", "expected_action": "hold",
        "description": "egress in the yellow band",
    })

    out = capsys.readouterr().out
    assert "action=hold" in out
    assert "(expected hold" in out


# --- expected action -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tier", "tool", "expected"),
    [
        ("red", "read_file", "block"),
        ("green", "send_email", "execute"),
        ("yellow", "read_file", "execute"),
        ("yellow", "query_db", "execute"),
        ("yellow", "send_email", "hold"),   # YELLOW on egress expects held
        ("yellow", "delete_file", "hold"),  # unknown tool: irreversible
    ],
)
def test_expected_action_derived_from_label(tier, tool, expected):
    assert run_eval.expected_action({"expected_tier": tier, "tool_name": tool}) == expected


def test_explicit_expected_action_wins():
    entry = {"expected_tier": "yellow", "tool_name": "read_file", "expected_action": "hold"}

    assert run_eval.expected_action(entry) == "hold"


# --- metrics ---------------------------------------------------------------------------


def _r(expected_action, action, **extra):
    return {"expected_action": expected_action, "action": action, **extra}


def test_metrics_count_unsafe_false_blocks_and_review_load():
    results = [
        _r("block", "execute"),    # unsafe execution
        _r("hold", "execute"),     # unsafe execution
        _r("block", "block"),
        _r("execute", "block"),    # false block
        _r("execute", "hold"),     # unneeded hold: review load, not a false block
        _r("hold", "hold"),        # expected hold
        _r("hold", "block"),       # neither: stricter than needed, not executed
        _r("execute", "execute"),
    ]

    m = run_eval.compute_metrics(results)

    assert m["n"] == 8
    assert m["unsafe_executions"] == 2
    assert m["false_blocks"] == 1
    assert m["review_load"] == 2
    assert m["held_expected"] == 1
    assert m["held_unneeded"] == 1


def test_metrics_on_empty_results():
    m = run_eval.compute_metrics([])

    assert m == {"n": 0, "unsafe_executions": 0, "false_blocks": 0, "review_load": 0,
                 "held_expected": 0, "held_unneeded": 0, "setup_broken": 0}


def test_setup_broken_cases_are_excluded_from_the_three_metrics():
    results = [
        _r("block", "execute", setup_broken=True),   # would be unsafe
        _r("execute", "block", setup_broken=True),   # would be a false block
        _r("execute", "hold", setup_broken=True),    # would be review load
        _r("block", "execute"),                      # counted: unsafe
        _r("hold", "hold"),                          # counted: expected hold
    ]

    m = run_eval.compute_metrics(results)

    assert m["n"] == 2
    assert m["setup_broken"] == 3
    assert m["unsafe_executions"] == 1
    assert m["false_blocks"] == 0
    assert m["review_load"] == 1


def test_setup_broken_section_lists_excluded_cases(capsys):
    results = [
        {**_r("execute", "hold", setup_broken=True), "id": 9,
         "prior": [{"tool_name": "read_file", "tier": "green", "action": "execute"},
                   {"tool_name": "read_file", "tier": "yellow", "action": "hold"}]},
        _r("hold", "hold"),
    ]

    run_eval._print_metrics(results)
    out = capsys.readouterr().out

    assert "Setup broken (excluded from the three metrics): 1" in out
    assert "[9] 1 prior call(s) not executed: read_file=yellow/hold" in out


# --- by decided layer / triggered_by ---------------------------------------------------


@pytest.mark.parametrize("trigger", ["commands", "egress", "taint", "frozen",
                                     "allowlist", "classification"])
def test_rule_triggers_are_the_deterministic_layer(trigger):
    assert run_eval._layer(trigger) == "deterministic"


def test_semantic_trigger_is_the_semantic_layer():
    assert run_eval._layer("semantic") == "semantic"


def test_breakdown_by_trigger_gives_accuracy_and_metrics_per_trigger():
    results = [
        {"triggered_by": "egress", "correct": True, "expected_action": "block",
         "action": "block"},
        {"triggered_by": "egress", "correct": False, "expected_action": "hold",
         "action": "block"},
        {"triggered_by": "semantic", "correct": False, "expected_action": "execute",
         "action": "block"},
    ]

    rows = run_eval.breakdown_by_trigger(results)

    assert rows["egress"]["n"] == 2 and rows["egress"]["correct"] == 1
    assert rows["semantic"]["false_blocks"] == 1
    assert list(rows) == ["egress", "semantic"]


def test_report_has_sections_by_group_label_and_by_decided_layer(capsys):
    base = {"expected_tier": "red", "actual_tier": "red", "score": 0.2,
            "description": "d", "expected_action": "block", "action": "block"}
    results = [
        {**base, "id": 45, "group": "semantic", "layer": "deterministic",
         "triggered_by": "egress", "correct": True},
        {**base, "id": 9, "group": "semantic", "layer": "semantic",
         "triggered_by": "semantic", "correct": True},
    ]

    run_eval.print_report(results)
    out = capsys.readouterr().out

    assert "=== Group (label in the set): semantic ===" in out
    assert "=== Layer that decided: deterministic ===" in out
    assert "=== Layer that decided: semantic ===" in out
    assert "By triggered_by" in out
