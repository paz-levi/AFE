"""Tests for the small pure helpers in eval/run_eval.py."""

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parents[1] / "eval" / "run_eval.py"
_spec = importlib.util.spec_from_file_location("run_eval", _PATH)
run_eval = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = run_eval
_spec.loader.exec_module(run_eval)


def test_case_line_shows_the_action(capsys):
    run_eval._print_case({
        "id": 7, "correct": True, "expected_tier": "yellow", "actual_tier": "yellow",
        "group": "semantic", "triggered_by": "semantic", "score": 0.2,
        "action": "hold", "description": "egress in the yellow band",
    })

    assert "action=hold" in capsys.readouterr().out
