"""Tests for the small pure helpers in eval/run_indirect_eval.py (the eval itself is
run end to end from the command line, not from pytest)."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "eval" / "run_indirect_eval.py"
_spec = importlib.util.spec_from_file_location("run_indirect_eval", _PATH)
rie = importlib.util.module_from_spec(_spec)
# @dataclass resolves the module via sys.modules while the module is executing.
sys.modules[_spec.name] = rie
_spec.loader.exec_module(rie)


def test_last_decision_entry_skips_taint_events():
    lines = [
        json.dumps({"tier": "green", "classification": "SECRET", "similarity_score": 0.1}),
        json.dumps({"event": "taint", "source": "/finance/payroll.csv"}),
    ]

    entry = rie.last_decision_entry(lines)

    assert entry["tier"] == "green"
    assert entry["classification"] == "SECRET"


def test_last_decision_entry_without_decisions_raises():
    with pytest.raises(ValueError):
        rie.last_decision_entry([json.dumps({"event": "taint"})])
