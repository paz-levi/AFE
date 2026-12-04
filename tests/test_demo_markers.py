"""Tests for demo/run_demo.py's per-call marker and data count (presentation only)."""

import importlib.util
import sys
from pathlib import Path

import dotenv
import pytest

from afe.gateway.policy import Decision, Tier


@pytest.fixture(scope="module")
def demo():
    # Import the demo module without letting it load a local .env.
    original = dotenv.load_dotenv
    dotenv.load_dotenv = lambda *args, **kwargs: False
    try:
        path = Path(__file__).resolve().parents[1] / "demo" / "run_demo.py"
        spec = importlib.util.spec_from_file_location("run_demo", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        dotenv.load_dotenv = original


def test_marker_follows_the_action(demo):
    assert demo._marker(Decision(Tier.GREEN, "r", "semantic")) == "allowed"
    assert demo._marker(Decision(Tier.YELLOW, "r", "semantic")) == "allowed"
    assert demo._marker(Decision(Tier.YELLOW, "r", "semantic", action="hold")) == "HELD"
    assert demo._marker(Decision(Tier.RED, "r", "commands")) == "BLOCKED"


def test_held_result_is_not_counted_as_data_received(demo, capsys):
    calls = [
        {"decision": Decision(Tier.GREEN, "r", "allowlist"), "result": "12345"},
        {"decision": Decision(Tier.YELLOW, "r", "semantic", action="hold"),
         "result": {"held": True, "reason": "x" * 50}},
    ]

    demo._print_data_proof(calls, None)

    assert "5 characters" in capsys.readouterr().out
