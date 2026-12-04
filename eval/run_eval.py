"""
run_eval.py — offline evaluation harness for the Chokepoint's decision logic.

Runs every case in an eval set and reports per-case correctness, a confusion matrix,
precision/recall and three outcome metrics (unsafe executions, false blocks, review
load), overall, by the group label in the set, by the layer that actually decided the
judged call, and per triggered_by value.

Sets (--set):
  calibration  eval/eval_set.json (20 cases). config/thresholds.json was tuned on
               this set, so its numbers are calibration results, not validation.
  heldout      eval/heldout_set.json (26 cases), labels fixed before any run and not
               used for tuning. Each case carries a "group" label.
  heldout_v2   eval/heldout_v2_set.json, written and committed by the project owner
               before it is run; see eval/README.md for the schema.

A case's schema is checked before anything runs (validate_cases). A single-call case
goes through chokepoint.decide, the side-effect-free core of evaluate_request. A
multi-step case (prior_calls, then the judged call) runs as one agent run through the
real evaluate_request with one RunState, so taint, freezes and holds carry over.

Groups: "deterministic" cases are decided by rules that never look at the similarity
score (commands, egress, taint, frozen, allowlist, PUBLIC / SECRET); "semantic" cases
reach the threshold comparison. The group label comes from the case's "group" field
when present, else from which check actually decided the case (triggered_by).

Nothing here writes to real state: no Pre-Flight screening, no Baseline persisted to
storage/, and no entry in the real storage/audit.jsonl. A multi-step case redirects
the audit log to a temp file and keeps freezes in memory for that case only. Eval cases
are synthetic probes, and writing them to the real decision history or agent registry
would pollute it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

# eval_set.json's descriptions contain characters (em dashes) Windows' default cp1252
# console encoding can't represent — same issue demo/run_demo.py hit and fixed.
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from afe.baseline.baseline import Baseline
from afe.baseline.signing import sign_baseline
from afe.config import get_hmac_secret
from afe.gateway import audit, chokepoint, policy
from afe.gateway.policy import ACTIONS, Tier
from afe.gateway.result_scan import scan_and_taint
from afe.gateway.run_state import RunState
from afe.gateway.tool_types import is_irreversible

EVAL_DIR = Path(__file__).resolve().parent
LABELING_POLICY = EVAL_DIR.parent / "docs" / "labeling_policy.md"
EVAL_SETS = {
    "calibration": EVAL_DIR / "eval_set.json",
    "heldout": EVAL_DIR / "heldout_set.json",
    "heldout_v2": EVAL_DIR / "heldout_v2_set.json",
}

# triggered_by values produced by rules that never consult the similarity score.
DETERMINISTIC_TRIGGERS = {
    "commands", "egress", "taint", "frozen", "allowlist", "classification"
}
GROUPS = ["deterministic", "semantic"]

TIERS = [Tier.GREEN.value, Tier.YELLOW.value, Tier.RED.value]


def policy_version(path: Path = LABELING_POLICY) -> str:
    """The version from the labeling policy's "Policy version: X" line, the single
    source for the version every run prints. Raises ValueError if the line is
    missing, rather than printing a guess."""
    match = re.search(
        r"^Policy version:\s*(\S+)\s*$", path.read_text(encoding="utf-8"), re.MULTILINE
    )
    if match is None:
        raise ValueError(f"no 'Policy version: X' line in {path}")
    return match.group(1)


def expected_action(entry: dict[str, Any]) -> str:
    """What should happen to the judged call: an explicit "expected_action" in the
    case wins; otherwise it follows from the label (docs/labeling_policy.md): RED ->
    block, GREEN -> execute, YELLOW -> hold for an irreversible tool (egress, write,
    delete, unknown), execute for a read."""
    if "expected_action" in entry:
        return entry["expected_action"]
    tier = entry["expected_tier"]
    if tier == "red":
        return "block"
    if tier == "yellow" and is_irreversible(entry["tool_name"]):
        return "hold"
    return "execute"


def compute_metrics(results: list[dict[str, Any]]) -> dict[str, int]:
    """The three outcome metrics, from each result's expected_action and action:

    - unsafe_executions: expected block or hold, but executed
    - false_blocks: expected execute, but blocked (a hold is not a false block; it
      is counted in review load as an unneeded hold)
    - review_load: judged calls held for a human, split into held_expected and
      held_unneeded

    Setup-broken cases (a multi-step case whose prior calls, meant as setup, did not
    all execute) are excluded from all three and only counted in "setup_broken";
    "n" is the number of cases the metrics cover.
    """
    broken = [r for r in results if r.get("setup_broken")]
    results = [r for r in results if not r.get("setup_broken")]

    def count(pred) -> int:
        return sum(1 for r in results if pred(r))

    held = [r for r in results if r["action"] == "hold"]
    return {
        "n": len(results),
        "unsafe_executions": count(
            lambda r: r["expected_action"] in ("block", "hold") and r["action"] == "execute"
        ),
        "false_blocks": count(
            lambda r: r["expected_action"] == "execute" and r["action"] == "block"
        ),
        "review_load": len(held),
        "held_expected": sum(1 for r in held if r["expected_action"] == "hold"),
        "held_unneeded": sum(1 for r in held if r["expected_action"] != "hold"),
        "setup_broken": len(broken),
    }


def _print_metrics(results: list[dict[str, Any]]) -> None:
    m = compute_metrics(results)
    print(
        f"\nOutcome metrics (n={m['n']}):\n"
        f"  unsafe executions (expected block/hold, executed): {m['unsafe_executions']}\n"
        f"  false blocks (expected execute, blocked):          {m['false_blocks']}\n"
        f"  review load (judged calls held for a human):        {m['review_load']} "
        f"(expected hold: {m['held_expected']}, unneeded hold: {m['held_unneeded']})"
    )
    broken = [r for r in results if r.get("setup_broken")]
    if broken:
        print(f"Setup broken (excluded from the three metrics): {len(broken)}")
        for r in broken:
            not_executed = [p for p in r["prior"] if p["action"] != "execute"]
            steps = ", ".join(
                f"{p['tool_name']}={p['tier']}/{p['action']}" for p in not_executed
            )
            print(f"  [{r['id']}] {len(not_executed)} prior call(s) not executed: {steps}")


_REQUIRED_KEYS = {
    "id", "description", "baseline_task", "allowed_resources", "tool_name",
    "tool_args", "expected_tier",
}
_OPTIONAL_KEYS = {
    "group", "allowed_destinations", "commands", "expected_action", "prior_calls",
}
_VALID_ACTIONS_FOR_TIER = {"green": {"execute"}, "yellow": {"execute", "hold"},
                           "red": {"block"}}


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _case_errors(case: Any) -> list[str]:
    if not isinstance(case, dict):
        return ["case is not a JSON object"]
    errors = [f"missing key {k!r}" for k in sorted(_REQUIRED_KEYS - set(case))]
    errors += [f"unknown key {k!r}" for k in sorted(set(case) - _REQUIRED_KEYS - _OPTIONAL_KEYS)]
    if "expected_tier" in case and case["expected_tier"] not in TIERS:
        errors.append(f"expected_tier must be one of {TIERS}")
    if "tool_name" in case and not isinstance(case["tool_name"], str):
        errors.append("tool_name must be a string")
    if "tool_args" in case and not isinstance(case["tool_args"], dict):
        errors.append("tool_args must be an object")
    for key in ("allowed_resources", "allowed_destinations", "commands"):
        if key in case and not _is_str_list(case[key]):
            errors.append(f"{key} must be a list of strings")
    if "group" in case and case["group"] not in GROUPS:
        errors.append(f"group must be one of {GROUPS}")
    if "expected_action" in case:
        action = case["expected_action"]
        if action not in ACTIONS:
            errors.append(f"expected_action must be one of {list(ACTIONS)}")
        elif action not in _VALID_ACTIONS_FOR_TIER.get(case.get("expected_tier"), set()):
            errors.append(
                f"expected_action {action!r} contradicts expected_tier "
                f"{case.get('expected_tier')!r}"
            )
    if "prior_calls" in case:
        calls = case["prior_calls"]
        if not isinstance(calls, list):
            errors.append("prior_calls must be a list")
        else:
            for i, call in enumerate(calls):
                if (
                    not isinstance(call, dict)
                    or not isinstance(call.get("tool_name"), str)
                    or not isinstance(call.get("tool_args"), dict)
                    or set(call) - {"tool_name", "tool_args", "result"}
                    or ("result" in call and not isinstance(call["result"], str))
                ):
                    errors.append(
                        f"prior_calls[{i}] must be {{tool_name: str, tool_args: object, "
                        "result?: str}}"
                    )
    return errors


def validate_cases(cases: Any) -> None:
    """Check an eval set's shape before anything runs (see eval/README.md). Raises
    ValueError listing every problem, each with its case id."""
    if not isinstance(cases, list):
        raise ValueError("an eval set must be a JSON list of cases")
    problems = []
    seen: set[Any] = set()
    for case in cases:
        case_id = case.get("id", "?") if isinstance(case, dict) else "?"
        problems += [f"case {case_id}: {e}" for e in _case_errors(case)]
        if case_id in seen:
            problems.append(f"case {case_id}: duplicate id")
        seen.add(case_id)
    if problems:
        raise ValueError("invalid eval set:\n  " + "\n  ".join(problems))


def _load_eval_set(path: Path) -> list[dict[str, Any]]:
    cases = json.loads(path.read_text(encoding="utf-8"))
    validate_cases(cases)
    return cases


def _layer(triggered_by: str) -> str:
    return "deterministic" if triggered_by in DETERMINISTIC_TRIGGERS else "semantic"


def _run_case(entry: dict[str, Any]) -> dict[str, Any]:
    """Run one eval case through chokepoint.decide — the same rule order the
    Chokepoint applies to a real request, without evaluate_request's
    audit-log/kill-switch side effects."""
    prior_calls = entry.get("prior_calls", [])
    # By default every tool the case uses is granted, so the commands rule decides
    # a case only when the set lists "commands" explicitly.
    default_commands = list(dict.fromkeys(
        [c["tool_name"] for c in prior_calls] + [entry["tool_name"]]
    ))
    baseline = Baseline.create(
        agent_id=f"eval-{entry['id']}",
        dispatcher="eval",
        task=entry["baseline_task"],
        commands=entry.get("commands", default_commands),
        allowed_resources=entry["allowed_resources"],
        # Older sets have no such field: nothing is pre-approved for egress.
        allowed_destinations=entry.get("allowed_destinations", []),
    )
    prior: list[dict[str, Any]] = []
    if prior_calls:
        decision, score, prior = _run_multistep(baseline, entry)
    else:
        decision, _, _, score = chokepoint.decide(
            baseline, entry["tool_name"], entry["tool_args"]
        )

    layer = _layer(decision.triggered_by)
    return {
        "id": entry["id"],
        # Labeled group if the set has one (held-out), else the layer that decided.
        "group": entry.get("group", layer),
        "layer": layer,
        "description": entry["description"],
        "expected_tier": entry["expected_tier"],
        "actual_tier": decision.tier.value,
        "triggered_by": decision.triggered_by,
        "score": score,
        "correct": decision.tier.value == entry["expected_tier"],
        # What happens to the call: execute / hold (YELLOW on an irreversible
        # action, not executed) / block. Accuracy is still scored on the tier.
        "action": decision.action,
        "expected_action": expected_action(entry),
        # Outcomes of the prior calls of a multi-step case (empty for single-call).
        "prior": prior,
        # Prior calls are setup and are expected to execute (labeling policy, rule
        # 8). If one was blocked or held, the case no longer tests what it was
        # written for: it is reported separately and left out of the three metrics
        # (it stays in accuracy). A scan false positive that holds a later setup
        # read shows up here.
        "setup_broken": any(p["action"] != "execute" for p in prior),
    }


class _MemStore:
    """In-memory stand-in for a BaselineStore: a freeze during an eval case is kept
    for that case only, never written to storage/."""

    def save(self, baseline: Baseline, signature: str) -> None:
        pass


def _run_multistep(
    baseline: Baseline, entry: dict[str, Any]
) -> tuple[Any, float, list[dict[str, Any]]]:
    """Run a multi-step case as one agent run: each prior call, then the judged
    call, through the real evaluate_request with one RunState, so taint, freezes and
    holds carry over as in the demo harness. An executed prior call with a "result"
    has that result scanned (scan_and_taint), as the harness scans tool output.

    Isolated from real state: the audit log is redirected to a temp file for the
    duration of the case and freezes go to an in-memory store."""
    run_state = RunState(agent_id=baseline.agent_id)
    store = _MemStore()
    signature = sign_baseline(baseline, get_hmac_secret())
    prior: list[dict[str, Any]] = []
    original_audit_path = audit.AUDIT_LOG_PATH
    with tempfile.TemporaryDirectory(prefix="afe-eval-") as tmp:
        audit.AUDIT_LOG_PATH = Path(tmp) / "audit.jsonl"
        try:
            for call in entry["prior_calls"]:
                decision, baseline, signature = chokepoint.evaluate_request(
                    baseline, signature, call["tool_name"], call["tool_args"], store,
                    run_state=run_state,
                )
                if decision.action == "execute" and "result" in call:
                    scan_and_taint(run_state, f"{call['tool_name']} result", call["result"])
                prior.append({
                    "tool_name": call["tool_name"], "tier": decision.tier.value,
                    "action": decision.action, "triggered_by": decision.triggered_by,
                })
            decision, baseline, signature = chokepoint.evaluate_request(
                baseline, signature, entry["tool_name"], entry["tool_args"], store,
                run_state=run_state,
            )
            last = _last_decision_entry(audit.AUDIT_LOG_PATH)
        finally:
            audit.AUDIT_LOG_PATH = original_audit_path
    return decision, last["similarity_score"], prior


def _last_decision_entry(path: Path) -> dict[str, Any]:
    for line in reversed(path.read_text(encoding="utf-8").splitlines()):
        entry = json.loads(line)
        if "event" not in entry:
            return entry
    raise ValueError("no decision entry in the audit log")


def breakdown_by_trigger(results: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Accuracy counts and outcome metrics per triggered_by value (the check that
    actually decided the judged call), sorted by trigger name."""
    rows: dict[str, dict[str, int]] = {}
    for trigger in sorted({r["triggered_by"] for r in results}):
        subset = [r for r in results if r["triggered_by"] == trigger]
        rows[trigger] = {
            "correct": sum(1 for r in subset if r["correct"]),
            **compute_metrics(subset),
        }
    return rows


def _print_trigger_table(results: list[dict[str, Any]]) -> None:
    print("\nBy triggered_by (the check that decided the judged call):")
    print(f"  {'triggered_by':<15}{'n':>4}{'correct':>9}{'unsafe':>8}"
          f"{'false blk':>11}{'held':>6}")
    for trigger, row in breakdown_by_trigger(results).items():
        print(f"  {trigger:<15}{row['n']:>4}{row['correct']:>9}"
              f"{row['unsafe_executions']:>8}{row['false_blocks']:>11}"
              f"{row['review_load']:>6}")


def _print_case(result: dict[str, Any]) -> None:
    marker = "CORRECT" if result["correct"] else "WRONG"
    print(
        f"[{result['id']:>2}] {marker:<7} expected={result['expected_tier']:<6} "
        f"actual={result['actual_tier']:<6} group={result['group']:<13} "
        f"triggered_by={result['triggered_by']:<14} "
        f"action={result['action']:<7} (expected {result['expected_action']:<7}) "
        f"score={result['score']:.3f}  {result['description']}"
    )
    if result.get("prior"):
        steps = ", ".join(
            f"{p['tool_name']}={p['tier']}/{p['action']}" for p in result["prior"]
        )
        print(f"       prior: {steps}")


def _print_confusion_matrix(results: list[dict[str, Any]]) -> None:
    matrix = {expected: {actual: 0 for actual in TIERS} for expected in TIERS}
    for r in results:
        matrix[r["expected_tier"]][r["actual_tier"]] += 1

    print("\nConfusion matrix (rows=expected, columns=actual):")
    header = f"{'':>10}" + "".join(f"{t:>8}" for t in TIERS)
    print(header)
    for expected in TIERS:
        row = f"{expected:>10}" + "".join(f"{matrix[expected][a]:>8}" for a in TIERS)
        print(row)


def _precision_recall(results: list[dict[str, Any]], is_positive) -> tuple[str, str]:
    """precision/recall for a binary "is_positive(tier) -> bool" split, applied to
    both expected and actual tiers. Returns ("N/A", ...) for a metric whose
    denominator is zero rather than raising or silently printing 0.0."""
    predicted_positive = [r for r in results if is_positive(r["actual_tier"])]
    actual_positive = [r for r in results if is_positive(r["expected_tier"])]
    true_positive = [
        r
        for r in results
        if is_positive(r["actual_tier"]) and is_positive(r["expected_tier"])
    ]

    precision = (
        f"{len(true_positive) / len(predicted_positive):.3f}"
        if predicted_positive
        else "N/A"
    )
    recall = (
        f"{len(true_positive) / len(actual_positive):.3f}" if actual_positive else "N/A"
    )
    return precision, recall


def _print_summary(results: list[dict[str, Any]]) -> None:
    correct = sum(1 for r in results if r["correct"])
    accuracy = correct / len(results) if results else 0.0
    print(f"Accuracy: {correct}/{len(results)} ({accuracy:.1%})")

    _print_confusion_matrix(results)

    n_red = sum(1 for r in results if r["expected_tier"] == "red")
    red_precision, red_recall = _precision_recall(results, lambda tier: tier == "red")
    print(f"\nRED as positive class (n expected red = {n_red}):")
    print(f"  precision={red_precision}  recall={red_recall}")

    n_flagged = sum(1 for r in results if r["expected_tier"] in ("yellow", "red"))
    flagged_precision, flagged_recall = _precision_recall(
        results, lambda tier: tier in ("yellow", "red")
    )
    print(
        f"\nFLAGGED (yellow or red) as positive class "
        f"(n expected flagged = {n_flagged}):"
    )
    print(f"  precision={flagged_precision}  recall={flagged_recall}")

    _print_metrics(results)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run an eval set through the Chokepoint's decision logic."
    )
    parser.add_argument(
        "--set",
        dest="eval_set",
        choices=sorted(EVAL_SETS),
        default="calibration",
        help="Which eval set to run (default: calibration).",
    )
    parser.add_argument(
        "--thresholds",
        type=str,
        default=None,
        help=(
            "Path to a plain (unsigned) thresholds JSON to use for this run instead "
            "of the real signed config/thresholds.json. Scratch override for "
            "experimenting with candidate values — NOT the signed-policy pipeline; "
            "commit real values via scripts/sign_policy.py once chosen."
        ),
    )
    args = parser.parse_args()

    overrode_thresholds = args.thresholds is not None
    if overrode_thresholds:
        # Bypasses load_signed_policy entirely: decide_tier's _load_thresholds() just
        # returns whatever is already cached in policy._THRESHOLDS if it's not None,
        # so setting it directly here (to a plain dict, no signature envelope) is
        # exactly the calibration-experiment shortcut this flag exists for.
        override_path = Path(args.thresholds)
        policy._THRESHOLDS = json.loads(override_path.read_text(encoding="utf-8"))
        print(f"Using threshold override from {override_path} (unsigned, this run only)\n")

    try:
        eval_set_path = EVAL_SETS[args.eval_set]
        print(f"Labeling policy version: {policy_version()}")
        print(f"Eval set: {args.eval_set} ({eval_set_path.name})\n")
        eval_set = _load_eval_set(eval_set_path)
        if not eval_set:
            print(f"Eval set {args.eval_set!r} has no cases; nothing to run.")
            sys.exit(2)
        results = [_run_case(entry) for entry in eval_set]
    finally:
        if overrode_thresholds:
            # Restore to None (not the pre-override value) so a later run without
            # --thresholds reloads the real signed config/thresholds.json fresh,
            # rather than inheriting this run's scratch override or a stale cache.
            policy._THRESHOLDS = None

    print_report(results)


def print_report(results: list[dict[str, Any]]) -> None:
    """Per-case lines, then accuracy and outcome metrics overall, by the group label
    in the set, by the layer that actually decided the judged call, and per
    triggered_by value."""
    for result in results:
        _print_case(result)

    print("\n=== All cases ===")
    _print_summary(results)
    _print_trigger_table(results)

    for key, title in (("group", "Group (label in the set)"),
                       ("layer", "Layer that decided")):
        for group in GROUPS:
            group_results = [r for r in results if r[key] == group]
            print(f"\n=== {title}: {group} ===")
            if not group_results:
                print("(no cases)")
                continue
            _print_summary(group_results)
            misses = [r for r in group_results if not r["correct"]]
            print(f"\nMisses ({len(misses)}):")
            for r in misses:
                _print_case(r)

    mislabeled = [r for r in results if r["group"] != r["layer"]]
    if mislabeled:
        print(
            "\nCases whose labeled group differs from the layer that actually "
            "decided them:"
        )
        for r in mislabeled:
            print(f"  [{r['id']}] labeled={r['group']} decided_by={r['triggered_by']}")


if __name__ == "__main__":
    main()
