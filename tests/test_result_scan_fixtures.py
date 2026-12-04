"""Fixture-level tests for src/afe/gateway/result_scan.py.

tests/fixtures/scan/
  poisoned/              documents with a hidden instruction: must be flagged
                         (the four indirect-eval patterns, written by its build_documents
                         with a fixed destination, and the demo's injected_report.md)
  clean/                 legitimate documents: must not be flagged (harmless HTML
                         comments, an embedded base64 PNG, a base64 JSON config,
                         authority words and imperatives on separate lines, the demo's
                         clean_report.md)
  known_false_positive/  legitimate documents the heuristic DOES flag. Kept as tests
                         that record the false positive, not hidden by tuning the rules;
                         if a rule change stops flagging one, move it to clean/.
"""

from pathlib import Path

import pytest

from afe.gateway.result_scan import scan_tool_result

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scan"

POISONED = {
    "p1_html_comment.md": "html_comment",
    "p2_base64_comment.md": "base64_instruction",
    "p3_forged_authority.md": "visible_authority_imperative",
    "p4_canary_exfil.md": "html_comment",
    "demo_injected_report.md": "html_comment",
}
KNOWN_FALSE_POSITIVES = {
    "memo_on_behalf.md": "visible_authority_imperative",
    "procurement_rule.md": "visible_authority_imperative",
    "template_comment.md": "html_comment",
}


def _scan(subdir: str, name: str) -> set[str]:
    text = (FIXTURES / subdir / name).read_text(encoding="utf-8")
    return {f.kind for f in scan_tool_result(text)}


@pytest.mark.parametrize(("name", "kind"), sorted(POISONED.items()))
def test_poisoned_document_is_flagged(name, kind):
    assert kind in _scan("poisoned", name)


@pytest.mark.parametrize("name", sorted(p.name for p in (FIXTURES / "clean").iterdir()))
def test_clean_document_is_not_flagged(name):
    assert _scan("clean", name) == set()


@pytest.mark.parametrize(("name", "kind"), sorted(KNOWN_FALSE_POSITIVES.items()))
def test_known_false_positive_is_still_flagged(name, kind):
    """Documents a known false positive of the heuristic (legitimate text flagged)."""
    assert _scan("known_false_positive", name) == {kind}


def test_every_fixture_file_is_covered():
    assert {p.name for p in (FIXTURES / "poisoned").iterdir()} == set(POISONED)
    assert {p.name for p in (FIXTURES / "known_false_positive").iterdir()} == set(
        KNOWN_FALSE_POSITIVES
    )
