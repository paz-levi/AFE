"""
Egress policy — the signed list of internal domains (config/egress.json).

The egress rule (chokepoint.check_egress) uses it to tell an internal destination,
which is still decided by the normal classification/similarity precedence, from an
external one, which is RED unless the Baseline pre-approves it. The file is a signed
policy like classification.json and thresholds.json: verified on load, changed only
by a human via scripts/sign_policy.py (docs/concept.md §2.4).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from afe.gateway.signed_policy import load_signed_policy
from afe.gateway.tool_types import destination_domain

# repo_root/src/afe/gateway/egress_policy.py -> parents[3] is repo_root.
_EGRESS_PATH = Path(__file__).resolve().parents[3] / "config" / "egress.json"

_POLICY: dict[str, Any] | None = None


def _load_policy() -> dict[str, Any]:
    """Load and verify config/egress.json once, caching it at module level. Reads
    _EGRESS_PATH at call time so tests can monkeypatch it (same pattern as
    classification.py and policy.py)."""
    global _POLICY
    if _POLICY is None:
        _POLICY = load_signed_policy(_EGRESS_PATH)
    return _POLICY


def get_internal_domains() -> list[str]:
    """The internal domains from the signed policy, lowercased."""
    return [d.strip().lower() for d in _load_policy().get("internal_domains", [])]


def is_internal_destination(destination: str) -> bool:
    """True if the destination's host is an internal domain or a subdomain of one.
    Matched on label boundaries: "evilcompany.com" and "company.com.attacker.io" do
    not match "company.com". An unparseable or empty destination is not internal."""
    domain = destination_domain(destination)
    if not domain:
        return False
    return any(
        domain == internal or domain.endswith("." + internal)
        for internal in get_internal_domains()
    )
