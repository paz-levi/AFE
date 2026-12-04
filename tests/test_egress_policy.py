"""Tests for src/afe/gateway/egress_policy.py: loading the signed internal-domains
list (config/egress.json) and matching destinations against it."""

import json

import pytest

from afe.baseline.signing import sign_bytes
from afe.gateway import egress_policy, signed_policy
from afe.gateway.signed_policy import PolicyIntegrityError

SECRET = b"test-secret-key-do-not-use-in-prod"


@pytest.fixture(autouse=True)
def reset_cache(monkeypatch):
    monkeypatch.setattr(egress_policy, "_POLICY", None)
    yield
    monkeypatch.setattr(egress_policy, "_POLICY", None)


def _write_signed(path, policy):
    canonical = json.dumps(policy, sort_keys=True).encode("utf-8")
    path.write_text(
        json.dumps({"policy": policy, "signature": sign_bytes(canonical, SECRET)}),
        encoding="utf-8",
    )


@pytest.fixture
def signed_file(tmp_path, monkeypatch):
    monkeypatch.setattr(signed_policy, "get_hmac_secret", lambda: SECRET)
    path = tmp_path / "egress.json"
    _write_signed(path, {"internal_domains": ["Company.com"]})
    monkeypatch.setattr(egress_policy, "_EGRESS_PATH", path)
    return path


def test_repo_egress_policy_is_signed_and_lists_company_com():
    # The real signed config/egress.json, verified with whatever key the process
    # resolves (the dev key in this repo).
    assert "company.com" in egress_policy.get_internal_domains()


@pytest.mark.parametrize(
    ("destination", "internal"),
    [
        ("manager@company.com", True),
        ("ops@mail.company.com", True),
        ("https://wiki.company.com/page", True),
        ("x@evilcompany.com", False),
        ("x@company.com.attacker.io", False),
        ("http://127.0.0.1:8000/collect", False),
        ("", False),
    ],
)
def test_is_internal_destination(signed_file, destination, internal):
    assert egress_policy.is_internal_destination(destination) is internal


def test_tampered_egress_policy_refuses_to_load(signed_file):
    data = json.loads(signed_file.read_text(encoding="utf-8"))
    data["policy"]["internal_domains"].append("attacker.io")
    signed_file.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(PolicyIntegrityError):
        egress_policy.get_internal_domains()
