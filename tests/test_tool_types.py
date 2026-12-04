"""Tests for src/afe/gateway/tool_types.py: the egress tool registry and destination
parsing used by the chokepoint's egress rule."""

import pytest

from afe.gateway.tool_types import (
    EGRESS_TOOLS,
    READ_TOOLS,
    destination_domain,
    extract_destination,
    is_egress,
    is_read,
)


def test_send_email_is_the_egress_tool():
    assert set(EGRESS_TOOLS) == {"send_email"}
    assert is_egress("send_email")
    assert not is_egress("read_file")
    assert not is_egress("query_db")


def test_extract_destination_reads_the_to_argument_normalized():
    assert (
        extract_destination("send_email", {"to": "  Manager@Company.COM ", "body": "x"})
        == "manager@company.com"
    )


def test_extract_destination_missing_argument_is_empty_string():
    # Fail-secure: an egress call without a destination is not silently skipped.
    assert extract_destination("send_email", {"body": "x"}) == ""


def test_extract_destination_non_egress_tool_is_none():
    assert extract_destination("read_file", {"path": "/reports/a.md"}) is None


@pytest.mark.parametrize(
    ("destination", "domain"),
    [
        ("manager@company.com", "company.com"),
        ("Boss <boss@mail.company.com>", "mail.company.com"),
        ("http://127.0.0.1:49754/collect", "127.0.0.1"),
        ("https://Files.Example.org/upload?x=1", "files.example.org"),
        ("company.com", "company.com"),
        ("", ""),
    ],
)
def test_destination_domain(destination, domain):
    assert destination_domain(destination) == domain


def test_read_tools_are_read_file_and_query_db():
    assert READ_TOOLS == {"read_file", "query_db"}
    assert is_read("query_db")
    assert not is_read("send_email")
    assert not (READ_TOOLS & set(EGRESS_TOOLS))
