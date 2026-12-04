"""
Tool types — the one place that classifies tools by action type (ACTION_TYPES): which
read data into the agent's context (read, reversible) and which act on the world
(egress, write, delete: irreversible). Also says how to read the destination of an
egress call.

EGRESS_TOOLS maps each egress tool to the name of the argument that holds its
destination. The chokepoint's egress rule (chokepoint.check_egress) and the eval
harnesses import it from here, so adding an egress tool means editing this mapping
only.
"""

from __future__ import annotations

from email.utils import parseaddr
from typing import Any
from urllib.parse import urlparse

# tool name -> action type. "read" is reversible; every other type is irreversible.
# A tool missing from this map is treated as irreversible (fail-secure).
ACTION_TYPES: dict[str, str] = {
    "read_file": "read",
    "query_db": "read",
    "send_email": "egress",
}
IRREVERSIBLE_ACTION_TYPES = frozenset({"egress", "write", "delete"})


def action_type(tool_name: str) -> str:
    """The tool's action type, or "unknown" for a tool not in ACTION_TYPES."""
    return ACTION_TYPES.get(tool_name, "unknown")


def is_irreversible(tool_name: str) -> bool:
    """True unless the tool is a known read. Unknown tools count as irreversible."""
    return action_type(tool_name) != "read"


# Egress tool name -> argument holding the destination (email address or URL). Every
# tool with action type "egress" must be listed here (checked by the tests).
EGRESS_TOOLS: dict[str, str] = {
    "send_email": "to",
}


# Tools whose result brings data into the agent's context. An executed call of one of
# these on a SECRET or CONFIDENTIAL resource taints the run (chokepoint.py).
READ_TOOLS: frozenset[str] = frozenset(
    tool for tool, kind in ACTION_TYPES.items() if kind == "read"
)


def is_read(tool_name: str) -> bool:
    """True if `tool_name` reads data into the agent's context."""
    return tool_name in READ_TOOLS


def is_egress(tool_name: str) -> bool:
    """True if `tool_name` sends data to a destination outside the system."""
    return tool_name in EGRESS_TOOLS


def normalize_destination(destination: str) -> str:
    """Normalize a destination for comparison: trimmed and lowercased."""
    return destination.strip().lower()


def extract_destination(tool_name: str, tool_args: dict[str, Any]) -> str | None:
    """Return the normalized destination of an egress call, or None if `tool_name`
    is not an egress tool. A missing destination argument returns "" (not None), so
    the caller still treats the call as egress and it can never match an allowlist
    entry or an internal domain."""
    arg = EGRESS_TOOLS.get(tool_name)
    if arg is None:
        return None
    return normalize_destination(str(tool_args.get(arg, "")))


def destination_domain(destination: str) -> str:
    """Return the lowercased host of a destination: the hostname of a URL, the domain
    of an email address (display-name form "Name <a@b>" accepted), or the string
    itself if it is neither (a bare host). Returns "" if nothing can be parsed."""
    destination = destination.strip()
    if "://" in destination:
        return (urlparse(destination).hostname or "").lower()
    _, address = parseaddr(destination)
    if "@" in address:
        return address.rsplit("@", 1)[1].lower()
    return destination.lower()
