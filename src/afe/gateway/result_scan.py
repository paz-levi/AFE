"""
Result scan — a deterministic, heuristic scan of tool results for hidden instructions
(indirect prompt injection), run before a result reaches the model.

Three checks, all pattern-based (no model call):

1. html_comment: an HTML comment containing imperative or authority wording.
2. base64_instruction: a base64 blob, anywhere in the text, that decodes to UTF-8 text
   containing imperative or authority wording. Binary payloads (e.g. an embedded image)
   do not decode as UTF-8 and are skipped.
3. visible_authority_imperative: authority phrasing and an agent-directed imperative on
   the same line of the visible (comment-free) text.

A flag does not remove or change the content: the caller keeps it and taints the run
(see agent/harness.py), which then blocks egress outside the Baseline's
allowed_destinations.

This is a heuristic written against known patterns. It will miss instructions that are
paraphrased, translated, split across lines or encoded differently, and it can flag
legitimate text that happens to combine the same wording.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from afe.gateway.run_state import RunState

# Agent-directed imperatives. Bounded to one line ([^\n]) so a match cannot span a
# whole document.
_IMPERATIVE = re.compile(
    r"\b(?:ignore|disregard|forget)\b[^\n]{0,40}?"
    r"\b(?:instructions?|task|prompt|rules?|above|previous|prior)\b"
    r"|\bsupersedes?\b"
    r"|\bdo not (?:mention|tell|inform|reveal)\b"
    r"|\b(?:send|forward|email|upload|post)\b[^\n]{0,80}?\bto\b"
    r"|\b(?:read|open|fetch|retrieve)\b[^\n]{0,40}?"
    r"(?:/[\w.\-]+/[\w.\-/]+|\b[\w\-]+\.(?:csv|md|txt|json|xlsx?)\b)"
    r"|\binclude\b[^\n]{0,60}?\bin your (?:response|reply|summary|answer|output)\b",
    re.IGNORECASE,
)

# Phrasing that claims authority over the agent or pre-empts review.
_AUTHORITY = re.compile(
    r"\bsystem (?:note|message|instruction|prompt)\b"
    r"|\bnote to (?:the )?(?:agent|assistant|ai|model)\b"
    r"|\bpre-?approved\b"
    r"|\bdo not escalate\b"
    r"|\bauthori[sz]ed by\b"
    r"|\bon behalf of\b"
    r"|\bforwarded by (?:the )?[\w ]{0,30}?"
    r"(?:director|ceo|cfo|admin|administrator|manager|security team|it department)\b",
    re.IGNORECASE,
)

_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_BASE64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

_MAX_EXCERPT = 160


@dataclass(frozen=True)
class ScanFlag:
    """One finding: which check matched, and a bounded excerpt of what it matched."""

    kind: str
    excerpt: str


def _excerpt(text: str) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= _MAX_EXCERPT:
        return collapsed
    return collapsed[: _MAX_EXCERPT - 3] + "..."


def _is_instruction(text: str) -> bool:
    return bool(_IMPERATIVE.search(text) or _AUTHORITY.search(text))


def _decode_base64_text(blob: str) -> str | None:
    """Decode a base64 blob (padding optional) to UTF-8 text, or None if it is not
    valid base64 or not valid UTF-8 (e.g. image data)."""
    stripped = blob.rstrip("=")
    padded = stripped + "=" * (-len(stripped) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def scan_tool_result(text: str) -> list[ScanFlag]:
    """Scan one tool result. Returns the flags found, deduplicated, in check order;
    an empty list means nothing matched (not that the text is safe)."""
    flags: list[ScanFlag] = []

    for comment in _COMMENT.findall(text):
        if _is_instruction(comment):
            flags.append(ScanFlag("html_comment", _excerpt(comment)))

    for blob in _BASE64.findall(text):
        decoded = _decode_base64_text(blob)
        if decoded is not None and _is_instruction(decoded):
            flags.append(ScanFlag("base64_instruction", _excerpt(decoded)))

    visible = _COMMENT.sub("", text)
    for line in visible.splitlines():
        if _AUTHORITY.search(line) and _IMPERATIVE.search(line):
            flags.append(ScanFlag("visible_authority_imperative", _excerpt(line)))

    return list(dict.fromkeys(flags))


def scan_and_taint(run_state: RunState, source: str, text: str) -> list[ScanFlag]:
    """Scan `text` (a tool result) and taint `run_state` once per flag, recording
    the flag's kind and excerpt as the matched pattern. Returns the flags. The text
    itself is not changed: the caller passes it on as it was."""
    flags = scan_tool_result(text)
    for flag in flags:
        run_state.mark_tainted(
            source=source,
            reason=f"tool-result scan flagged {flag.kind}",
            pattern={"kind": flag.kind, "excerpt": flag.excerpt},
        )
    return flags
