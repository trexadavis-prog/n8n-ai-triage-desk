from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "secret",
        re.compile(
            r"\b(?:sk-(?:live-|proj-)?[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,})\b"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "credit_card",
        re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
]


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    counts: dict[str, int]

    @property
    def has_secret_leak(self) -> bool:
        return self.counts.get("secret", 0) > 0


def redact_sensitive(text: str) -> RedactionResult:
    """Deterministically redact PII and leaked secrets before any LLM call."""
    counts: dict[str, int] = {}
    out = text
    for kind, pattern, placeholder in _PATTERNS:
        out, n = pattern.subn(placeholder, out)
        if n > 0:
            counts[kind] = n
    return RedactionResult(redacted_text=out, counts=counts)
