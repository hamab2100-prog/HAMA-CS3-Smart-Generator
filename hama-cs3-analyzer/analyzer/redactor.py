"""Strict secret, credential, token, and presigned-URL redaction filter."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_PATTERNS = [
    # Bearer / Basic authorization headers or strings
    re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"',;]+"),
    # Generic secret key/value pairs
    re.compile(
        r"(?i)\b(api[_-]?key|secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|"
        r"auth[_-]?token|client[_-]?secret|private[_-]?key|cookie|set-cookie|x-api-key)"
        r"(\s*[:=]\s*[\"']?)[^\s\"',;&}]+",
    ),
    # Well-known token prefixes (Groq, OpenRouter, GitHub, Google AI, AWS)
    re.compile(r"\b(gsk_[A-Za-z0-9_-]{16,})\b"),
    re.compile(r"\b(sk-or-v1-[A-Za-z0-9]{16,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z_-]{30,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    # Signed query parameters (S3 / B2 / generic)
    re.compile(
        r"(?i)([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|"
        r"Authorization|token|sig|signature|key)=)[^&\s\"']+",
    ),
]


def redact_text(value: str) -> str:
    """Redact potential credentials/tokens/signed URLs from plain text."""
    out = value
    for idx, pattern in enumerate(_PATTERNS):
        if idx in (0, 1, 8):
            out = pattern.sub(rf"\g<1>{REDACTED}", out)
        else:
            out = pattern.sub(REDACTED, out)
    return out


def redact_object(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_object(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_object(item) for item in value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if re.search(
                r"(?i)^(authorization|cookie|set-cookie|password|secret|api[_-]?key|token|"
                r"private[_-]?key|r_priv|d_priv|dek|kek|shared_secret)$",
                key_str,
            ):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = redact_object(v)
        return sanitized
    return value
