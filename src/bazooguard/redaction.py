"""Secret redaction. Nothing secret-shaped may reach a report or terminal."""

from __future__ import annotations

import hashlib
import re

BOT_TOKEN_RE = re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b")
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z])(password|passwd|secret|token|api[_-]?key|private[_-]?key)"
    r"([A-Za-z0-9_-]*\s*[:=]\s*)(['\"]?)([^\s'\"]{6,})\3"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{10,}")
LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{40,}\b")


def fingerprint(secret: str) -> str:
    """Short, non-reversible fingerprint so owners can recognise a leaked secret."""
    digest = hashlib.sha256(secret.encode("utf-8", "ignore")).hexdigest()
    return f"sha256:{digest[:10]}"


def redact(text: str, limit: int = 160) -> str:
    """Redact secret-shaped substrings and truncate for evidence display."""
    text = GENERIC_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}<redacted {fingerprint(m.group(4))}>", text
    )
    text = BOT_TOKEN_RE.sub(lambda m: f"<bot-token {fingerprint(m.group(0))}>", text)
    text = BEARER_RE.sub("Bearer <redacted>", text)
    text = LONG_HEX_RE.sub(lambda m: f"<hex {fingerprint(m.group(0))}>", text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text
