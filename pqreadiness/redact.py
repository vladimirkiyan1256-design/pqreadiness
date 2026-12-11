"""Mask secret-looking literals before evidence reaches a report, CBOM or a model call."""

from __future__ import annotations

import re

# A line only gets masked when it talks about a secret at all: this keeps ordinary
# code long identifiers (``cryptography.hazmat.primitives``) untouched.
HINT = re.compile(
    r"(?i)(?:secret|passw|passphrase|token|api[_-]?key|private[_-]?key|privkey|"
    r"seed|mnemonic|credential|bearer)"
)

_CANDIDATE = re.compile(r"[A-Za-z0-9_+=.-]{20,}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_DIGITS = re.compile(r"[0-9]+")


def _looks_like_secret(token: str) -> bool:
    if _HEX.fullmatch(token):
        return len(token) >= 32 and any(char.isdigit() for char in token)
    if _DIGITS.fullmatch(token):
        return False
    upper = any(char.isupper() for char in token)
    lower = any(char.islower() for char in token)
    digit = any(char.isdigit() for char in token)
    if upper and lower and digit:
        return True
    return upper and lower and ("+" in token or "=" in token)


def _mask(token: str) -> str:
    return f"{token[:4]}\u2026<masked {len(token)} chars>"


def _mask_line(line: str) -> str:
    if not HINT.search(line):
        return line
    return _CANDIDATE.sub(lambda m: _mask(m.group(0)) if _looks_like_secret(m.group(0))
                          else m.group(0), line)


def mask_secrets(text: str) -> str:
    """Replace key-shaped tokens on lines that mention a secret; keep the first 4 chars."""
    if not text:
        return text
    return "".join(_mask_line(line) for line in text.splitlines(keepends=True))
