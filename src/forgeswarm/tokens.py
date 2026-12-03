"""Deterministic tokenizer and payload digests for v0.2 budgets.

Tokens are the matches of a whitespace-and-punctuation split: each Unicode
word is one token, and each non-word, non-whitespace character is its own
token. Payload dedup keys are sha256 of ``f"{entry_type}||{content}"`` over
UTF-8 bytes. This matches the frozen v0.2 tokenizer without importing it.
"""

from __future__ import annotations

import hashlib
import re

_TOKEN = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def tokenize(text: str) -> list[str]:
    if not isinstance(text, str):
        raise TypeError("tokenize() requires str")
    return _TOKEN.findall(text)


def count_tokens(text: str) -> int:
    return len(tokenize(text))


def payload_key(entry_type: str, content: str) -> str:
    """Lowercase hex sha256 of ``entry_type || content`` (UTF-8)."""
    if not isinstance(entry_type, str) or not isinstance(content, str):
        raise TypeError("payload_key() requires str")
    raw = f"{entry_type}||{content}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
