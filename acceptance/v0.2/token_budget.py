"""Frozen v0.2 tokenizer.

Tokens are the matches of a whitespace-and-punctuation split: each Unicode
word is one token, and each non-word, non-whitespace character is its own
token. There is no external model and no tiktoken dependency. Acceptance
budget assertions call `count_tokens` and nothing else.

Payload dedup keys are `sha256(type || content)` over the UTF-8 bytes of
`f"{entry_type}||{content}"` (the separator is two vertical bars). Context
posts use type `context`. Decisions use type `decision`.
"""

from __future__ import annotations

import hashlib
import re

_TOKEN = re.compile(r"\w+|[^\w\s]", re.UNICODE)

# Frozen digest of payload_key("context", "same text"). Do not recompute this
# from a different separator or encoding.
FROZEN_CONTEXT_DIGEST = "8e550636677107ec22b54e45c1be5dbb584226308559ba06e64635b7cc709fe3"


def tokenize(text: str) -> list[str]:
    if not isinstance(text, str):
        raise TypeError("tokenize() requires str")
    return _TOKEN.findall(text)


def count_tokens(text: str) -> int:
    return len(tokenize(text))


def payload_key(entry_type: str, content: str) -> str:
    """Lowercase hex sha256 of `entry_type || content` (UTF-8)."""
    if not isinstance(entry_type, str) or not isinstance(content, str):
        raise TypeError("payload_key() requires str")
    raw = f"{entry_type}||{content}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
