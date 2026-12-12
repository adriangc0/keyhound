"""Shannon-entropy based detection of random-looking strings.

Real credentials are generated randomly, so they have far higher entropy than
ordinary identifiers or prose. This catches secrets for which no specific
regex exists (custom API keys, random passwords, etc.).
"""

from __future__ import annotations

import math
import re
from collections import Counter

BASE64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
HEX_CHARS = set("0123456789abcdefABCDEF")

# Quoted string literals of 20+ characters without whitespace.
_CANDIDATE_RE = re.compile(r"""['"`](?P<value>[A-Za-z0-9+/=_\-]{20,})['"`]""")

# Thresholds (bits per character) tuned to keep false positives low.
BASE64_THRESHOLD = 4.5
HEX_THRESHOLD = 3.0


def shannon_entropy(data: str) -> float:
    """Shannon entropy of ``data`` in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_sequential_run(value: str, length: int = 6) -> bool:
    """Alphabets and charsets ("ABCDEF...", "0123...") are not secrets."""
    run = 1
    for a, b in zip(value, value[1:]):
        run = run + 1 if ord(b) - ord(a) == 1 else 1
        if run >= length:
            return True
    return False


def _looks_like_identifier(value: str) -> bool:
    if _has_sequential_run(value):
        return True
    # snake_case / kebab-case words, paths, or all-lowercase words are rarely secrets
    if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)+", value):
        return True
    if re.fullmatch(r"[A-Z_]+", value):
        return True
    # A secret almost always mixes character classes
    classes = sum(
        bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]")
    )
    return classes < 2


def find_high_entropy_strings(line: str) -> list[tuple[str, int, float]]:
    """Return ``(value, column, entropy)`` for suspicious literals in ``line``."""
    results: list[tuple[str, int, float]] = []
    for match in _CANDIDATE_RE.finditer(line):
        value = match.group("value")
        if _looks_like_identifier(value):
            continue
        entropy = shannon_entropy(value)
        is_hex = set(value) <= HEX_CHARS
        threshold = HEX_THRESHOLD if is_hex else BASE64_THRESHOLD
        if is_hex and len(value) < 32:
            # short hex strings are usually colours, hashes of nothing, ids...
            continue
        if entropy >= threshold:
            results.append((value, match.start("value") + 1, entropy))
    return results
