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
CANDIDATE_RE = re.compile(r"""['"`](?P<value>[A-Za-z0-9+/=_\-]{20,})['"`]""")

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


# Subresource Integrity values (package-lock.json, yarn.lock, <script integrity>)
SRI_RE = re.compile(r"sha(?:1|256|384|512)-", re.IGNORECASE)
# Lengths of MD5, SHA-1, SHA-256 and SHA-512 hex digests.
DIGEST_HEX_LENGTHS = {32, 40, 64, 128}
# Words that say a hex value is a public hash, not a credential.
HASH_CONTEXT_RE = re.compile(
    r"sha\d*|md5|hash|digest|checksum|commit|revision|\brev\b|etag|integrity|fingerprint|\boid\b",
    re.IGNORECASE)
# ...unless the line also names it as a secret.
SECRET_CONTEXT_RE = re.compile(r"secret|passw|token|api[_-]?key|private|credential|auth", re.IGNORECASE)


def _is_public_hash(value: str, line: str, start: int) -> bool:
    """Commit ids, file checksums and SRI hashes are random-looking but public."""
    if SRI_RE.match(value):
        return True
    if len(value) in DIGEST_HEX_LENGTHS and set(value) <= HEX_CHARS:
        before = line[:start]
        return bool(HASH_CONTEXT_RE.search(before)) and not SECRET_CONTEXT_RE.search(before)
    return False


def find_high_entropy_strings(line: str) -> list[tuple[str, int, float]]:
    """Return ``(value, column, entropy)`` for suspicious literals in ``line``."""
    results: list[tuple[str, int, float]] = []
    for match in CANDIDATE_RE.finditer(line):
        value = match.group("value")
        if _looks_like_identifier(value) or _is_public_hash(value, line, match.start("value")):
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
