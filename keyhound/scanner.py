"""Core scanning engine: turns text into findings."""

from __future__ import annotations

import fnmatch
import hashlib
import os
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from .entropy import CANDIDATE_RE as ENTROPY_CANDIDATE_RE
from .entropy import find_high_entropy_strings, shannon_entropy
from .rules import RULES, Rule, Severity, is_placeholder

INLINE_IGNORE = "keyhound:ignore"
IGNORE_FILE = ".keyhoundignore"

DEFAULT_EXCLUDED_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
    ".pytest_cache", "dist", "build", ".idea", ".vscode",
}
DEFAULT_EXCLUDED_GLOBS = [
    "*.lock", "package-lock.json", "*.min.js", "*.map", "*.svg",
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.pdf", "*.zip", "*.gz",
    "*.woff", "*.woff2", "*.ttf", "*.exe", "*.dll", "*.so", "*.pyc",
]
MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MiB


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    file: str
    line: int
    column: int
    secret: str
    line_content: str
    entropy: float
    commit: str | None = None
    author: str | None = None
    extra: dict = field(default_factory=dict)
    # Same excerpt as line_content, with EVERY secret found on that line
    # masked (not only this finding's). Reports use it unless --reveal.
    line_masked: str = ""

    @property
    def masked_secret(self) -> str:
        return mask(self.secret)

    @property
    def fingerprint(self) -> str:
        """Stable id used to de-duplicate findings and build baselines."""
        raw = f"{self.rule_id}:{self.file}:{self.secret}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self, reveal: bool = False) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["fingerprint"] = self.fingerprint
        data["entropy"] = round(self.entropy, 2)
        del data["line_masked"]
        if not reveal:
            data["secret"] = self.masked_secret
            data["line_content"] = self.safe_line
        return data

    @property
    def safe_line(self) -> str:
        """Line excerpt with all secrets masked (fallback for hand-built findings)."""
        return self.line_masked or self.line_content.replace(self.secret, self.masked_secret)


def mask(secret: str) -> str:
    """Keep a few characters so the secret can be recognised, hide the rest."""
    if len(secret) <= 8:
        return "*" * len(secret)
    visible = 4 if len(secret) >= 16 else 2
    return secret[:visible] + "*" * (len(secret) - visible * 2) + secret[-visible:]


class Scanner:
    def __init__(
        self,
        rules: Iterable[Rule] | None = None,
        use_entropy: bool = True,
        min_severity: Severity = Severity.LOW,
        ignore_globs: Iterable[str] = (),
        allow_patterns: Iterable[re.Pattern[str]] = (),
        disabled_rules: Iterable[str] = (),
    ) -> None:
        disabled = set(disabled_rules)
        self.min_severity = min_severity
        # Filter once: rules below the minimum severity are never evaluated.
        self.rules = [r for r in (rules if rules is not None else RULES)
                      if r.id not in disabled and r.severity.rank >= min_severity.rank]
        self.allow_patterns = list(allow_patterns)
        self.use_entropy = (use_entropy and "high-entropy-string" not in disabled
                            and Severity.LOW.rank >= min_severity.rank)
        self.ignore_globs = list(DEFAULT_EXCLUDED_GLOBS) + list(ignore_globs)
        # Whole-text versions of every rule, used as a prefilter (see scan_text).
        self._prefilters = [_prefilter(r) for r in self.rules]

    # ------------------------------------------------------------------ text
    def scan_text(self, text: str, path: str = "<stdin>") -> list[Finding]:
        """Scan a whole file.

        Running 28 regexes on every line is slow in Python. Instead each rule
        first runs once over the whole text (MULTILINE): a line can only match
        a rule if the whole-text search hits that line, so the exact per-line
        check is then run only on those candidate lines, with only the rules
        that hit them. Results are identical to a naive line-by-line scan.
        """
        text = text.replace("\r\n", "\n")
        lines = text.split("\n")
        starts = [0]
        for line in lines[:-1]:
            starts.append(starts[-1] + len(line) + 1)

        candidates: dict[int, list[int]] = {}

        def mark(idx: int, start: int, end: int) -> None:
            first = bisect_right(starts, start) - 1
            last = bisect_right(starts, max(start, end - 1)) - 1
            for ln in range(first, last + 1):
                rules = candidates.setdefault(ln, [])
                if not rules or rules[-1] != idx:
                    rules.append(idx)

        # str.lower() can change the length of some Unicode strings; offsets
        # are only reusable when it does not.
        lower = text.lower()
        lower_ok = len(lower) == len(text)
        for idx, (rule, pre) in enumerate(zip(self.rules, self._prefilters)):
            if rule.keywords and lower_ok:
                for kw in rule.keywords:          # plain substring search, in C
                    pos = lower.find(kw)
                    while pos != -1:
                        mark(idx, pos, pos + len(kw))
                        pos = lower.find(kw, pos + 1)
            else:
                for m in pre.finditer(text):
                    mark(idx, m.start(), m.end())
        if self.use_entropy:
            for m in ENTROPY_CANDIDATE_RE.finditer(text):
                candidates.setdefault(bisect_right(starts, m.start()) - 1, [])

        findings: list[Finding] = []
        for ln in sorted(candidates):
            rules = [self.rules[i] for i in candidates[ln]]
            findings.extend(self.scan_line(lines[ln], path, ln + 1, rules))
        return findings

    def scan_line(self, line: str, path: str, lineno: int,
                  rules: list[Rule] | None = None) -> list[Finding]:
        if INLINE_IGNORE in line:
            return []
        findings: list[Finding] = []
        covered: list[tuple[int, int]] = []

        for rule in (self.rules if rules is None else rules):
            for match in rule.pattern.finditer(line):
                group = "secret" if "secret" in rule.pattern.groupindex else 0
                secret = match.group(group)
                start, end = match.span(group)
                entropy = shannon_entropy(secret)
                if rule.min_entropy:
                    if entropy < rule.min_entropy or is_placeholder(secret):
                        continue
                if any(s <= start < e for s, e in covered):
                    continue  # already reported by a more specific rule
                if self._allowed(secret):
                    covered.append((start, end))
                    continue
                covered.append((start, end))
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        file=path,
                        line=lineno,
                        column=start + 1,
                        secret=secret,
                        line_content="",
                        entropy=entropy,
                    )
                )

        if self.use_entropy:
            for value, column, entropy in find_high_entropy_strings(line):
                start = column - 1
                if any(s <= start < e for s, e in covered) or is_placeholder(value) or self._allowed(value):
                    continue
                findings.append(
                    Finding(
                        rule_id="high-entropy-string",
                        rule_name="High Entropy String",
                        severity=Severity.LOW,
                        file=path,
                        line=lineno,
                        column=column,
                        secret=value,
                        line_content="",
                        entropy=entropy,
                    )
                )
        _attach_excerpts(line, findings)
        return findings

    def _allowed(self, secret: str) -> bool:
        return any(p.search(secret) for p in self.allow_patterns)

    # ----------------------------------------------------------------- files
    def iter_files(self, root: Path, base: Path | None = None) -> Iterator[Path]:
        """Files under ``root``. ``base`` (the repository root, if any) adds its
        own ``.keyhoundignore``, matched against paths relative to it."""
        root = root.resolve()
        base = base.resolve() if base else None
        base_globs = _read_ignore_file(base / IGNORE_FILE) if base and base != root else []
        if root.is_file():
            if not (base_globs and _matches_any(root.relative_to(base).as_posix(), base_globs)):
                yield root
            return
        ignore_globs = self.ignore_globs + _read_ignore_file(root / IGNORE_FILE)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDED_DIRS]
            for name in filenames:
                path = Path(dirpath) / name
                rel = path.relative_to(root).as_posix()
                if _matches_any(rel, ignore_globs):
                    continue
                if base_globs and _matches_any(path.relative_to(base).as_posix(), base_globs):
                    continue
                yield path

    def scan_file(self, path: Path, display_path: str | None = None) -> list[Finding]:
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                return []
            raw = path.read_bytes()
        except OSError:
            return []
        if b"\x00" in raw[:8192]:
            return []  # binary file
        text = raw.decode("utf-8", errors="replace")
        return self.scan_text(text, display_path or str(path))

    def scan_path(self, root: Path, jobs: int = 1) -> list[Finding]:
        """Scan a directory. ``jobs`` > 1 uses that many processes; 0 = automatic.

        Regex matching is CPU-bound, so threads would not help (GIL): files are
        split into chunks and scanned by a process pool. Results keep the same
        order as a sequential scan.
        """
        root = Path(root)
        # Inside a git repository paths are always relative to its root, as in
        # "keyhound git" and as GitHub expects in SARIF: a finding has the same
        # path (and fingerprint) whether the repo, a folder or a file is scanned.
        repo = find_repo_root(root)
        base = repo or (root.resolve() if root.is_dir() else root.resolve().parent)
        files = [(f, f.relative_to(base).as_posix()) for f in self.iter_files(root, repo)]
        if jobs == 0:
            jobs = min(os.cpu_count() or 1, 8) if len(files) >= PARALLEL_MIN_FILES else 1
        if jobs <= 1 or len(files) < 2:
            findings: list[Finding] = []
            for file, rel in files:
                findings.extend(self.scan_file(file, rel))
            return findings

        chunk = max(1, len(files) // (jobs * 4))
        batches = [files[i:i + chunk] for i in range(0, len(files), chunk)]
        with ProcessPoolExecutor(max_workers=jobs, initializer=_init_worker, initargs=(self,)) as pool:
            return [f for batch in pool.map(_scan_batch, batches) for f in batch]


EXCERPT_WIDTH = 300


def _attach_excerpts(line: str, findings: list[Finding]) -> None:
    """Give each finding a line excerpt, raw and fully masked.

    Masking is done by position, not by text replacement, so that every
    secret on the line is hidden (two secrets on one line must not reveal
    each other). ``mask`` keeps the length, so offsets stay valid. Long lines
    are cut around the finding so the secret is never split by the cut.
    """
    if not findings:
        return
    masked = list(line)
    for f in findings:
        start = f.column - 1
        masked[start:start + len(f.secret)] = mask(f.secret)
    masked_line = "".join(masked)
    for f in findings:
        a, b = _window(len(line), f.column - 1, f.column - 1 + len(f.secret))
        f.line_content = _cut(line, a, b)
        f.line_masked = _cut(masked_line, a, b)


def _window(n: int, start: int, end: int, width: int = EXCERPT_WIDTH) -> tuple[int, int]:
    if n <= width:
        return 0, n
    pad = max(0, (width - (end - start)) // 2)
    a = max(0, start - pad)
    b = min(n, max(end + pad, a + width))
    return a, b


def _cut(text: str, a: int, b: int) -> str:
    piece = _visible(text[a:b].strip())
    return ("…" if a > 0 else "") + piece + ("…" if b < len(text) else "")


# Control characters from a scanned file must never reach the terminal: a
# malicious repository could otherwise retitle it or hide report lines with
# ANSI escape sequences. They are shown as visible "\x1b" text.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def _visible(text: str) -> str:
    if not _CONTROL_RE.search(text):
        return text
    return _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def find_repo_root(path: Path) -> Path | None:
    """Closest ancestor containing ``.git`` (a directory, or a file in worktrees)."""
    current = Path(path).resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _prefilter(rule: Rule) -> re.Pattern[str]:
    """Cheap whole-text pattern that matches every line the rule could match."""
    if rule.keywords:
        return re.compile("|".join(re.escape(k) for k in rule.keywords), re.IGNORECASE)
    return re.compile(rule.pattern.pattern, rule.pattern.flags | re.MULTILINE)


# ------------------------------------------------------------ process pool
PARALLEL_MIN_FILES = 500   # below this, starting processes costs more than it saves
_worker_scanner: Scanner | None = None


def _init_worker(scanner: Scanner) -> None:
    global _worker_scanner
    _worker_scanner = scanner


def _scan_batch(batch: list[tuple[Path, str]]) -> list[Finding]:
    out: list[Finding] = []
    for file, rel in batch:
        out.extend(_worker_scanner.scan_file(file, rel))
    return out


def _read_ignore_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line.rstrip("/") + ("/*" if line.endswith("/") else ""))
    return patterns


def _matches_any(rel_path: str, globs: Iterable[str]) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return any(
        fnmatch.fnmatch(rel_path, g) or fnmatch.fnmatch(name, g) for g in globs
    )


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    """Keep the first occurrence of each (rule, file, secret)."""
    seen: set[str] = set()
    unique = []
    for f in findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)
    return unique
