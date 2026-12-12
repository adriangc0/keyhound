"""Core scanning engine: turns text into findings."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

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
        if not reveal:
            data["secret"] = self.masked_secret
            data["line_content"] = self.line_content.replace(self.secret, self.masked_secret)
        return data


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
        self.rules = [r for r in (rules if rules is not None else RULES) if r.id not in disabled]
        self.allow_patterns = list(allow_patterns)
        self.entropy_disabled = "high-entropy-string" in disabled
        self.use_entropy = use_entropy
        self.min_severity = min_severity
        self.ignore_globs = list(DEFAULT_EXCLUDED_GLOBS) + list(ignore_globs)

    # ------------------------------------------------------------------ text
    def scan_text(self, text: str, path: str = "<stdin>") -> list[Finding]:
        findings: list[Finding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            findings.extend(self.scan_line(line, path, lineno))
        return findings

    def scan_line(self, line: str, path: str, lineno: int) -> list[Finding]:
        if INLINE_IGNORE in line:
            return []
        findings: list[Finding] = []
        covered: list[tuple[int, int]] = []

        for rule in self.rules:
            if rule.severity.rank < self.min_severity.rank:
                continue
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
                        line_content=line.strip()[:300],
                        entropy=entropy,
                    )
                )

        if self.use_entropy and not self.entropy_disabled and Severity.LOW.rank >= self.min_severity.rank:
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
                        line_content=line.strip()[:300],
                        entropy=entropy,
                    )
                )
        return findings

    def _allowed(self, secret: str) -> bool:
        return any(p.search(secret) for p in self.allow_patterns)

    # ----------------------------------------------------------------- files
    def iter_files(self, root: Path) -> Iterator[Path]:
        root = root.resolve()
        if root.is_file():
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

    def scan_path(self, root: Path) -> list[Finding]:
        root = Path(root)
        base = root.resolve() if root.is_dir() else root.resolve().parent
        findings: list[Finding] = []
        for file in self.iter_files(root):
            rel = file.relative_to(base).as_posix()
            findings.extend(self.scan_file(file, rel))
        return findings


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
