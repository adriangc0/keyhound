"""Scan git history and staged changes.

A secret deleted in a later commit is still recoverable from history, so
scanning only the working tree is not enough. We parse the output of
``git log -p`` and only inspect *added* lines of every diff.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Iterator

from .scanner import IGNORE_FILE, Finding, Scanner, _matches_any, _read_ignore_file

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
COMMIT_MARK = "keyhound-commit:: "


class GitError(RuntimeError):
    pass


def _git(repo: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:  # git not installed
        raise GitError("git no está instalado o no está en el PATH") from exc
    if proc.returncode != 0:
        raise GitError(proc.stderr.decode("utf-8", "replace").strip())
    return proc.stdout.decode("utf-8", "replace")


def iter_added_lines(diff: str) -> Iterator[tuple[str | None, str | None, str, int, str]]:
    """Yield ``(commit, author, file, line_number, text)`` for every added line."""
    commit = author = None
    current_file: str | None = None
    lineno = 0
    for raw in diff.splitlines():
        if raw.startswith(COMMIT_MARK):
            commit, _, author = raw[len(COMMIT_MARK):].partition(" ")
            current_file = None
        elif raw.startswith("+++ "):
            target = raw[4:]
            current_file = None if target == "/dev/null" else target.removeprefix("b/")
        elif raw.startswith("@@"):
            m = _HUNK_RE.match(raw)
            lineno = int(m.group(1)) if m else 0
        elif current_file is None:
            continue
        elif raw.startswith("+"):
            yield commit, author, current_file, lineno, raw[1:]
            lineno += 1
        elif raw.startswith(" "):
            lineno += 1
        # '-' lines do not advance the new-file line counter


def scan_diff(scanner: Scanner, diff: str, repo: Path | None = None) -> list[Finding]:
    ignore_globs = scanner.ignore_globs
    if repo is not None:
        ignore_globs = ignore_globs + _read_ignore_file(Path(repo) / IGNORE_FILE)
    findings: list[Finding] = []
    for commit, author, file, lineno, text in iter_added_lines(diff):
        if _matches_any(file, ignore_globs):
            continue
        for f in scanner.scan_line(text, file, lineno):
            f.commit = commit
            f.author = author
            findings.append(f)
    return findings


def scan_history(scanner: Scanner, repo: Path, max_commits: int | None = None,
                 since: str | None = None, rev_range: str | None = None) -> list[Finding]:
    """Scan every commit (``--all``) or only ``rev_range`` (e.g. ``origin/main..HEAD``)."""
    if rev_range and rev_range.startswith("-"):
        raise GitError(f"rango no válido: {rev_range!r}")
    args = [
        "log", rev_range or "--all", "-p", "--no-color", "--no-ext-diff", "-U0",
        f"--format={COMMIT_MARK}%H %an <%ae>",
    ]
    if max_commits:
        args.append(f"--max-count={max_commits}")
    if since:
        args.append(f"--since={since}")
    return scan_diff(scanner, _git(repo, *args), repo)


def scan_staged(scanner: Scanner, repo: Path) -> list[Finding]:
    """Scan what is about to be committed (used by the pre-commit hook)."""
    diff = _git(repo, "diff", "--cached", "--no-color", "--no-ext-diff", "-U0")
    return scan_diff(scanner, diff, repo)
