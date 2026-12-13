"""Scan git history and staged changes.

A secret deleted in a later commit is still recoverable from history, so
scanning only the working tree is not enough. We parse the output of
``git log -p`` and only inspect *added* lines of every diff.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable, Iterator

from .scanner import IGNORE_FILE, Finding, Scanner, _matches_any, _read_ignore_file

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
COMMIT_MARK = "keyhound-commit:: "


class GitError(RuntimeError):
    pass


_GIT_OPTS = ["-c", "core.quotePath=false"]   # real UTF-8 paths instead of "\303\263"


def _git(repo: Path, *args: str) -> str:
    """Run git and return all its output (for small commands)."""
    return "".join(_git_lines(repo, *args))


def _git_lines(repo: Path, *args: str) -> Iterator[str]:
    """Run git and stream its output line by line.

    ``git log -p`` of a large repository can be gigabytes: it is processed as
    it arrives instead of being loaded into memory. stderr goes to a temporary
    file so a chatty git can never block on a full pipe.
    """
    with tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(["git", *_GIT_OPTS, "-C", str(repo), *args],
                                    stdout=subprocess.PIPE, stderr=err)
        except FileNotFoundError as exc:  # git not installed
            raise GitError("git no está instalado o no está en el PATH") from exc
        try:
            for raw in proc.stdout:
                yield raw.decode("utf-8", "replace")
        finally:
            proc.stdout.close()
            code = proc.wait()
        if code != 0:
            err.seek(0)
            raise GitError(err.read().decode("utf-8", "replace").strip() or f"git terminó con código {code}")


_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def unquote_path(path: str) -> str:
    """Undo git's C-style quoting: "dir/a\tb.py" or "caf\303\251.py"."""
    if not (len(path) >= 2 and path[0] == path[-1] == '"'):
        return path
    body, out, i = path[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(ch in "01234567" for ch in octal):
                out.append(int(octal, 8))
                i += 4
                continue
            if nxt in _ESCAPES:
                out.append(_ESCAPES[nxt])
                i += 2
                continue
        out += c.encode("utf-8")
        i += 1
    return out.decode("utf-8", "replace")


def iter_added_lines(diff: str | Iterable[str]) -> Iterator[tuple[str | None, str | None, str, int, str]]:
    """Yield ``(commit, author, file, line_number, text)`` for every added line.

    A small state machine: ``---``/``+++`` are file headers only between a
    ``diff --git`` line and the first hunk (``@@``). Inside a hunk an added
    line whose content starts with "++ " also looks like "+++ ", and must be
    treated as content.
    """
    lines = diff.split("\n") if isinstance(diff, str) else diff
    commit = author = None
    current_file: str | None = None
    in_header = False
    lineno = 0
    for raw in lines:
        raw = raw.rstrip("\n").removesuffix("\r")
        if raw.startswith(COMMIT_MARK):
            commit, _, author = raw[len(COMMIT_MARK):].partition(" ")
            current_file, in_header = None, False
        elif raw.startswith("diff --git ") or raw.startswith("diff --cc "):
            current_file, in_header = None, True
        elif in_header and raw.startswith("+++ "):
            target = unquote_path(raw[4:].rstrip("\t"))
            current_file = None if target == "/dev/null" else target.removeprefix("b/")
        elif raw.startswith("@@"):
            in_header = False
            m = _HUNK_RE.match(raw)
            lineno = int(m.group(1)) if m else 0
        elif in_header or current_file is None:
            continue
        elif raw.startswith("+"):
            yield commit, author, current_file, lineno, raw[1:]
            lineno += 1
        elif raw.startswith(" "):
            lineno += 1
        # '-' lines do not advance the new-file line counter


def scan_diff(scanner: Scanner, diff: str | Iterable[str], repo: Path | None = None) -> list[Finding]:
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
    return scan_diff(scanner, _git_lines(repo, *args), repo)


def scan_staged(scanner: Scanner, repo: Path) -> list[Finding]:
    """Scan what is about to be committed (used by the pre-commit hook)."""
    diff = _git_lines(repo, "diff", "--cached", "--no-color", "--no-ext-diff", "-U0")
    return scan_diff(scanner, diff, repo)
