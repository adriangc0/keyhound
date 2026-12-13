"""Integration tests against a real temporary git repository."""

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from keyhound.cli import main
from keyhound.git_source import iter_added_lines, scan_history, scan_staged
from keyhound.scanner import Scanner

GH_TOKEN = "ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa98"


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@unittest.skipIf(shutil.which("git") is None, "git no disponible")
class GitHistoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "dev@example.com")
        git(self.repo, "config", "user.name", "Dev")
        git(self.repo, "config", "commit.gpgsign", "false")

    def tearDown(self):
        self._tmp.cleanup()

    def commit(self, name, content, message):
        (self.repo / name).write_text(content, encoding="utf-8")
        git(self.repo, "add", name)
        git(self.repo, "commit", "-q", "-m", message)

    def test_secret_removed_later_is_still_found(self):
        self.commit("config.py", "DEBUG = True\n", "init")
        self.commit("config.py", f"DEBUG = True\nTOKEN = '{GH_TOKEN}'\n", "add token")
        self.commit("config.py", "DEBUG = True\nTOKEN = os.environ['TOKEN']\n", "oops, remove")

        # The working tree is clean...
        self.assertEqual(Scanner().scan_path(self.repo), [])
        # ...but the history is not.
        findings = scan_history(Scanner(), self.repo)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.rule_id, f.file, f.line), ("github-token", "config.py", 2))
        self.assertEqual(len(f.commit), 40)
        self.assertIn("Dev", f.author)

    def test_staged_changes(self):
        self.commit("a.txt", "hello\n", "init")
        (self.repo / "b.py").write_text(f"x = 1\nT = '{GH_TOKEN}'\n", encoding="utf-8")
        git(self.repo, "add", "b.py")
        findings = scan_staged(Scanner(), self.repo)
        self.assertEqual([(f.file, f.line) for f in findings], [("b.py", 2)])

    def test_cli_exit_codes(self):
        self.commit("a.txt", "hello\n", "init")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["git", str(self.repo)]), 0)
        self.commit("b.py", f"T = '{GH_TOKEN}'\n", "leak")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["git", str(self.repo), "-f", "json"]), 1)
        self.assertNotIn(GH_TOKEN, out.getvalue())

    def test_install_hook(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["install-hook", str(self.repo)]), 0)
        hook = (self.repo / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        self.assertIn("keyhound staged", hook)


class DiffParserTests(unittest.TestCase):
    def test_line_numbers_follow_hunks(self):
        diff = (
            "keyhound-commit:: abc123 Dev <d@x>\n"
            "diff --git a/f.py b/f.py\n"
            "--- a/f.py\n"
            "+++ b/f.py\n"
            "@@ -10,0 +11,2 @@\n"
            "+first\n"
            "+second\n"
            "@@ -20 +22 @@\n"
            "-old\n"
            "+new\n"
        )
        lines = [(f, n, t) for _, _, f, n, t in iter_added_lines(diff)]
        self.assertEqual(lines, [("f.py", 11, "first"), ("f.py", 12, "second"), ("f.py", 22, "new")])

    def test_deleted_files_are_skipped(self):
        diff = "--- a/f.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
        self.assertEqual(list(iter_added_lines(diff)), [])


if __name__ == "__main__":
    unittest.main()


class DiffParserRobustnessTests(unittest.TestCase):
    def test_content_line_starting_with_plus_plus_is_not_a_header(self):
        diff = ("diff --git a/a.md b/a.md\n--- /dev/null\n+++ b/a.md\n@@ -0,0 +1,3 @@\n"
                "+intro\n+++ b/fake.txt\n+third\n")
        got = [(f, n, t) for _, _, f, n, t in iter_added_lines(diff)]
        self.assertEqual(got, [("a.md", 1, "intro"), ("a.md", 2, "++ b/fake.txt"), ("a.md", 3, "third")])

    def test_quoted_paths_are_decoded(self):
        from keyhound.git_source import unquote_path
        self.assertEqual(unquote_path('"b/caf\\303\\251.py"'), "b/café.py")
        self.assertEqual(unquote_path('"b/a\\tb \\"q\\".py"'), 'b/a\tb "q".py')
        self.assertEqual(unquote_path("b/plain.py"), "b/plain.py")
        self.assertEqual(unquote_path('"b/x\\89.py"'), "b/x\\89.py")   # not octal: kept

    def test_binary_files_do_not_inherit_previous_name(self):
        diff = ("diff --git a/a.py b/a.py\n--- /dev/null\n+++ b/a.py\n@@ -0,0 +1 @@\n+x = 1\n"
                "diff --git a/img.png b/img.png\nBinary files /dev/null and b/img.png differ\n")
        self.assertEqual([f for _, _, f, _, _ in iter_added_lines(diff)], ["a.py"])


@unittest.skipIf(shutil.which("git") is None, "git no disponible")
class GitRealRepoRobustnessTests(unittest.TestCase):
    def test_unicode_path_and_plus_plus_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            for k, v in {"user.email": "d@example.com", "user.name": "D", "commit.gpgsign": "false"}.items():
                git(repo, "config", k, v)
            (repo / "a.md").write_text(f"intro\n++ b/fake.txt\nT={GH_TOKEN}\n", encoding="utf-8")
            (repo / "configuración.py").write_text(f"T = '{GH_TOKEN}'\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "x")
            got = sorted((f.file, f.line) for f in scan_history(Scanner(), repo))
            self.assertEqual(got, [("a.md", 3), ("configuración.py", 1)])

    def test_git_error_is_reported(self):
        from keyhound.git_source import GitError
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(GitError):
            scan_history(Scanner(), Path(tmp))   # not a repository
