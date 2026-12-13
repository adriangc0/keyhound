"""CLI behaviour: error handling, hook installation and rule listing."""

import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyhound.cli import main


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


class BaselineErrorTests(unittest.TestCase):
    def test_missing_and_corrupt_baselines_give_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{bad", encoding="utf-8")
            wrong = Path(tmp) / "wrong.json"
            wrong.write_text('{"tool": "other"}', encoding="utf-8")
            for path in (bad, wrong, Path(tmp) / "missing.json"):
                with self.subTest(path=path.name):
                    code, _, err = run("scan", tmp, "--baseline", str(path))
                    self.assertEqual(code, 2)
                    self.assertIn("error de baseline", err)

    def test_baseline_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("T = 'ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa98'\n", encoding="utf-8")
            base = root / "base.json"
            self.assertEqual(run("baseline", str(root), "-o", str(base))[0], 0)
            self.assertEqual(run("scan", str(root), "--baseline", str(base))[0], 0)


class RulesCommandTests(unittest.TestCase):
    def test_lists_custom_and_disabled_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".keyhound.toml").write_text(
                '[scan]\ndisable = ["jwt"]\n[[rule]]\nid = "acme"\nname = "ACME"\npattern = "acme_[0-9]{8}"\n',
                encoding="utf-8")
            code, out, _ = run("rules", tmp)
            self.assertEqual(code, 0)
            self.assertRegex(out, r"acme .*\(propia\)")
            self.assertRegex(out, r"jwt .*\[desactivada\]")


@unittest.skipIf(shutil.which("git") is None, "git no disponible")
class InstallHookTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "main"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        git(self.repo, "-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-q", "--allow-empty", "-m", "i")

    def tearDown(self):
        self._tmp.cleanup()

    def test_hook_uses_current_interpreter(self):
        self.assertEqual(run("install-hook", str(self.repo))[0], 0)
        hook = (self.repo / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
        self.assertIn(f'"{Path(sys.executable).as_posix()}" -m keyhound staged', hook)

    def test_hook_in_worktree(self):
        wt = self.root / "wt"
        git(self.repo, "worktree", "add", "-q", str(wt))
        self.assertTrue((wt / ".git").is_file())          # .git is a file in worktrees
        self.assertEqual(run("install-hook", str(wt))[0], 0)
        self.assertTrue((self.repo / ".git" / "hooks" / "pre-commit").is_file())

    def test_custom_hooks_path(self):
        git(self.repo, "config", "core.hooksPath", ".githooks")
        self.assertEqual(run("install-hook", str(self.repo))[0], 0)
        self.assertTrue((self.repo / ".githooks" / "pre-commit").is_file())

    def test_not_a_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run("install-hook", tmp)[0], 2)

    def test_existing_foreign_hook_is_not_overwritten(self):
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
        self.assertEqual(run("install-hook", str(self.repo))[0], 2)
        self.assertIn("echo mine", hook.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(shutil.which("git") is None, "git no disponible")
class HookEndToEndTests(unittest.TestCase):
    def test_commit_with_secret_is_blocked_and_clean_commit_passes(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "a@b.c")
            git(repo, "config", "user.name", "x")
            git(repo, "config", "commit.gpgsign", "false")
            self.assertEqual(run("install-hook", str(repo))[0], 0)
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))

            def commit(name, content):
                (repo / name).write_text(content, encoding="utf-8")
                git(repo, "add", name)
                return subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", name],
                                      capture_output=True, text=True, env=env)

            ok = commit("clean.py", "print('hola')\n")
            self.assertEqual(ok.returncode, 0, ok.stderr)
            blocked = commit("leak.py", "T = 'ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa98'\n")
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("commit bloqueado", blocked.stdout + blocked.stderr)


TOKEN = "ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa98"


class BaselinePortabilityTests(unittest.TestCase):
    """A baseline must work whatever folder or file is scanned afterwards."""

    def make_tree(self, tmp, with_git):
        root = Path(tmp)
        (root / "app").mkdir()
        (root / "app" / "config.py").write_text(f"T = '{TOKEN}'\n", encoding="utf-8")
        if with_git:
            git(root, "init", "-q")
        base = root / "base.json"
        self.assertEqual(run("baseline", str(root), "-o", str(base))[0], 0)
        return root, base

    def check_targets(self, root, base):
        for target in (root, root / "app", root / "app" / "config.py"):
            with self.subTest(target=target.name):
                self.assertEqual(run("scan", str(target), "--baseline", str(base))[0], 0)

    def test_outside_a_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.check_targets(*self.make_tree(tmp, with_git=False))

    @unittest.skipIf(shutil.which("git") is None, "git no disponible")
    def test_inside_a_repository_paths_are_repo_relative(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root, base = self.make_tree(tmp, with_git=True)
            self.check_targets(root, base)
            code, out, _ = run("scan", str(root / "app"), "-f", "sarif")
            uri = json.loads(out)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "app/config.py")
            git(root, "add", "app")
            git(root, "-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-qm", "i")
            self.assertEqual(run("git", str(root), "--baseline", str(base))[0], 0)

    def test_new_secret_is_still_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, base = self.make_tree(tmp, with_git=False)
            other = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0UvWxYz12"
            (root / "app" / "config.py").write_text(f"T = '{TOKEN}'\nU = '{other}'\n", encoding="utf-8")
            code, out, _ = run("scan", str(root / "app"), "--baseline", str(base), "-f", "json")
            self.assertEqual(code, 1)
            self.assertEqual(out.count('"rule_id"'), 1)

    @unittest.skipIf(shutil.which("git") is None, "git no disponible")
    def test_root_ignore_file_applies_to_subfolders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git(root, "init", "-q")
            (root / "app" / "fixtures").mkdir(parents=True)
            (root / "app" / "fixtures" / "fake.py").write_text(f"T = '{TOKEN}'\n", encoding="utf-8")
            (root / ".keyhoundignore").write_text("app/fixtures/\n", encoding="utf-8")
            self.assertEqual(run("scan", str(root / "app"))[0], 0)
            self.assertEqual(run("scan", str(root / "app" / "fixtures" / "fake.py"))[0], 0)
