"""Regression tests: reports must never reveal a secret unless --reveal."""

import json
import unittest

from keyhound.reporters import render_html, render_json, render_sarif, render_text
from keyhound.scanner import Scanner

AWS = "AKIA" + "Z7Q2LMXK4P9WTR3N"
GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


def all_reports(findings):
    return render_text(findings) + render_json(findings) + render_sarif(findings) + render_html(findings)


class MaskingTests(unittest.TestCase):
    def test_two_secrets_on_one_line_do_not_reveal_each_other(self):
        findings = Scanner().scan_text(f"ID={AWS} TOKEN={GH}", "x.env")
        self.assertEqual({f.rule_id for f in findings}, {"aws-access-key-id", "github-token"})
        out = all_reports(findings)
        for secret in (AWS, GH):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret[4:-4], out)   # not even the hidden middle part

    def test_long_line_is_cut_around_the_secret(self):
        line = "x = '" + "a" * 280 + "' ; T = '" + GH + "'" + " # trailing" * 40
        [f] = Scanner(use_entropy=False).scan_text(line, "y.py")
        self.assertIn(GH, f.line_content)                  # whole secret inside the excerpt
        self.assertTrue(f.line_content.startswith("…") and f.line_content.endswith("…"))
        self.assertLessEqual(len(f.line_content), 302)
        self.assertNotIn(GH[:6], all_reports([f]).replace(f.masked_secret, ""))

    def test_reveal_shows_raw_line(self):
        findings = Scanner().scan_text(f"ID={AWS} TOKEN={GH}", "x.env")
        data = json.loads(render_json(findings, reveal=True))
        self.assertTrue(all(AWS in d["line_content"] and GH in d["line_content"] for d in data["findings"]))
        self.assertNotIn("line_masked", data["findings"][0])

    def test_git_diff_lines_are_masked_too(self):
        from keyhound.git_source import scan_diff
        diff = ("keyhound-commit:: abc Dev <d@x>\ndiff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -0,0 +1 @@\n"
                f"+A={AWS} B={GH}\n")
        findings = scan_diff(Scanner(), diff)
        self.assertEqual(len(findings), 2)
        out = all_reports(findings)
        self.assertNotIn(AWS, out)
        self.assertNotIn(GH, out)


if __name__ == "__main__":
    unittest.main()
