import unittest

from keyhound.reporters import render_html
from keyhound.scanner import Scanner

GH_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


class HtmlReportTests(unittest.TestCase):
    def test_secrets_are_masked_and_content_escaped(self):
        line = f"<script>alert(1)</script> TOKEN = '{GH_TOKEN}'"
        findings = Scanner().scan_text(line, "<img src=x onerror=alert(1)>.py")
        out = render_html(findings, "repo")
        self.assertNotIn(GH_TOKEN, out)
        self.assertNotIn("<script>alert(1)", out)
        self.assertNotIn("<img src=x", out)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;.py", out)
        self.assertIn("GitHub Token", out)

    def test_reveal_and_empty_report(self):
        findings = Scanner().scan_text(f"T = '{GH_TOKEN}'", "a.py")
        self.assertIn(GH_TOKEN, render_html(findings, reveal=True))
        self.assertIn("No se han encontrado secretos", render_html([]))


if __name__ == "__main__":
    unittest.main()
