"""Public hashes are not secrets; terminal escapes never reach the output."""

import unittest

from keyhound.reporters import render_text
from keyhound.scanner import Scanner

GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


def rules(text):
    return [f.rule_id for f in Scanner().scan_text(text, "x")]


class PublicHashTests(unittest.TestCase):
    def test_hashes_are_ignored(self):
        for line in [
            'commit = "3f786850e387550fdab836ed7e6dc881de23001b"',
            'sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"',
            'checksum = "d41d8cd98f00b204e9800998ecf8427e"',
            '"integrity": "sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg=="',
            '<script integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC">',
        ]:
            with self.subTest(line=line[:30]):
                self.assertEqual(rules(line), [])

    def test_hex_secrets_are_still_found(self):
        self.assertTrue(rules('API_KEY = "3f786850e387550fdab836ed7e6dc881de23001b"'))
        self.assertTrue(rules('token_hash_input = "3f786850e387550fdab836ed7e6dc881de23001b"'))
        self.assertTrue(rules('value = "3f786850e387550fdab836ed7e6dc881de23001b"'))   # no hash context

    def test_control_characters_are_neutralised(self):
        text = f"T='{GH}' \x1b]0;pwned\x07\x1b[2J"
        findings = Scanner().scan_text(text, "x")
        out = render_text(findings) + render_text(findings, reveal=True)
        self.assertNotIn("\x1b]", out)
        self.assertNotIn("\x07", out)
        self.assertIn("\\x1b]0;pwned", out)


if __name__ == "__main__":
    unittest.main()
