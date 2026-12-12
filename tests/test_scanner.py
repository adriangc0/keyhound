"""Unit tests for rules, entropy and the scanner.

Fake secrets are assembled at runtime (string concatenation) so that this
file itself never contains a literal token: otherwise GitHub push protection
and keyhound itself would flag the test suite.
"""

import json
import tempfile
import unittest
from pathlib import Path

from keyhound.entropy import find_high_entropy_strings, shannon_entropy
from keyhound.reporters import render_json, render_sarif
from keyhound.scanner import Scanner, deduplicate, mask

RANDOM40 = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCYzQ9v3Lk2aXpQ"  # 40 chars, mixed
GH_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS_ID = "AKIA" + "Z7Q2LMXK4P9WTR3N"
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"


def rule_ids(findings):
    return {f.rule_id for f in findings}


class EntropyTests(unittest.TestCase):
    def test_entropy_bounds(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)

    def test_random_string_is_flagged(self):
        hits = find_high_entropy_strings(f'key = "{RANDOM40}"')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], RANDOM40)

    def test_identifiers_are_not_flagged(self):
        self.assertEqual(find_high_entropy_strings('x = "some_long_identifier_name_here"'), [])
        self.assertEqual(find_high_entropy_strings('x = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"'), [])


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.scanner = Scanner(use_entropy=False)

    def scan(self, line):
        return self.scanner.scan_text(line, "f.py")

    def test_aws_access_key(self):
        self.assertIn("aws-access-key-id", rule_ids(self.scan(f"id = '{AWS_ID}'")))

    def test_aws_secret_key(self):
        found = self.scan(f'aws_secret_access_key = "{RANDOM40}"')
        self.assertIn("aws-secret-access-key", rule_ids(found))

    def test_github_token(self):
        self.assertIn("github-token", rule_ids(self.scan(f"TOKEN={GH_TOKEN}")))

    def test_stripe_key(self):
        self.assertIn("stripe-secret-key", rule_ids(self.scan(f'stripe.api_key = "{STRIPE}"')))

    def test_google_key(self):
        self.assertIn("google-api-key", rule_ids(self.scan(f"const k = '{GOOGLE}';")))

    def test_private_key_header(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertIn("private-key", rule_ids(self.scan(header)))

    def test_connection_string(self):
        url = "postgres://admin:" + "Sup3rS3cr3t!" + "@db.internal:5432/prod"
        found = self.scan(f'DATABASE_URL = "{url}"')
        self.assertIn("connection-string", rule_ids(found))
        self.assertEqual(found[0].secret, "Sup3rS3cr3t!")

    def test_generic_password(self):
        found = self.scan('db_password = "' + "Tr0ub4dor&3xK" + '"')
        self.assertIn("generic-secret-assignment", rule_ids(found))

    def test_placeholders_are_ignored(self):
        for line in [
            'password = "changeme123"',
            'api_key = "your-api-key-here"',
            'secret = "${SECRET_FROM_ENV}"',
            'password = "xxxxxxxxxx"',
        ]:
            self.assertEqual(self.scan(line), [], line)

    def test_env_lookup_is_not_a_secret(self):
        self.assertEqual(self.scan("password = os.environ['DB_PASSWORD']"), [])

    def test_inline_ignore(self):
        self.assertEqual(self.scan(f"TOKEN={GH_TOKEN}  # keyhound:ignore"), [])

    def test_specific_rule_wins_over_generic(self):
        found = self.scan(f'github_token = "{GH_TOKEN}"')
        self.assertEqual(rule_ids(found), {"github-token"})


class ScannerTests(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(mask("short"), "*****")
        masked = mask(GH_TOKEN)
        self.assertTrue(masked.startswith("ghp_") and "*" in masked)
        self.assertNotIn(GH_TOKEN[8:-8], masked)

    def test_scan_directory_with_ignores(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f"TOKEN = '{GH_TOKEN}'\n", encoding="utf-8")
            (root / "vendor").mkdir()
            (root / "vendor" / "lib.py").write_text(f"k = '{AWS_ID}'\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text(f"k = '{AWS_ID}'\n", encoding="utf-8")
            (root / "image.bin").write_bytes(b"\x00\x01" + AWS_ID.encode())
            (root / ".keyhoundignore").write_text("vendor/\n", encoding="utf-8")

            findings = Scanner().scan_path(root)
            self.assertEqual([(f.file, f.rule_id) for f in findings], [("app.py", "github-token")])
            self.assertEqual(findings[0].line, 1)

    def test_deduplicate(self):
        s = Scanner(use_entropy=False)
        findings = s.scan_text(f"a={AWS_ID}\nb={AWS_ID}\n", "x")
        self.assertEqual(len(findings), 2)
        self.assertEqual(len(deduplicate(findings)), 1)

    def test_reports_never_leak_secret_by_default(self):
        findings = Scanner().scan_text(f"TOKEN = '{GH_TOKEN}'", "x.py")
        self.assertNotIn(GH_TOKEN, render_json(findings))
        self.assertNotIn(GH_TOKEN, render_sarif(findings))
        self.assertIn(GH_TOKEN, render_json(findings, reveal=True))

    def test_sarif_is_valid_structure(self):
        findings = Scanner().scan_text(f"TOKEN = '{GH_TOKEN}'", "x.py")
        sarif = json.loads(render_sarif(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "github-token")
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


if __name__ == "__main__":
    unittest.main()
