"""Tests for provider rules, .env detection, configuration and git ranges.

As in the other suites, fake secrets are built at runtime by concatenation.
"""

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from keyhound.cli import main
from keyhound.config import ConfigError, load_settings, parse_settings
from keyhound.git_source import GitError, scan_history
from keyhound.rules import RULES
from keyhound.scanner import Scanner

HEX32 = "9f8e7d6c5b4a" + "39281706f5e4d3c2b1a0"
B64_86 = "Zm9vYmFyYmF6cXV4" * 5 + "Qk3x9L"  # 86 chars


PROVIDER_SAMPLES = {
    "npm-token": "npm_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5",
    "pypi-token": "pypi-" + "AgEIcHlwaS5vcmc" + "CJGI5ZTQ2NjYtYjE3Ny00ZjBkLWE4NzMtNmE1NDk4YjQ5OGEzAAIq",
    "sendgrid-api-key": "SG." + "aB3dE5fG7hJ9kL1mN3pQ5r" + "." + "S7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW",
    "twilio-api-key": "SK" + HEX32,
    "discord-webhook": "https://discord.com/api/webhooks/" + "123456789012345678/"
                       + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW5",
    "telegram-bot-token": "1234567890:" + "AA" + "Hk3Lm9Np2Qr7St4Uv8Wx1Yz5Ab6Cd0Ef2",
    "azure-storage-key": "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + B64_86 + "==",
    "shopify-token": "shpat_" + HEX32,
    "hashicorp-vault-token": "hvs." + "CAESI" + "Kx9Lm2Np4Qr6St8Uv0Wx2Yz4Ab6Cd8Ef0Gh2Ij4Kl6Mn8Op0Qr2St4Uv6Wx8Yz0Ab2Cd4Ef6Gh8Ij0Kl2Mn4Op6Qr8St0Uv2",
    "digitalocean-token": "dop_v1_" + HEX32 * 2,
    "mailgun-api-key": "key-" + HEX32,
    "huggingface-token": "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh",
}


class ProviderRuleTests(unittest.TestCase):
    def test_every_provider_rule_has_a_sample(self):
        ids = {r.id for r in RULES}
        self.assertTrue(set(PROVIDER_SAMPLES) <= ids)

    def test_provider_samples_are_detected(self):
        scanner = Scanner(use_entropy=False)
        for rule_id, value in PROVIDER_SAMPLES.items():
            with self.subTest(rule=rule_id):
                found = {f.rule_id for f in scanner.scan_text(f'cfg = "{value}"', "x.py")}
                self.assertIn(rule_id, found)

    def test_rule_ids_are_unique(self):
        ids = [r.id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))


class DotenvTests(unittest.TestCase):
    def scan(self, text):
        return {f.rule_id for f in Scanner(use_entropy=False).scan_text(text, ".env")}

    def test_unquoted_env_values(self):
        self.assertIn("dotenv-secret", self.scan("DB_PASSWORD=" + "hT7#kq2Lz!w9"))
        self.assertIn("dotenv-secret", self.scan("export API_KEY=" + "x8Fj2Lq9Zp3V  # prod"))

    def test_references_and_placeholders_are_ignored(self):
        for line in ["DB_PASSWORD=${DB_PASSWORD}", "API_KEY=$API_KEY", "SECRET_KEY=changeme123",
                     "TOKEN=", "PASSWORD=aaaaaaaaaa", "MAX_TOKENS=4096"]:
            self.assertEqual(self.scan(line), set(), line)


class ConfigTests(unittest.TestCase):
    def test_custom_rule_allowlist_and_disable(self):
        settings = parse_settings({
            "scan": {"disable": ["jwt"], "exclude": ["fixtures/"]},
            "allowlist": {"values": ["^AKIA.*EXAMPLE$"]},
            "rule": [{"id": "acme-key", "name": "ACME key", "severity": "critical",
                      "pattern": r"acme_(?P<secret>[a-z0-9]{24})"}],
        })
        scanner = Scanner(rules=settings.rules, allow_patterns=settings.allow_patterns,
                          disabled_rules=settings.disable, use_entropy=False)
        text = ("k = 'acme_" + "a1b2c3d4e5f6g7h8i9j0k1l2'\n"
                "aws = 'AKIA" + "IOSFODNN7EXAMPLE'\n"
                "t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'\n")
        found = [(f.rule_id, f.severity.value) for f in scanner.scan_text(text, "a.py")]
        self.assertEqual(found, [("acme-key", "critical")])
        self.assertEqual(settings.exclude, ["fixtures/*"])

    def test_shipped_example_config_is_valid(self):
        example = Path(__file__).resolve().parent.parent / "examples" / "keyhound.toml"
        settings = load_settings(example, Path("."))
        self.assertEqual([r.id for r in settings.custom_rules], ["acme-internal-token"])

    def test_invalid_settings(self):
        bad = [
            {"scan": {"what": 1}},
            {"scan": {"min_severity": "extreme"}},
            {"scan": {"disable": ["no-such-rule"]}},
            {"allowlist": {"values": ["("]}},
            {"rule": [{"id": "x", "name": "x"}]},
            {"rule": [{"id": "github-token", "name": "dup", "pattern": "x"}]},
        ]
        for data in bad:
            with self.subTest(data=data), self.assertRaises(ConfigError):
                parse_settings(data)

    def test_config_file_is_discovered_in_scan_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = "ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa98"
            (root / "app.py").write_text(f"T = '{token}'\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", str(root)]), 1)
            (root / ".keyhound.toml").write_text('[scan]\ndisable = ["github-token", "high-entropy-string"]\n',
                                                 encoding="utf-8")
            self.assertEqual(load_settings(None, root).disable, ["github-token", "high-entropy-string"])
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", str(root)]), 0)
            (root / ".keyhound.toml").write_text("[scan\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", str(root)]), 2)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


@unittest.skipIf(shutil.which("git") is None, "git no disponible")
class RangeTests(unittest.TestCase):
    def test_range_only_scans_new_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q", "-b", "main")
            for k, v in {"user.email": "d@example.com", "user.name": "D", "commit.gpgsign": "false"}.items():
                git(repo, "config", k, v)
            old = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz"
            new = "ghp_" + "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8Ba7"
            (repo / "a.py").write_text(f"T = '{old}'\n", encoding="utf-8")
            git(repo, "add", "."); git(repo, "commit", "-qm", "old leak")
            base = git(repo, "rev-parse", "HEAD")
            (repo / "b.py").write_text(f"T = '{new}'\n", encoding="utf-8")
            git(repo, "add", "."); git(repo, "commit", "-qm", "new leak")

            self.assertEqual(len(scan_history(Scanner(), repo)), 2)
            in_range = scan_history(Scanner(), repo, rev_range=f"{base}..HEAD")
            self.assertEqual([f.file for f in in_range], ["b.py"])

    def test_option_injection_is_rejected(self):
        with self.assertRaises(GitError):
            scan_history(Scanner(), Path("."), rev_range="--output=/tmp/pwned")


if __name__ == "__main__":
    unittest.main()


class ConfigTypeValidationTests(unittest.TestCase):
    def test_wrong_types_are_rejected(self):
        from keyhound.config import ConfigError, parse_settings
        for bad in ({"scan": {"exclude": "tests/"}},
                    {"scan": {"disable": "jwt"}},
                    {"scan": {"entropy": "false"}},
                    {"scan": "x"},
                    {"allowlist": {"values": "^AKIA"}},
                    {"rule": {"id": "x", "name": "x", "pattern": "x"}},
                    {"rule": [{"id": "x", "name": "x", "pattern": "x", "min_entropy": "high"}]},
                    {"rule": [{"id": "x", "name": "x", "pattern": "x", "keywords": "acme"}]}):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                parse_settings(bad)

    def test_valid_config_still_loads(self):
        from keyhound.config import parse_settings
        s = parse_settings({"scan": {"entropy": False, "exclude": ["tests/"]},
                            "rule": [{"id": "acme", "name": "A", "pattern": "acme_[0-9]{4}",
                                      "min_entropy": 2, "keywords": ["ACME_"]}]})
        self.assertFalse(s.entropy)
        self.assertEqual(s.exclude, ["tests/*"])
        self.assertEqual(s.custom_rules[0].keywords, ("acme_",))


class SarifUriTests(unittest.TestCase):
    def test_paths_are_valid_uri_references(self):
        import json
        from keyhound.reporters import render_sarif
        from keyhound.scanner import Finding
        from keyhound.rules import Severity
        f = Finding("github-token", "GitHub", Severity.HIGH, "mi carpeta/config #1%.py", 1, 1, "x" * 20, "", 4.0)
        uri = json.loads(render_sarif([f]))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "mi%20carpeta/config%20%231%25.py")
