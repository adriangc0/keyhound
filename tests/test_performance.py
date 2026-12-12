"""The prefilter optimisation must never change results, and parallel scans
must return exactly what a sequential scan returns."""

import random
import tempfile
import unittest
from pathlib import Path

from keyhound.config import parse_settings
from keyhound.scanner import Scanner

from test_config_rules import PROVIDER_SAMPLES

SNIPPETS = [
    "TOKEN = '{v}'", 'cfg = {{"key": "{v}"}}', "export API_KEY={v}", "  password: \"{v}\"",
    "url = 'postgres://u:{v}@h/db'", "# comment {v} here", "x = f({v!r}, 2)",
]
FILLER = ["import os", "def f(x):", "    return x * 2", "", "class A:", "    pass",
          "data = [1, 2, 3]", "msg = 'hello world'", "\tindented = True"]


def naive_scan(scanner: Scanner, text: str, path: str):
    out = []
    for i, line in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        out.extend(scanner.scan_line(line, path, i))
    return out


def corpus(seed: int) -> str:
    rnd = random.Random(seed)
    values = list(PROVIDER_SAMPLES.values()) + [
        "wJalrXUtnFEMIK7MDENGbPxRfiCYzQ9v3Lk2aXpQ", "Tr0ub4dor&3xK", "changeme123", "short",
    ]
    lines = []
    for _ in range(300):
        if rnd.random() < 0.15:
            lines.append(rnd.choice(SNIPPETS).format(v=rnd.choice(values)))
        else:
            lines.append(rnd.choice(FILLER))
    sep = "\r\n" if seed % 2 else "\n"
    return sep.join(lines)


def key(findings):
    return [(f.rule_id, f.line, f.column, f.secret) for f in findings]


class PrefilterEquivalenceTests(unittest.TestCase):
    def test_optimised_scan_equals_naive_scan(self):
        settings = parse_settings({"rule": [
            {"id": "eol-anchor", "name": "EOL", "pattern": r"(?P<secret>short)$"},
        ]})
        scanners = [Scanner(), Scanner(use_entropy=False), Scanner(rules=settings.rules)]
        for seed in range(12):
            text = corpus(seed)
            for scanner in scanners:
                with self.subTest(seed=seed):
                    self.assertEqual(key(scanner.scan_text(text, "f")), key(naive_scan(scanner, text, "f")))

    def test_custom_end_anchor_on_crlf(self):
        settings = parse_settings({"rule": [{"id": "x", "name": "x", "pattern": r"(?P<secret>abc123)$"}]})
        found = Scanner(rules=settings.rules, use_entropy=False).scan_text("a = abc123\r\nb\r\n", "f")
        self.assertEqual([(f.rule_id, f.line) for f in found], [("x", 1)])

    def test_min_severity_filters_rules_once(self):
        from keyhound.rules import Severity
        s = Scanner(min_severity=Severity.CRITICAL)
        self.assertTrue(all(r.severity is Severity.CRITICAL for r in s.rules))
        self.assertFalse(s.use_entropy)


class ParallelScanTests(unittest.TestCase):
    def test_parallel_equals_sequential(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(40):
                (root / f"f{i:02}.py").write_text(corpus(i), encoding="utf-8")
            seq = Scanner().scan_path(root, jobs=1)
            par = Scanner().scan_path(root, jobs=3)
            self.assertTrue(seq)
            self.assertEqual([(f.file,) + k for f, k in zip(seq, key(seq))],
                             [(f.file,) + k for f, k in zip(par, key(par))])


if __name__ == "__main__":
    unittest.main()


ALL_RULE_SAMPLES = dict(PROVIDER_SAMPLES, **{
    "aws-access-key-id": "id = AKIA" + "Z7Q2LMXK4P9WTR3N",
    "aws-secret-access-key": 'aws_secret_access_key = "' + "wJalrXUtnFEMIK7MDENGbPxRfiCYzQ9v3Lk2aXpQ" + '"',
    "github-token": "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5",
    "github-fine-grained-pat": "github_pat_" + "A1b2C3d4E5f6G7h8I9j0K1" + "_" + "L2m3N4o5P6" * 5 + "q7R8s9T0u",  # 82 chars
    "gitlab-token": "glpat-" + "x9Yz8WvU7tS6rQ5pO4nM",
    "slack-token": "xoxb-" + "1234567890-abcdefghij",
    "slack-webhook": "https://hooks.slack.com/services/" + "T0A1B2C3D/B4E5F6G7H/q8W9e0R1t2Y3u4I5",
    "stripe-secret-key": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "google-api-key": "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
    "openai-api-key": "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90" + "T3BlbkFJ" + "Kl12Mn34Op56Qr78St90",
    "anthropic-api-key": "sk-ant-api03-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3" * 3,
    "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "connection-string": "postgres://admin:" + "Sup3rS3cr3t!" + "@db:5432/x",
    "generic-secret-assignment": 'db_password = "' + "Tr0ub4dor&3xK" + '"',
    "dotenv-secret": "DB_PASSWORD=" + "hT7#kq2Lz!w9",
})


class KeywordSoundnessTests(unittest.TestCase):
    def test_every_rule_with_keywords_has_a_sample(self):
        from keyhound.rules import RULES
        missing = [r.id for r in RULES if r.keywords and r.id not in ALL_RULE_SAMPLES]
        self.assertEqual(missing, [])

    def test_every_match_contains_a_keyword(self):
        from keyhound.rules import RULES
        for rule in RULES:
            if not rule.keywords:
                continue
            with self.subTest(rule=rule.id):
                m = rule.pattern.search(ALL_RULE_SAMPLES[rule.id])
                self.assertIsNotNone(m, "la muestra no coincide con la regla")
                self.assertTrue(any(k in m.group(0).lower() for k in rule.keywords),
                                f"ninguna keyword de {rule.keywords} aparece en {m.group(0)!r}")
