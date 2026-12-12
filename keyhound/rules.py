"""Detection rules for hard-coded secrets.

Each rule is a compiled regular expression plus metadata. When a rule defines
a capture group named ``secret``, only that group is reported (and masked);
otherwise the whole match is treated as the secret.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return _RANKS[self.value]


_RANKS = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern[str]
    severity: Severity
    description: str
    # Minimum Shannon entropy the secret must have to be reported. Used by
    # generic rules to discard obvious placeholders such as "changeme".
    min_entropy: float = 0.0
    # Literals (case-insensitive) that EVERY match must contain. The scanner
    # looks for these cheaply and only runs the full regex on lines that
    # contain one. Empty = the regex itself is used as the prefilter.
    keywords: tuple[str, ...] = ()


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# Words that commonly hold secrets in assignments: password = "...", api_key: "..."
_SECRET_NAMES = (
    r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"auth[_-]?key|private[_-]?key|client[_-]?secret|credentials?)"
)

RULES: list[Rule] = [
    Rule(
        id="aws-access-key-id",
        name="AWS Access Key ID",
        pattern=_r(r"\b(?P<secret>(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"),
        severity=Severity.CRITICAL,
        description="Identificador de clave de acceso de AWS.",
        keywords=('akia', 'asia', 'abia', 'acca'),
    ),
    Rule(
        id="aws-secret-access-key",
        name="AWS Secret Access Key",
        pattern=_r(
            r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=:\s]+"
            r"(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"
        ),
        severity=Severity.CRITICAL,
        description="Clave secreta de AWS asignada a una variable.",
        min_entropy=3.5,
        keywords=('aws',),
    ),
    Rule(
        id="github-token",
        name="GitHub Token",
        pattern=_r(r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        severity=Severity.CRITICAL,
        description="Token personal, OAuth o de aplicación de GitHub.",
        keywords=('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'),
    ),
    Rule(
        id="github-fine-grained-pat",
        name="GitHub Fine-grained PAT",
        pattern=_r(r"\b(?P<secret>github_pat_[A-Za-z0-9_]{82})\b"),
        severity=Severity.CRITICAL,
        description="Token de acceso personal 'fine-grained' de GitHub.",
        keywords=('github_pat_',),
    ),
    Rule(
        id="gitlab-token",
        name="GitLab Personal Access Token",
        pattern=_r(r"\b(?P<secret>glpat-[A-Za-z0-9_\-]{20,})\b"),
        severity=Severity.CRITICAL,
        description="Token de acceso personal de GitLab.",
        keywords=('glpat-',),
    ),
    Rule(
        id="slack-token",
        name="Slack Token",
        pattern=_r(r"\b(?P<secret>xox[abposr]-[A-Za-z0-9-]{10,})\b"),
        severity=Severity.HIGH,
        description="Token de bot o de usuario de Slack.",
        keywords=('xox',),
    ),
    Rule(
        id="slack-webhook",
        name="Slack Webhook URL",
        pattern=_r(
            r"(?P<secret>https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"
        ),
        severity=Severity.HIGH,
        description="URL de webhook entrante de Slack.",
        keywords=('hooks.slack.com',),
    ),
    Rule(
        id="stripe-secret-key",
        name="Stripe Secret Key",
        pattern=_r(r"\b(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        severity=Severity.CRITICAL,
        description="Clave secreta de Stripe en modo producción.",
        keywords=('_live_',),
    ),
    Rule(
        id="google-api-key",
        name="Google API Key",
        pattern=_r(r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
        severity=Severity.HIGH,
        description="Clave de API de Google Cloud / Firebase.",
        keywords=('aiza',),
    ),
    Rule(
        id="openai-api-key",
        name="OpenAI API Key",
        pattern=_r(r"\b(?P<secret>sk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b"),
        severity=Severity.CRITICAL,
        description="Clave de API de OpenAI.",
        keywords=('t3blbkfj',),
    ),
    Rule(
        id="anthropic-api-key",
        name="Anthropic API Key",
        pattern=_r(r"\b(?P<secret>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})"),
        severity=Severity.CRITICAL,
        description="Clave de API de Anthropic.",
        keywords=('sk-ant-',),
    ),
    Rule(
        id="private-key",
        name="Private Key",
        pattern=_r(
            r"(?P<secret>-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"
        ),
        severity=Severity.CRITICAL,
        description="Cabecera de una clave privada (RSA, EC, OpenSSH, PGP...).",
        keywords=('private key',),
    ),
    Rule(
        id="jwt",
        name="JSON Web Token",
        pattern=_r(
            r"\b(?P<secret>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        severity=Severity.MEDIUM,
        description="JWT; puede contener datos de sesión o credenciales.",
        keywords=('eyj',),
    ),
    Rule(
        id="npm-token",
        name="npm Access Token",
        pattern=_r(r"\b(?P<secret>npm_[A-Za-z0-9]{36})\b"),
        severity=Severity.CRITICAL,
        description="Token de publicación de npm (riesgo de ataque a la cadena de suministro).",
        keywords=('npm_',),
    ),
    Rule(
        id="pypi-token",
        name="PyPI API Token",
        pattern=_r(r"\b(?P<secret>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
        severity=Severity.CRITICAL,
        description="Token de subida de paquetes a PyPI.",
        keywords=('pypi-',),
    ),
    Rule(
        id="sendgrid-api-key",
        name="SendGrid API Key",
        pattern=_r(r"\b(?P<secret>SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])"),
        severity=Severity.HIGH,
        description="Clave de API de SendGrid (envío de correo, útil para phishing).",
        keywords=('sg.',),
    ),
    Rule(
        id="twilio-api-key",
        name="Twilio API Key",
        pattern=_r(r"\b(?P<secret>SK[0-9a-f]{32})\b"),
        severity=Severity.HIGH,
        description="Clave de API de Twilio.",
    ),
    Rule(
        id="discord-webhook",
        name="Discord Webhook URL",
        pattern=_r(r"(?P<secret>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,})"),
        severity=Severity.MEDIUM,
        description="URL de webhook de Discord.",
        keywords=('/api/webhooks/',),
    ),
    Rule(
        id="telegram-bot-token",
        name="Telegram Bot Token",
        pattern=_r(r"\b(?P<secret>\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])"),
        severity=Severity.HIGH,
        description="Token de bot de Telegram.",
        keywords=(':aa',),
    ),
    Rule(
        id="azure-storage-key",
        name="Azure Storage Account Key",
        pattern=_r(r"AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)"),
        severity=Severity.CRITICAL,
        description="Clave de cuenta de Azure Storage en una cadena de conexión.",
        keywords=('accountkey=',),
    ),
    Rule(
        id="shopify-token",
        name="Shopify Access Token",
        pattern=_r(r"\b(?P<secret>shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
        severity=Severity.HIGH,
        description="Token de acceso de Shopify.",
        keywords=('shpat_', 'shpca_', 'shppa_', 'shpss_'),
    ),
    Rule(
        id="hashicorp-vault-token",
        name="HashiCorp Vault Token",
        pattern=_r(r"\b(?P<secret>hvs\.[A-Za-z0-9_\-]{90,})"),
        severity=Severity.CRITICAL,
        description="Token de servicio de HashiCorp Vault.",
        keywords=('hvs.',),
    ),
    Rule(
        id="digitalocean-token",
        name="DigitalOcean Token",
        pattern=_r(r"\b(?P<secret>do[opr]_v1_[a-f0-9]{64})\b"),
        severity=Severity.CRITICAL,
        description="Token de API de DigitalOcean.",
        keywords=('_v1_',),
    ),
    Rule(
        id="mailgun-api-key",
        name="Mailgun API Key",
        pattern=_r(r"\b(?P<secret>key-[0-9a-f]{32})\b"),
        severity=Severity.HIGH,
        description="Clave de API de Mailgun.",
        keywords=('key-',),
    ),
    Rule(
        id="huggingface-token",
        name="Hugging Face Token",
        pattern=_r(r"\b(?P<secret>hf_[A-Za-z]{34})\b"),
        severity=Severity.HIGH,
        description="Token de acceso de Hugging Face.",
        keywords=('hf_',),
    ),
    Rule(
        id="dotenv-secret",
        name="Secret in .env / Shell Assignment",
        pattern=_r(
            r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)"
            r"[A-Z0-9_]*\s*=\s*(?P<secret>[^\s'\"$`]{8,})(?:\s+#.*)?\s*$"
        ),
        severity=Severity.MEDIUM,
        description="Variable de entorno con nombre de secreto y valor literal sin comillas (.env, shell, Dockerfile).",
        min_entropy=3.0,
        keywords=('password', 'passwd', 'secret', 'token', 'api', 'private', 'access'),
    ),
    Rule(
        id="connection-string",
        name="Credentials in Connection String",
        pattern=_r(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql|ftp|smtp)"
            r"://[^\s:/@'\"]+:(?P<secret>[^\s@/'\"]{3,})@[^\s'\"]+"
        ),
        severity=Severity.HIGH,
        description="URI de conexión con usuario y contraseña embebidos.",
        min_entropy=2.0,
        keywords=('://',),
    ),
    Rule(
        id="generic-secret-assignment",
        name="Generic Secret Assignment",
        pattern=_r(
            r"(?i)(?:^|[\s,{(\"'])[\w.\-]*" + _SECRET_NAMES + r"[\w.\-]*['\"]?\s*(?::=|=>|=|:)\s*"
            r"['\"](?P<secret>[^'\"\s]{8,})['\"]"
        ),
        severity=Severity.MEDIUM,
        description="Asignación de una cadena literal a una variable con nombre de secreto.",
        min_entropy=3.0,
        keywords=('pass', 'pwd', 'secret', 'token', 'api', 'access', 'auth', 'private', 'credential'),
    ),
]

# Values that look like secrets but are clearly placeholders or references.
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x{4,}|\*{4,}|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|"
    r".*(?:example|sample|dummy|placeholder|changeme|your[_-]?|redacted|test|fake).*)$"
)


def is_placeholder(value: str) -> bool:
    """Return True for values that are obviously not real secrets."""
    return bool(PLACEHOLDER_RE.match(value))
