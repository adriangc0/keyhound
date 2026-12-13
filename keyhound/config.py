"""Project configuration: ``.keyhound.toml`` at the repository root.

    [scan]
    entropy = true
    min_severity = "low"
    exclude = ["docs/*.md", "fixtures/"]
    disable = ["jwt"]                 # rule ids to turn off

    [allowlist]
    values = ['^AKIA.*EXAMPLE$']      # regexes; matching secrets are ignored

    [[rule]]
    id = "acme-api-key"
    name = "ACME internal API key"
    pattern = 'acme_(?P<secret>[a-z0-9]{32})'
    severity = "high"
    description = "Clave de la API interna de ACME."
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .rules import RULES, Rule, Severity

CONFIG_FILE = ".keyhound.toml"


class ConfigError(ValueError):
    pass


@dataclass
class Settings:
    entropy: bool = True
    min_severity: Severity = Severity.LOW
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    allow_patterns: list[re.Pattern[str]] = field(default_factory=list)
    custom_rules: list[Rule] = field(default_factory=list)

    @property
    def rules(self) -> list[Rule]:
        return list(RULES) + self.custom_rules


def _compile(pattern: str, where: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ConfigError(f"{where}: regex no válida ({exc})") from exc


def _min_entropy(value, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 8:
        raise ConfigError(f"{where}.min_entropy debe ser un número entre 0 y 8 (es {value!r})")
    return float(value)


def _severity(value: str, where: str) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        raise ConfigError(f"{where}: severidad no válida {value!r}") from None


def _str_list(value, where: str) -> list[str]:
    # A bare string would be iterated letter by letter: reject it explicitly.
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} debe ser una lista de textos, p. ej. [\"tests/\"] (es {value!r})")
    return value


def _bool(value, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} debe ser true o false, sin comillas (es {value!r})")
    return value


def _table(value, where: str) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} debe ser una tabla")
    return value


def parse_settings(data: dict) -> Settings:
    scan = _table(data.get("scan", {}), "[scan]")
    unknown = set(scan) - {"entropy", "min_severity", "exclude", "disable"}
    if unknown:
        raise ConfigError(f"[scan]: opciones desconocidas {sorted(unknown)}")
    settings = Settings(
        entropy=_bool(scan.get("entropy", True), "[scan].entropy"),
        min_severity=_severity(scan.get("min_severity", "low"), "[scan]"),
        exclude=[g.rstrip("/") + ("/*" if g.endswith("/") else "")
                 for g in _str_list(scan.get("exclude", []), "[scan].exclude")],
        disable=list(_str_list(scan.get("disable", []), "[scan].disable")),
    )
    known_ids = {r.id for r in RULES} | {"high-entropy-string"}

    settings.allow_patterns = [
        _compile(v, "[allowlist].values")
        for v in _str_list(_table(data.get("allowlist", {}), "[allowlist]").get("values", []),
                           "[allowlist].values")
    ]
    rules = data.get("rule", [])
    if not isinstance(rules, list):
        raise ConfigError("las reglas propias se declaran con [[rule]] (doble corchete)")
    for i, raw in enumerate(rules, start=1):
        where = f"[[rule]] #{i}"
        _table(raw, where)
        missing = {"id", "name", "pattern"} - raw.keys()
        if missing:
            raise ConfigError(f"{where}: faltan campos {sorted(missing)}")
        if raw["id"] in known_ids:
            raise ConfigError(f"{where}: el id {raw['id']!r} ya existe")
        known_ids.add(raw["id"])
        settings.custom_rules.append(Rule(
            id=raw["id"],
            name=raw["name"],
            pattern=_compile(raw["pattern"], where),
            severity=_severity(raw.get("severity", "high"), where),
            description=raw.get("description", raw["name"]),
            min_entropy=_min_entropy(raw.get("min_entropy", 0.0), where),
            keywords=tuple(k.lower() for k in _str_list(raw.get("keywords", []), f"{where}.keywords")),
        ))
    bad = set(settings.disable) - known_ids
    if bad:
        raise ConfigError(f"[scan].disable: reglas desconocidas {sorted(bad)}")
    return settings


def load_settings(path: Path | None, root: Path) -> Settings:
    """Load ``path`` or, if not given, ``.keyhound.toml`` in ``root`` (if present)."""
    if path is None:
        candidate = (root if root.is_dir() else root.parent) / CONFIG_FILE
        if not candidate.is_file():
            return Settings()
        path = candidate
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: TOML no válido ({exc})") from exc
    return parse_settings(data)
