"""Output formats: coloured text, JSON and SARIF (GitHub Code Scanning)."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import Iterable

from . import __version__
from .rules import RULES, Severity
from .scanner import Finding

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;91m",
    Severity.MEDIUM: "\033[1;93m",
    Severity.LOW: "\033[1;96m",
}
_DIM, _BOLD, _RESET = "\033[2m", "\033[1m", "\033[0m"


def _use_color(stream) -> bool:
    if "NO_COLOR" in os.environ:
        return False
    return "FORCE_COLOR" in os.environ or (hasattr(stream, "isatty") and stream.isatty())


def render_text(findings: list[Finding], reveal: bool = False, stream=None) -> str:
    stream = stream or sys.stdout
    color = _use_color(stream)

    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    if not findings:
        return c("\033[1;92m", "✔ No se han encontrado secretos.") + "\n"

    out: list[str] = []
    for f in sorted(findings, key=lambda f: (-f.severity.rank, f.file, f.line)):
        secret = f.secret if reveal else f.masked_secret
        sev = c(_COLORS[f.severity], f" {f.severity.value.upper()} ")
        out.append(f"{sev} {c(_BOLD, f.rule_name)}  {c(_DIM, f'[{f.rule_id}]')}")
        out.append(f"  Ubicación : {f.file}:{f.line}:{f.column}")
        if f.commit:
            out.append(f"  Commit    : {f.commit[:12]}  ({f.author})")
        out.append(f"  Secreto   : {secret}   (entropía {f.entropy:.2f})")
        line = f.line_content if reveal else f.line_content.replace(f.secret, f.masked_secret)
        out.append(f"  Línea     : {c(_DIM, line)}")
        out.append("")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(
        f"{counts[s]} {s.value}" for s in sorted(counts, key=lambda s: -s.rank)
    )
    out.append(c(_BOLD, f"✖ {len(findings)} posibles secretos encontrados ({summary})."))
    return "\n".join(out) + "\n"


def render_json(findings: Iterable[Finding], reveal: bool = False) -> str:
    return json.dumps(
        {"tool": "keyhound", "version": __version__,
         "findings": [f.to_dict(reveal) for f in findings]},
        indent=2, ensure_ascii=False,
    )


_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error",
    Severity.MEDIUM: "warning", Severity.LOW: "note",
}


def render_sarif(findings: Iterable[Finding]) -> str:
    """SARIF 2.1.0, consumable by GitHub Code Scanning and most IDEs."""
    rules = [
        {
            "id": r.id,
            "name": r.name.replace(" ", ""),
            "shortDescription": {"text": r.name},
            "fullDescription": {"text": r.description},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {"tags": ["security", "secrets"]},
        }
        for r in RULES
    ] + [{
        "id": "high-entropy-string",
        "name": "HighEntropyString",
        "shortDescription": {"text": "High Entropy String"},
        "fullDescription": {"text": "Cadena con entropía muy alta; podría ser una credencial."},
        "defaultConfiguration": {"level": "note"},
    }]
    results = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.rule_name} detectado: {f.masked_secret}"},
            "partialFingerprints": {"keyhound/v1": f.fingerprint},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line, "startColumn": f.column},
                }
            }],
        }
        for f in findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "keyhound", "version": __version__,
                "informationUri": "https://github.com/adriangc0/keyhound",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
