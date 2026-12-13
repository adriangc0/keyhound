"""Output formats: coloured text, JSON and SARIF (GitHub Code Scanning)."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from typing import Iterable
from urllib.parse import quote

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
        line = f.line_content if reveal else f.safe_line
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
                    # Relative URI reference (RFC 3986): spaces, "#", "%"... must be
                    # percent-encoded or GitHub cannot locate the file.
                    "artifactLocation": {"uri": quote(f.file.replace("\\", "/"), safe="/")},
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


# -------------------------------------------------------------------- HTML

_HTML_SEV = {Severity.CRITICAL: "#d92d20", Severity.HIGH: "#f97316",
             Severity.MEDIUM: "#eab308", Severity.LOW: "#0ea5e9"}


def render_html(findings: list[Finding], target: str = ".", reveal: bool = False) -> str:
    """Self-contained HTML report. Every value is escaped: file names, lines
    and secrets come from the scanned code and are untrusted."""
    import html
    from datetime import datetime, timezone

    e = html.escape
    findings = sorted(findings, key=lambda f: (-f.severity.rank, f.file, f.line))
    counts = Counter(f.severity for f in findings)
    by_file = Counter(f.file for f in findings)
    by_rule = Counter(f.rule_name for f in findings)
    authors = Counter(f.author for f in findings if f.author)

    kpis = "".join(
        f"<div class='kpi' style='border-color:{_HTML_SEV[s]}'><b>{counts[s]}</b><span>{s.value}</span></div>"
        for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    )

    def table(counter: Counter, title: str) -> str:
        if not counter:
            return ""
        top = counter.most_common(10)
        peak = top[0][1]
        rows = "".join(
            f"<tr><td>{e(str(k))}</td><td><div class='bar'><div style='width:{100 * v / peak:.0f}%'></div></div></td><td>{v}</td></tr>"
            for k, v in top
        )
        return f"<section><h2>{title}</h2><table>{rows}</table></section>"

    rows = []
    for f in findings:
        secret = f.secret if reveal else f.masked_secret
        line = f.line_content if reveal else f.safe_line
        commit = (f"<div class='muted'>commit <code>{e(f.commit[:12])}</code> · {e(f.author or '')}</div>"
                  if f.commit else "")
        rows.append(f"""
      <tr data-sev="{f.severity.value}">
        <td><span class="badge" style="background:{_HTML_SEV[f.severity]}">{f.severity.value}</span></td>
        <td><strong>{e(f.rule_name)}</strong><div class="muted">{e(f.rule_id)}</div></td>
        <td><code>{e(f.file)}:{f.line}</code>{commit}</td>
        <td><code class="secret">{e(secret)}</code><div class="muted">entropía {f.entropy:.2f}</div>
            <pre>{e(line)}</pre></td>
      </tr>""")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status = (f"<p class='ok'>✔ No se han encontrado secretos.</p>" if not findings else "")
    filters = "".join(f"<label><input type='checkbox' value='{s.value}' checked> {s.value}</label>"
                      for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW))
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Informe de keyhound</title>
<style>
  :root {{ color-scheme: dark; --panel:#111827; --line:#1f2937; --muted:#94a3b8; }}
  body {{ margin:0; font:15px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#0b1120; color:#e5e7eb; }}
  header {{ padding:28px 40px; border-bottom:1px solid var(--line); }} header h1 {{ margin:0; font-size:24px; }}
  main {{ padding:24px 40px; max-width:1250px; margin:auto; display:grid; gap:24px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:24px; }}
  section {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:20px 24px; }}
  h2 {{ margin:0 0 14px; font-size:17px; }} .muted {{ color:var(--muted); font-size:13px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; }}
  .kpi {{ border-left:4px solid; background:#0f172a; padding:12px 16px; border-radius:8px; }}
  .kpi b {{ display:block; font-size:26px; }} .kpi span {{ color:var(--muted); text-transform:capitalize; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  td {{ padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
  .bar {{ background:#1e293b; height:8px; border-radius:4px; width:110px; margin-top:7px; }}
  .bar div {{ background:linear-gradient(90deg,#f97316,#d92d20); height:100%; border-radius:4px; }}
  .badge {{ color:#fff; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; text-transform:uppercase; }}
  code {{ color:#fca5a5; }} .secret {{ color:#fde68a; }}
  pre {{ background:#020617; padding:8px 10px; border-radius:6px; font-size:12px; white-space:pre-wrap; word-break:break-all; margin:6px 0 0; }}
  .filters {{ display:flex; gap:14px; margin-bottom:12px; text-transform:capitalize; }} .ok {{ color:#4ade80; font-weight:700; }}
</style></head>
<body>
<header><h1>🐕 Informe de keyhound</h1>
  <div class="muted">Objetivo: {e(target)} · {len(findings)} hallazgos · {stamp} · keyhound {__version__}
  {'' if reveal else ' · secretos enmascarados'}</div></header>
<main>
  <section><h2>Resumen</h2><div class="kpis">{kpis}</div>{status}</section>
  <div class="grid">{table(by_rule, "Por tipo de secreto")}{table(by_file, "Ficheros con más hallazgos")}{table(authors, "Autores de los commits")}</div>
  <section><h2>Hallazgos</h2><div class="filters">{filters}</div>
    <table id="findings">{''.join(rows)}</table></section>
</main>
<script>
  document.querySelectorAll('.filters input').forEach(cb => cb.addEventListener('change', () => {{
    const on = new Set([...document.querySelectorAll('.filters input:checked')].map(i => i.value));
    document.querySelectorAll('#findings tr').forEach(r => r.hidden = !on.has(r.dataset.sev));
  }}));
</script>
</body></html>
"""
