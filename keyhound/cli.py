"""Command line interface.

Exit codes: 0 = sin hallazgos, 1 = secretos encontrados, 2 = error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import __version__
from .git_source import GitError, _git, scan_history, scan_staged
from .reporters import render_html, render_json, render_sarif, render_text
from .rules import RULES, Severity
from .config import ConfigError, load_settings
from .scanner import Finding, Scanner, deduplicate

HOOK_SCRIPT = """#!/bin/sh
# Instalado por keyhound: bloquea commits que contienen secretos.
# Usa el mismo intérprete en el que está instalado keyhound.
"{python}" -m keyhound staged || {{
  echo "keyhound: commit bloqueado. Elimina el secreto o añade 'keyhound:ignore' en la línea si es un falso positivo."
  exit 1
}}
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keyhound",
        description="Detecta credenciales y secretos filtrados en código y en el historial de git.",
    )
    parser.add_argument("--version", action="version", version=f"keyhound {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"], default="text",
                        help="formato de salida (por defecto: text)")
    common.add_argument("-o", "--output", type=Path, help="escribir el informe en un fichero")
    common.add_argument("--reveal", action="store_true",
                        help="mostrar los secretos completos (¡cuidado en logs de CI!)")
    common.add_argument("--no-entropy", action="store_true",
                        help="desactivar la detección por entropía")
    common.add_argument("--min-severity", choices=[s.value for s in Severity],
                        help="severidad mínima a reportar (por defecto: low)")
    common.add_argument("-c", "--config", type=Path,
                        help="fichero de configuración (por defecto: .keyhound.toml en la raíz escaneada)")
    common.add_argument("--baseline", type=Path,
                        help="JSON con hallazgos ya conocidos que se deben ignorar")
    common.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="patrón de ficheros a excluir (repetible)")

    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", parents=[common], help="escanear un directorio o fichero")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))
    p.add_argument("-j", "--jobs", type=int, default=0, metavar="N",
                   help="procesos en paralelo (0 = automático, 1 = secuencial)")

    p = sub.add_parser("git", parents=[common], help="escanear todo el historial de un repositorio")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))
    p.add_argument("--max-commits", type=int, help="número máximo de commits a revisar")
    p.add_argument("--since", help="solo commits posteriores a esta fecha (p. ej. 2024-01-01)")
    p.add_argument("--range", dest="rev_range", metavar="A..B",
                   help="solo los commits de un rango, p. ej. origin/main..HEAD (ideal para PRs)")

    p = sub.add_parser("staged", parents=[common], help="escanear los cambios preparados (pre-commit)")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))

    p = sub.add_parser("baseline", parents=[common],
                       help="crear un baseline con los hallazgos actuales")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))

    p = sub.add_parser("install-hook", help="instalar keyhound como hook pre-commit de git")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))

    p = sub.add_parser("rules", help="listar las reglas de detección (incluidas las propias)")
    p.add_argument("path", type=Path, nargs="?", default=Path("."))
    p.add_argument("-c", "--config", type=Path, help="fichero de configuración")
    return parser


class BaselineError(ValueError):
    pass


class Baseline:
    """Known findings. Matched by fingerprint; outside a git repository paths
    depend on the scanned folder, so a finding also matches an entry whose
    path ends with its own (or the other way round) for the same secret."""

    def __init__(self, entries: list[dict]):
        self.fingerprints = {e["fingerprint"] for e in entries}
        self.files = {e["file"] for e in entries if isinstance(e.get("file"), str)}

    def __contains__(self, finding: Finding) -> bool:
        if finding.fingerprint in self.fingerprints:
            return True
        path = finding.file
        for known in self.files:
            if known.endswith("/" + path) or path.endswith("/" + known):
                raw = f"{finding.rule_id}:{known}:{finding.secret}"
                if hashlib.sha256(raw.encode()).hexdigest()[:16] in self.fingerprints:
                    return True
        return False


def _load_baseline(path: Path | None) -> Baseline:
    if not path:
        return Baseline([])
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Baseline(data["findings"])
    except OSError as exc:
        raise BaselineError(f"no se puede leer {path}: {exc.strerror}") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise BaselineError(f"{path} no es un baseline de keyhound válido") from exc


def _emit(text: str, output: Path | None) -> None:
    if output:
        output.write_text(text, encoding="utf-8")
        print(f"Informe guardado en {output}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _install_hook(repo: Path) -> int:
    # Ask git where hooks live: handles worktrees and submodules (where .git
    # is a file) and a custom core.hooksPath.
    try:
        hooks_dir = _git(repo, "rev-parse", "--git-path", "hooks").strip()
    except GitError:
        print(f"error: {repo} no es un repositorio git", file=sys.stderr)
        return 2
    hooks = Path(hooks_dir)
    if not hooks.is_absolute():
        hooks = repo / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    if hook.exists() and "keyhound" not in hook.read_text(encoding="utf-8", errors="ignore"):
        print(f"error: ya existe {hook}; añade 'python -m keyhound staged' a mano.", file=sys.stderr)
        return 2
    hook.write_text(HOOK_SCRIPT.format(python=Path(sys.executable).as_posix()),
                    encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    print(f"Hook instalado en {hook}")
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    args = _build_parser().parse_args(argv)

    if args.command == "install-hook":
        return _install_hook(args.path)

    try:
        settings = load_settings(getattr(args, "config", None), getattr(args, "path", Path(".")))
        known = _load_baseline(getattr(args, "baseline", None))   # fail fast, before scanning
    except (ConfigError, OSError) as exc:
        print(f"error de configuración: {exc}", file=sys.stderr)
        return 2
    except BaselineError as exc:
        print(f"error de baseline: {exc}", file=sys.stderr)
        return 2

    if args.command == "rules":
        disabled = set(settings.disable)
        for r in settings.rules:
            origin = "  (propia)" if r in settings.custom_rules else ""
            state = "  [desactivada]" if r.id in disabled else ""
            print(f"{r.severity.value:<9} {r.id:<28} {r.description}{origin}{state}")
        state = "  [desactivada]" if not settings.entropy or "high-entropy-string" in disabled else ""
        print(f"{'low':<9} {'high-entropy-string':<28} Cadena con entropía de Shannon muy alta.{state}")
        return 0
    scanner = Scanner(
        rules=settings.rules,
        use_entropy=settings.entropy and not args.no_entropy,
        min_severity=Severity(args.min_severity) if args.min_severity else settings.min_severity,
        ignore_globs=settings.exclude + args.exclude,
        allow_patterns=settings.allow_patterns,
        disabled_rules=settings.disable,
    )
    try:
        if args.command in ("scan", "baseline"):
            if not args.path.exists():
                print(f"error: no existe {args.path}", file=sys.stderr)
                return 2
            findings = scanner.scan_path(args.path, jobs=getattr(args, "jobs", 0))
        elif args.command == "git":
            findings = scan_history(scanner, args.path, args.max_commits, args.since, args.rev_range)
        else:  # staged
            findings = scan_staged(scanner, args.path)
    except GitError as exc:
        print(f"error de git: {exc}", file=sys.stderr)
        return 2

    findings = deduplicate(findings)

    if args.command == "baseline":
        _emit(render_json(findings), args.output or Path(".keyhound-baseline.json"))
        return 0

    findings: list[Finding] = [f for f in findings if f not in known]

    if args.format == "json":
        _emit(render_json(findings, args.reveal), args.output)
    elif args.format == "sarif":
        _emit(render_sarif(findings), args.output)
    elif args.format == "html":
        _emit(render_html(findings, str(args.path), args.reveal), args.output)
    else:
        _emit(render_text(findings, args.reveal), args.output)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
