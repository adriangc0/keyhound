# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado [SemVer](https://semver.org/lang/es/).

## [1.2.0] - 2026-12-12
### Añadido
- Informe HTML autocontenido (`-f html`) con rankings por regla, fichero y autor, y filtro por severidad.
- Escaneo en paralelo con un pool de procesos (`scan -j N`; por defecto es automático a partir de 500 ficheros).
- Campo `keywords` en las reglas, también en las reglas propias de `.keyhound.toml`.

### Rendimiento
- 10× más rápido en secuencial (162 s → 15 s con 48 MB) y 4× más en paralelo (36 s → 9 s).
- `Severity.rank` ya no construye un diccionario en cada llamada, y las reglas se filtran por severidad una sola vez.
- Prefiltrado por palabras clave con `str.find`; la regex completa solo se evalúa en las líneas candidatas.

### Corregido
- `python -m keyhound` no protegía la llamada a `main()` con `if __name__ == "__main__"`, necesario para lanzar procesos en Windows.

## [1.1.0] - 2026-12-12
### Añadido
- 13 reglas nuevas: npm, PyPI, SendGrid, Twilio, Discord, Telegram, Azure Storage, Shopify, HashiCorp Vault, DigitalOcean, Mailgun, Hugging Face y variables sin comillas en `.env` o shell.
- Configuración por proyecto (`.keyhound.toml`, `-c`): reglas propias, allowlist de valores, exclusiones y reglas desactivadas.
- `keyhound git --range A..B` para escanear solo los commits de una pull request.
- Variable de entorno `FORCE_COLOR`.

### Seguridad
- Se rechazan los valores de `--range` que empiezan por `-`, para evitar la inyección de opciones en `git log`.

### Cambiado
- Requiere Python 3.11 o superior (por `tomllib`).

## [1.0.0] - 2026-12-12
### Añadido
- Primera versión: 15 reglas, detección por entropía, modos scan, git y staged, salida en texto, JSON y SARIF, baselines y hook de pre-commit.
