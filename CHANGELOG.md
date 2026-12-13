# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado [SemVer](https://semver.org/lang/es/).

## [1.2.3] - 2026-12-13

### Corregido
- **Los baselines dependían de la carpeta escaneada.** Uno creado en la raíz no servía al escanear una subcarpeta o un fichero, y todos los hallazgos aparecían como nuevos. Ahora, dentro de un repositorio, las rutas son siempre relativas a su raíz (como en `keyhound git`). Fuera de un repositorio, el baseline también coincide por sufijo de ruta.
- En SARIF, escanear una subcarpeta generaba rutas que GitHub no podía ubicar en el repositorio.
- El `.keyhoundignore` de la raíz del repositorio no se aplicaba al escanear una subcarpeta.

## [1.2.2] - 2026-12-13
Segunda ronda de revisión del código.

### Seguridad
- **Inyección de secuencias de terminal.** Un repositorio malicioso podía incluir caracteres de control en una línea con un secreto para manipular el terminal de quien lo escanea (cambiar el título, borrar la pantalla, ocultar líneas del informe). Ahora se muestran como texto visible (`\x1b`).

### Corregido
- Falsos positivos de entropía con hashes públicos: identificadores de commit, checksums MD5/SHA y hashes SRI (`sha512-...`) de `package-lock.json` y `<script integrity>`. Un valor hexadecimal nombrado como secreto (`api_key`, `token`...) se sigue detectando.
- Las rutas del informe SARIF no estaban codificadas como URI. Con espacios o `#` en el nombre, GitHub Code Scanning no encontraba el fichero.
- `.keyhound.toml` no validaba los tipos. `exclude = "tests/"` (texto en vez de lista) se aceptaba y no excluía nada, y `entropy = "false"` (entre comillas) dejaba la entropía activada. Ahora cada error de tipo da un mensaje que explica cómo escribirlo.

## [1.2.1] - 2026-12-13
Versión de corrección de errores, fruto de una revisión del código.

### Seguridad
- **Los informes podían revelar secretos.** Con dos secretos en la misma línea, cada hallazgo solo enmascaraba el suyo y la línea mostraba el otro en claro. En líneas de más de 300 caracteres se recortaba antes de enmascarar y podían quedar fragmentos visibles. Ahora se enmascara por posición todo secreto de la línea, y el extracto se centra en el hallazgo.

### Corregido
- Una línea añadida cuyo contenido empieza por `++ ` se confundía con la cabecera de otro fichero en el parser de diffs, y los hallazgos posteriores se atribuían al fichero equivocado.
- Las rutas con caracteres no ASCII aparecían escapadas por git (`"caf\303\251.py"`) y no se les aplicaba `.keyhoundignore`.
- Un `--baseline` inexistente o corrupto terminaba con una traza de Python. Ahora da un error claro con código 2, y se comprueba antes de escanear.
- `install-hook` no funcionaba en *worktrees* ni submódulos y no respetaba `core.hooksPath`.
- El hook llamaba a `python`, que no existe en muchos Linux y macOS. Ahora usa el intérprete en el que está instalado keyhound.

### Mejorado
- El historial de git se procesa en streaming, sin cargar `git log -p` entero en memoria.
- `keyhound rules` también lista las reglas propias e indica cuáles están desactivadas.
- Tests nuevos, incluido uno de extremo a extremo que comprueba que el hook bloquea un `git commit` real.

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
