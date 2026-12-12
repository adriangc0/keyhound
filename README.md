# 🐕 keyhound

**Detector de secretos y credenciales filtradas en código fuente y en el historial de git.**

Una clave de AWS o un token de GitHub subidos por error a un repositorio pueden explotarse en minutos: hay bots que rastrean GitHub continuamente. Y **borrar el secreto en un commit posterior no sirve**, porque sigue en el historial. `keyhound` detecta estas fugas antes (hook pre-commit), durante (CI) y después (auditoría del historial completo).

[![CI](https://github.com/adriangc0/keyhound/actions/workflows/ci.yml/badge.svg)](https://github.com/adriangc0/keyhound/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![Dependencias](https://img.shields.io/badge/dependencias-0-brightgreen) ![Licencia](https://img.shields.io/badge/licencia-MIT-lightgrey)

---

## ✨ Características

- **28 reglas específicas**:
  - Cloud: AWS, Google, Azure Storage, DigitalOcean y HashiCorp Vault.
  - Código y paquetes: GitHub, GitLab, npm y PyPI.
  - SaaS: Slack, Discord, Telegram, Stripe, Shopify, SendGrid, Twilio y Mailgun.
  - IA: OpenAI, Anthropic y Hugging Face.
  - Genéricas: claves privadas, JWT, cadenas de conexión con contraseña, asignaciones en código (`password = "..."`) y variables sin comillas en `.env` o shell (`DB_PASSWORD=...`).
- **Detección por entropía de Shannon** para secretos sin formato conocido, con heurísticas contra falsos positivos (identificadores, alfabetos, hashes cortos y placeholders como `changeme` o `${VAR}`).
- **Tres modos de escaneo**:
  - `scan`: directorio de trabajo.
  - `git`: **todo el historial**, con el commit y el autor de cada fuga.
  - `staged`: cambios preparados, para bloquear el commit antes de que ocurra.
  - `git --range origin/main..HEAD`: solo los commits de una *pull request*.
- **Configurable por proyecto** (`.keyhound.toml`): reglas propias, *allowlist* de valores, exclusiones y reglas desactivadas.
- **Salida en texto, JSON y SARIF 2.1.0**, compatible con *GitHub Code Scanning*.
- **Seguro por defecto**: los secretos se **enmascaran** en todos los informes (`ghp_****…Ij0K`) para no volver a filtrarlos en los logs de CI. `--reveal` los muestra si hace falta.
- **Gestión de falsos positivos**: comentario `keyhound:ignore` en la línea, fichero `.keyhoundignore` y *baselines* para adoptarlo en repositorios con deuda previa.
- **Listo para CI**: código de salida `1` si hay hallazgos, más una GitHub Action y un hook de [pre-commit](https://pre-commit.com).
- **Cero dependencias**: solo la biblioteca estándar de Python.

## 🚀 Demo en 30 segundos

```bash
python examples/create_demo_repo.py demo-repo   # repo con fugas "arregladas"
python -m keyhound scan demo-repo               # ✔ el código actual parece limpio...
python -m keyhound git demo-repo                # ✖ ...pero el historial no lo está
```

<p align="center"><img src="docs/demo-git-history.png" alt="keyhound encontrando secretos en el historial de git" width="820"></p>

## 📦 Instalación

```bash
git clone https://github.com/adriangc0/keyhound.git
cd keyhound
pip install .          # o ejecútalo sin instalar: python -m keyhound
```

Con Docker:

```bash
docker build -t keyhound .
docker run --rm -v "$PWD:/src" keyhound git .
```

## 🛠️ Uso

```bash
keyhound scan .                          # escanear el directorio actual
keyhound git . --since 2024-01-01        # historial desde una fecha
keyhound git . --range origin/main..HEAD # solo los commits de la PR actual
keyhound scan . -f sarif -o out.sarif    # informe para GitHub Code Scanning
keyhound scan . --min-severity high      # solo hallazgos graves
keyhound baseline .                      # aceptar los hallazgos actuales...
keyhound scan . --baseline .keyhound-baseline.json   # ...y avisar solo de los nuevos
keyhound install-hook .                  # bloquear commits con secretos
keyhound rules                           # listar las reglas
```

### Configuración por proyecto

Si existe un fichero `.keyhound.toml` en la raíz que se escanea, se carga automáticamente (o puedes indicarlo con `-c`):

```toml
[scan]
exclude = ["tests/fixtures/"]
disable = ["jwt"]

[allowlist]
values = ['^AKIA[A-Z0-9]{12}EXAMPLE$']   # claves de ejemplo de la documentación de AWS

[[rule]]
id = "acme-internal-token"
name = "ACME Internal Token"
pattern = '\bacme_(?P<secret>live_[A-Za-z0-9]{32})\b'
severity = "critical"
```

Tienes un ejemplo completo y comentado en [`examples/keyhound.toml`](examples/keyhound.toml).

### Escanear solo una pull request

```yaml
# .github/workflows/secrets.yml
on: pull_request
jobs:
  keyhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: actions/setup-python@v7
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/adriangc0/keyhound
      - run: keyhound git . --range origin/${{ github.base_ref }}..HEAD
```

### Como hook de pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/adriangc0/keyhound
    rev: v1.0.0
    hooks:
      - id: keyhound
```

### En GitHub Actions

El workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) ejecuta los tests en varias versiones de Python, escanea el propio historial del repositorio y sube el resultado SARIF a la pestaña *Security* de GitHub.

## 🏗️ Arquitectura

```
keyhound/
├── rules.py       # reglas regex + severidad + filtro de placeholders
├── entropy.py     # entropía de Shannon y heurísticas anti falsos positivos
├── scanner.py     # motor: líneas → Finding; recorrido de ficheros e ignores
├── git_source.py  # parser de `git log -p` / `git diff --cached` (solo líneas añadidas)
├── reporters.py   # salida en texto (color), JSON y SARIF
├── config.py      # carga y validación de .keyhound.toml
└── cli.py         # interfaz argparse y códigos de salida
```

**Flujo:** fuente (ficheros, historial o staged) → líneas → reglas específicas → entropía (solo en lo que no han cubierto las reglas) → deduplicación por *fingerprint* → baseline → informe.

### Decisiones de diseño

| Decisión | Motivo |
|---|---|
| Solo se analizan las **líneas añadidas** de cada diff | Cada secreto se reporta una vez, en el commit que lo introdujo, con su autor. |
| Las reglas específicas tienen **prioridad** sobre las genéricas | Evita duplicados: `github_token = "ghp_…"` se reporta como *GitHub Token* y no como asignación genérica. |
| **Umbral de entropía** distinto para hex (3.0) y base64 (4.5) | El alfabeto hex (16 símbolos) tiene una entropía máxima de 4 bits por carácter. |
| *Fingerprint* = hash(regla + fichero + secreto) | Identificador estable para deduplicar y para baselines, independiente del número de línea. |
| Se rechazan los rangos que empiezan por `-` | `--range` se pasa a `git log`: sin esta validación, un valor como `--output=...` sería una **inyección de opciones**. Hay un test para ello. |
| En `.env`, `#` forma parte del valor salvo que vaya precedido de un espacio | Coincide con cómo lo interpreta *dotenv*: `PASS=ab#cd` es una contraseña y `PASS=abcd # prod` lleva un comentario. |
| Los tests construyen los secretos falsos **por concatenación** | Así el propio repositorio no activa la *push protection* de GitHub ni el escáner. |

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

37 tests: reglas, entropía, falsos positivos, enmascarado, SARIF y tests de integración contra repositorios git reales creados en directorios temporales.

## 🗺️ Próximos pasos

- [ ] Verificación activa opcional (comprobar contra la API si una clave sigue siendo válida).
- [x] Reglas personalizadas en un fichero TOML.
- [x] Escaneo de un rango de commits (pull requests).
- [ ] Escaneo en paralelo para repositorios grandes.
- [ ] Escaneo de imágenes Docker.

## ⚖️ Uso responsable

Herramienta pensada para auditar **tus propios repositorios** o aquellos en los que tengas autorización. Si encuentras un secreto real, **revócalo y rótalo primero**: limpiar el historial no basta, porque puede haber copias en forks y clones.

## Licencia

MIT
