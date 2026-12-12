"""Create a throw-away git repository with secrets leaked in its history.

    python examples/create_demo_repo.py demo-repo
    python -m keyhound scan demo-repo      # working tree looks clean...
    python -m keyhound git demo-repo       # ...but the history is not

All credentials are fake and assembled at runtime so that this file itself
does not trip secret scanners.
"""

import subprocess
import sys
from pathlib import Path

FAKE = {
    "aws_id": "AKIA" + "QX4ZL7M2N8P3R5T9",
    "aws_secret": "u8Kf2Lq9" + "ZpX3vB7nR1tY5wE0cJ4hM6sD2aG8kF0z",
    "github": "ghp_" + "Rk7Lm2Np9Qs4Tv6Wx8Yz1Ab3Cd5Ef7Gh9Ij0K",
    "stripe": "sk_" + "live_" + "51HxQz8KpL2mN4vB6cX9dF3gJ7",
    "db_pass": "Pr0d-" + "Db!2026#x",
    "slack": "https://hooks.slack.com/services/" + "T0A1B2C3D/B4E5F6G7H/" + "q8W9e0R1t2Y3u4I5o6P7a8S9",
}


def run(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def commit(repo, files: dict, message: str, author: str):
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        run(repo, "add", name)
    run(repo, "-c", f"user.name={author}", "-c", f"user.email={author.lower()}@example.com",
        "-c", "commit.gpgsign=false", "commit", "-q", "-m", message)


def main(target: str = "demo-repo") -> None:
    repo = Path(target)
    if repo.exists():
        sys.exit(f"{repo} ya existe; elige otro nombre.")
    repo.mkdir()
    run(repo, "init", "-q")

    commit(repo, {"README.md": "# Tienda demo\n", "app.py": "print('hola')\n"},
           "Initial commit", "Ana")
    commit(repo, {"config/settings.py": (
        "DEBUG = False\n"
        f"AWS_ACCESS_KEY_ID = '{FAKE['aws_id']}'\n"
        f"AWS_SECRET_ACCESS_KEY = '{FAKE['aws_secret']}'\n"
        f"DATABASE_URL = 'postgres://shop:{FAKE['db_pass']}@db.internal:5432/shop'\n"
    )}, "Add production settings", "Luis")
    commit(repo, {"scripts/deploy.sh": (
        "#!/bin/sh\n"
        f"export GITHUB_TOKEN={FAKE['github']}\n"
        f"curl -X POST -d 'deploy ok' {FAKE['slack']}\n"
    )}, "Add deploy script", "Ana")
    commit(repo, {"payments.py": f"stripe.api_key = \"{FAKE['stripe']}\"\n"},
           "Stripe integration", "Luis")
    # "Fix" the leaks: the secrets disappear from the working tree, not from history.
    commit(repo, {
        "config/settings.py": "import os\nDEBUG = False\nAWS_ACCESS_KEY_ID = os.environ['AWS_ACCESS_KEY_ID']\n"
                              "AWS_SECRET_ACCESS_KEY = os.environ['AWS_SECRET_ACCESS_KEY']\n"
                              "DATABASE_URL = os.environ['DATABASE_URL']\n",
        "scripts/deploy.sh": "#!/bin/sh\ncurl -X POST -d 'deploy ok' \"$SLACK_WEBHOOK\"\n",
        "payments.py": "import os\nstripe.api_key = os.environ['STRIPE_KEY']\n",
    }, "Move secrets to environment variables", "Ana")
    print(f"Repositorio de demo creado en {repo.resolve()}")


if __name__ == "__main__":
    main(*sys.argv[1:2])
