"""Секреты: из переменной окружения или из файла, созданного службой init.

ТЗ требует развёртывания через `docker compose up` без ручных шагов, поэтому .env
необязателен: при первом запуске служба init генерирует случайные пароли в том
`secrets`. Значение из .env, если задано, имеет приоритет.
"""
from __future__ import annotations

import os
from pathlib import Path

SECRETS_DIR = Path(os.environ.get("SECRETS_DIR", "/run/secrets"))


def secret(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        return value
    path = SECRETS_DIR / name.lower()
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def database_url() -> str | None:
    url = os.environ.get("DATABASE_URL", "").strip()
    if url:
        return url
    host = os.environ.get("POSTGRES_HOST", "").strip()
    password = secret("POSTGRES_PASSWORD")
    if host and password:
        return f"postgresql+psycopg://honeylab:{password}@{host}:5432/honeylab"
    return None
