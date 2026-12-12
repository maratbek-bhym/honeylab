from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

import pandas as pd
from sqlalchemy import Engine, select

from honeylab import db, features
from honeylab.attack import session_techniques
from honeylab.normalize import normalize
from honeylab.secrets import secret

FIELDS = {
    "session": "псевдоним сессии: HMAC-SHA256 от id, 16 знаков",
    "source": "псевдоним IP-адреса: HMAC-SHA256, 16 знаков; одинаков для всех сессий адреса",
    "country_code": "страна источника, ISO 3166-1 alpha-2",
    "started_at": "начало сессии, UTC, округлено вниз до часа",
    "duration_s": "длительность сессии, секунды",
    "llm_wait_s": "сколько из неё сессия ждала ответов LLM, секунды",
    "login_success": "был ли успешный вход",
    "username": "логин успешного входа (нормализован)",
    "password": "пароль успешного входа (нормализован)",
    "client_version": "строка версии SSH-клиента (нормализована)",
    "n_login_attempts": "число попыток входа",
    "n_commands": "число введённых строк команд",
    "n_unknown": "из них с командами, которых Cowrie не знает",
    "n_downloads": "число загруженных файлов",
    "commands": "нормализованные команды через перевод строки; <IP>, <URL>, <HASH>, <KEY>",
    "techniques": "техники ATT&CK (авторазметка) через «;»",
    "ab_group": "A — обычный Cowrie, B — с LLM, пусто — вне эксперимента",
    "cluster": "номер кластера лучшего решения, -1 — шум, пусто — нет команд",
    "cluster_name": "название кластера",
    "synthetic": "True — данные сгенерированы для отладки, это не реальные атаки",
}


def best_clusters(engine: Engine) -> pd.DataFrame:
    s, r, n = db.cluster_sessions, db.cluster_runs, db.cluster_names
    query = (
        select(s.c.session_id, s.c.label, s.c.x, s.c.y, n.c.name)
        .join(r, r.c.run == s.c.run)
        .outerjoin(n, (n.c.run == s.c.run) & (n.c.label == s.c.label))
        .where(r.c.is_best)
    )
    with engine.connect() as conn:
        return pd.read_sql(query, conn)


def dataset(engine: Engine, salt: str) -> pd.DataFrame:
    def alias(value: str | None) -> str:
        return hmac.new(salt.encode(), str(value).encode(), hashlib.sha256).hexdigest()[:16]

    def scrub(value: object) -> str | None:
        return normalize(value) if isinstance(value, str) else None

    df = features.load_sessions(engine, with_commands_only=False)
    techs = session_techniques(engine)
    clusters = best_clusters(engine).set_index("session_id")
    out = pd.DataFrame({
        "session": df["session_id"].map(alias),
        "source": df["src_ip"].map(alias),
        "started_at": df["started_at"].dt.floor("h"),
        "duration_s": df["duration_s"].round(1),
        "llm_wait_s": df["llm_wait_s"].round(2),
        "login_success": df["login_success"].astype(bool),
        "commands": df["commands"].str.join("\n"),
        "techniques": [";".join(sorted(techs.get(s, ()))) for s in df["session_id"]],
        "cluster": df["session_id"].map(clusters["label"]).astype("Int64"),
        "cluster_name": df["session_id"].map(clusters["name"]),
        "synthetic": df["sensor"].fillna("").str.startswith("synthetic"),
    })
    for col in ("username", "password", "client_version"):
        out[col] = [scrub(v) for v in df[col]]
    for col in ("country_code", "n_login_attempts", "n_commands", "n_unknown", "n_downloads",
                "ab_group"):
        out[col] = df[col]
    return out[list(FIELDS)]


def run(engine: Engine, folder: Path) -> int:
    salt = secret("ANON_SALT")
    if len(salt) < 16:
        raise SystemExit("ANON_SALT (в .env или в томе secrets) должен быть случайной строкой от 16 символов")
    df = dataset(engine, salt)
    folder.mkdir(parents=True, exist_ok=True)
    df.to_parquet(folder / "sessions.parquet", index=False)
    df.to_csv(folder / "sessions.csv", index=False)
    lines = ["# Датасет сессий SSH-ловушки", "",
             f"Строк: {len(df)}. Одна строка — одна сессия.", ""]
    if df["synthetic"].any():
        lines += ["**Внимание: есть синтетические данные, это не реальные атаки.**", ""]
    lines += ["| Поле | Описание |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in FIELDS.items()]
    (folder / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(df)
