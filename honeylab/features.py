from __future__ import annotations

import numpy as np
import pandas as pd
from sqlalchemy import Engine, select

from honeylab import SEED, db

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
N_COMPONENTS = 30


def load_sessions(engine: Engine, *, with_commands_only: bool = True) -> pd.DataFrame:
    with engine.connect() as conn:
        df = pd.read_sql(select(db.sessions).where(db.sessions.c.ended_at.is_not(None)), conn)
        cmds = pd.read_sql(
            select(db.commands.c.session_id, db.commands.c.normalized, db.commands.c.ts)
            .order_by(db.commands.c.session_id, db.commands.c.seq),
            conn,
        )
    for col in ("started_at", "ended_at"):
        df[col] = pd.to_datetime(df[col], utc=True)
    cmds["ts"] = pd.to_datetime(cmds["ts"], utc=True)
    scripts = cmds.groupby("session_id")["normalized"].agg(list).to_dict()
    cmds["gap"] = cmds.groupby("session_id")["ts"].diff().dt.total_seconds()
    gaps = cmds.groupby("session_id")["gap"].mean().to_dict()
    df["commands"] = [scripts.get(s, []) for s in df["session_id"]]
    df["mean_gap"] = [float(gaps.get(s, 0.0)) for s in df["session_id"]]
    df["mean_gap"] = df["mean_gap"].fillna(0.0)
    if with_commands_only:
        df = df[df["commands"].str.len() > 0]
    return df.sort_values(["started_at", "session_id"]).reset_index(drop=True)


def is_synthetic(df: pd.DataFrame) -> bool:
    return bool(df["sensor"].fillna("").str.startswith("synthetic").any())


def numeric_features(df: pd.DataFrame) -> np.ndarray:
    n = df["commands"].str.len().to_numpy()
    duration = (df["duration_s"].fillna(0) - df["llm_wait_s"]).clip(lower=0)
    table = pd.DataFrame({
        "log_duration": np.log1p(duration),
        "log_commands": np.log1p(n),
        "unique_share": [len(set(c)) / len(c) for c in df["commands"]],
        "unknown_share": df["n_unknown"].to_numpy() / n,
        "log_downloads": np.log1p(df["n_downloads"]),
        "log_logins": np.log1p(df["n_login_attempts"]),
        "log_gap": np.log1p(df["mean_gap"]),
        "log_cmd_len": [np.log1p(np.mean([len(x) for x in c])) for c in df["commands"]],
        "url_share": [np.mean(["<URL>" in x for x in c]) for c in df["commands"]],
    }).astype(float)
    std = table.std(ddof=0).replace(0, 1)
    return ((table - table.mean()) / std).to_numpy()


def documents(df: pd.DataFrame) -> list[str]:
    return ["\n".join(c) for c in df["commands"]]


def _reduce(matrix) -> np.ndarray:
    from sklearn.decomposition import TruncatedSVD

    k = max(1, min(N_COMPONENTS, min(matrix.shape) - 1))
    return TruncatedSVD(k, random_state=SEED).fit_transform(matrix)


def _combine(text: np.ndarray, numeric: np.ndarray) -> np.ndarray:
    def unit(x: np.ndarray) -> np.ndarray:
        x = x - x.mean(axis=0)
        total = np.sqrt((x**2).sum(axis=1).mean())
        return x / total if total else x

    return np.hstack([unit(text), unit(numeric) * np.sqrt(0.5)])


def tfidf_space(df: pd.DataFrame) -> np.ndarray:
    from sklearn.feature_extraction.text import TfidfVectorizer

    vectorizer = TfidfVectorizer(
        token_pattern=r"<[A-Z]+>|[\w./+-]+", lowercase=False, ngram_range=(1, 2),
        min_df=2 if len(df) >= 50 else 1, max_features=5000, sublinear_tf=True,
    )
    return _combine(_reduce(vectorizer.fit_transform(documents(df))), numeric_features(df))


def embedding_space(df: pd.DataFrame) -> np.ndarray:
    from sentence_transformers import SentenceTransformer

    docs = documents(df)
    unique = sorted(set(docs))
    model = SentenceTransformer(EMBEDDING_MODEL, device="cpu")
    vectors = np.asarray(model.encode(unique, batch_size=64, normalize_embeddings=True))
    index = {d: i for i, d in enumerate(unique)}
    return _combine(_reduce(vectors[[index[d] for d in docs]]), numeric_features(df))
