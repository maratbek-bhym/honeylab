from __future__ import annotations

import logging
from collections import Counter
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import Engine, delete, insert

from honeylab import SEED, db, features
from honeylab.attack import session_techniques, title

log = logging.getLogger("honeylab.cluster")
MIN_SESSIONS = 30
MAX_CLUSTERS = 15


def metrics(space: np.ndarray, labels: np.ndarray) -> dict[str, Any]:
    from sklearn.metrics import davies_bouldin_score, silhouette_score

    core = labels >= 0
    n_clusters = len(set(labels[core].tolist()))
    out: dict[str, Any] = {
        "n_clusters": n_clusters, "noise_share": float(1 - core.mean()),
        "silhouette": None, "davies_bouldin": None, "score": None,
    }
    if 2 <= n_clusters < core.sum():
        out["silhouette"] = float(silhouette_score(space[core], labels[core]))
        out["davies_bouldin"] = float(davies_bouldin_score(space[core], labels[core]))
        out["score"] = out["silhouette"] * (1 - out["noise_share"])
    return out


def kmeans_grid(space: np.ndarray) -> list[dict[str, Any]]:
    from sklearn.cluster import KMeans

    distinct = len(np.unique(space.round(6), axis=0))
    out = []
    for k in range(2, min(MAX_CLUSTERS, distinct - 1) + 1):
        labels = KMeans(k, n_init=10, random_state=SEED).fit_predict(space)
        out.append({"params": {"k": k}, "labels": labels, **metrics(space, labels)})
    return out


def hdbscan_grid(space: np.ndarray) -> list[dict[str, Any]]:
    import hdbscan

    n, out = len(space), []
    for size in sorted({max(5, round(n * share)) for share in (0.01, 0.02, 0.03, 0.05, 0.08)}):
        for min_samples in (3, 10):
            labels = hdbscan.HDBSCAN(
                min_cluster_size=size, min_samples=min_samples, core_dist_n_jobs=1
            ).fit_predict(space)
            out.append({
                "params": {"min_cluster_size": size, "min_samples": min_samples},
                "labels": labels, **metrics(space, labels),
            })
    return out


def best(grid: list[dict[str, Any]]) -> dict[str, Any] | None:
    valid = [g for g in grid if g["score"] is not None and g["n_clusters"] <= MAX_CLUSTERS]
    return max(valid, key=lambda g: g["score"]) if valid else None


def umap_2d(space: np.ndarray) -> np.ndarray:
    import umap

    return umap.UMAP(
        n_components=2, n_neighbors=min(30, len(space) - 1), min_dist=0.15,
        random_state=SEED, n_jobs=1, compatibility_layout=True,
    ).fit_transform(space)


def topic_words(docs: list[str], labels: np.ndarray) -> dict[int, list[str]]:
    from bertopic import BERTopic
    from bertopic.backend import BaseEmbedder
    from bertopic.cluster import BaseCluster
    from bertopic.dimensionality import BaseDimensionalityReduction
    from bertopic.vectorizers import ClassTfidfTransformer
    from sklearn.feature_extraction.text import CountVectorizer

    model = BERTopic(
        embedding_model=BaseEmbedder(),
        umap_model=BaseDimensionalityReduction(),
        hdbscan_model=BaseCluster(),
        vectorizer_model=CountVectorizer(
            token_pattern=r"<[A-Z]+>|[A-Za-z_][\w.+-]{2,}", lowercase=False
        ),
        ctfidf_model=ClassTfidfTransformer(reduce_frequent_words=True),
    )
    topics, _ = model.fit_transform(docs, embeddings=np.zeros((len(docs), 2)), y=labels)
    mapping = {int(old): int(new) for old, new in zip(labels, topics, strict=True)}
    return {
        old: [w for w, weight in (model.get_topic(new) or []) if w and weight > 0][:6]
        for old, new in mapping.items() if old >= 0
    }


def describe(
    df: pd.DataFrame, labels: np.ndarray, techs: dict[str, set[str]]
) -> list[dict[str, Any]]:
    docs = features.documents(df)
    words = topic_words(docs, labels)
    sets = [techs.get(s, set()) for s in df["session_id"]]
    overall = Counter(t for s in sets for t in s)
    out = []
    for label in sorted({int(x) for x in labels if x >= 0}):
        idx = np.flatnonzero(labels == label)
        counts = Counter(t for i in idx for t in sets[i])
        share = {t: c / len(idx) for t, c in counts.items()}

        def lift(t: str, share: dict[str, float] = share) -> float:
            return share[t] * (share[t] - overall[t] / len(df))

        top = sorted((t for t in share if share[t] >= 0.4), key=lambda t: (-lift(t), t))[:2]
        keywords = words.get(label, [])
        head = " + ".join(title(t).split(" ", 1)[1] for t in top) or "Без явной техники"
        out.append({
            "label": label,
            "name": f"{head} ({', '.join(keywords[:3])})" if keywords else head,
            "size": len(idx),
            "keywords": ", ".join(keywords),
            "techniques": {t: round(v, 3) for t, v in sorted(share.items(), key=lambda x: -x[1])},
            "example": Counter(docs[i] for i in idx).most_common(1)[0][0][:2000],
        })
    return out


def run(engine: Engine) -> pd.DataFrame:
    df = features.load_sessions(engine)
    if len(df) < MIN_SESSIONS:
        raise SystemExit(f"Сессий с командами {len(df)}, для кластеризации нужно ≥ {MIN_SESSIONS}")
    techs = session_techniques(engine)
    spaces = {"tfidf": features.tfidf_space(df), "embed": features.embedding_space(df)}
    found: list[dict[str, Any]] = []
    for rep, space in spaces.items():
        for algo, grid in (("kmeans", kmeans_grid(space)), ("hdbscan", hdbscan_grid(space))):
            choice = best(grid)
            if choice is None:
                log.warning("%s-%s: нет решения с 2–%d кластерами", rep, algo, MAX_CLUSTERS)
                continue
            found.append({
                "run": f"{rep}-{algo}", "representation": rep, "algorithm": algo, **choice,
            })
    if not found:
        raise SystemExit("Ни один алгоритм не нашёл от 2 кластеров")
    winner = max(found, key=lambda f: f["score"])
    layout = {rep: umap_2d(space) for rep, space in spaces.items()}
    columns = ("run", "representation", "algorithm", "params", "n_clusters", "noise_share",
               "silhouette", "davies_bouldin", "score")
    with engine.begin() as conn:
        for table in (db.cluster_runs, db.cluster_sessions, db.cluster_names):
            conn.execute(delete(table))
        for f in found:
            conn.execute(insert(db.cluster_runs).values(
                n_sessions=len(df), is_best=f is winner, **{k: f[k] for k in columns}
            ))
            conn.execute(insert(db.cluster_sessions), [
                {"run": f["run"], "session_id": s, "label": int(lab), "x": float(x), "y": float(y)}
                for s, lab, (x, y) in zip(
                    df["session_id"], f["labels"], layout[f["representation"]], strict=True
                )
            ])
            conn.execute(insert(db.cluster_names), [
                {"run": f["run"], **d} for d in describe(df, f["labels"], techs)
            ])
    table = pd.DataFrame([{k: f[k] for k in columns} for f in found])
    return table.sort_values("score", ascending=False).reset_index(drop=True)
