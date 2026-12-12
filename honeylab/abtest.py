from __future__ import annotations

import re
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats
from sqlalchemy import Engine, select

from honeylab import SEED, db, features
from honeylab.attack import save_result

ALPHA = 0.05
MIN_GROUP = 10

_PROBE = re.compile(
    r"^(uname|whoami|id|w|who|hostname|uptime|nproc|lscpu|free|df|ifconfig|ip|ps|top|ls|pwd|"
    r"which|lspci|dmidecode|hostnamectl|systemctl|echo|busybox|/bin/busybox|"
    r"cat\s+/proc/\S+|cat\s+/etc/(os-release|issue|\S+-release)|history|last|mount)(?![\w-])"
)


def is_probe(command: str) -> bool:
    parts = [p.strip() for p in re.split(r"&&|\|\||;", command) if p.strip()]
    return bool(parts) and all(_PROBE.match(p) for p in parts)


def prepare(df: pd.DataFrame) -> pd.DataFrame:
    df = df[df["ab_group"].isin(["A", "B"]) & (df["commands"].str.len() > 0)].copy()
    df["duration_net_s"] = (df["duration_s"] - df["llm_wait_s"]).clip(lower=0)
    df["aborted"] = [is_probe(c[-1]) for c in df["commands"]]
    return df


def mann_whitney(a: np.ndarray, b: np.ndarray) -> dict[str, Any]:
    u, p = stats.mannwhitneyu(b, a, alternative="two-sided")
    rng = np.random.default_rng(SEED)
    diffs = [
        np.median(rng.choice(b, len(b))) - np.median(rng.choice(a, len(a))) for _ in range(2000)
    ]
    low, high = np.percentile(diffs, [2.5, 97.5])
    return {
        "median_a": float(np.median(a)), "median_b": float(np.median(b)),
        "mean_a": float(np.mean(a)), "mean_b": float(np.mean(b)),
        "median_diff_ci95": [float(low), float(high)],
        "rank_biserial": float(2 * u / (len(a) * len(b)) - 1),
        "u": float(u), "p": float(p),
    }


def proportions(a: np.ndarray, b: np.ndarray) -> dict[str, Any]:
    table = [[int(a.sum()), int((~a).sum())], [int(b.sum()), int((~b).sum())]]
    _, p = stats.fisher_exact(table)
    return {"share_a": float(a.mean()), "share_b": float(b.mean()), "p": float(p)}


def holm(tests: dict[str, dict[str, Any]]) -> None:
    previous = 0.0
    for rank, key in enumerate(sorted(tests, key=lambda k: tests[k]["p"])):
        previous = max(previous, min(1.0, tests[key]["p"] * (len(tests) - rank)))
        tests[key]["p_holm"] = previous
        tests[key]["significant"] = previous < ALPHA


def compare(df: pd.DataFrame) -> dict[str, Any]:
    a, b = df[df["ab_group"] == "A"], df[df["ab_group"] == "B"]
    out: dict[str, Any] = {"n_a": len(a), "n_b": len(b)}
    if min(len(a), len(b)) < MIN_GROUP:
        out["note"] = f"в одной из групп меньше {MIN_GROUP} сессий, тест не проводился"
        return out

    def column(name: str, kind: type) -> tuple[np.ndarray, np.ndarray]:
        return a[name].to_numpy(kind), b[name].to_numpy(kind)

    tests = {
        "duration_net_s": mann_whitney(*column("duration_net_s", float)),
        "n_commands": mann_whitney(*column("n_commands", float)),
        "aborted": proportions(*column("aborted", bool)),
    }
    holm(tests)
    out["tests"] = tests
    out["duration_raw_s"] = mann_whitney(*column("duration_s", float))
    return out


def llm_stats(engine: Engine) -> dict[str, Any]:
    c = db.llm_calls.c
    with engine.connect() as conn:
        calls = pd.read_sql(select(c.status, c.reason, c.latency_ms), conn)
    if calls.empty:
        return {"n_calls": 0}
    failed = calls.loc[calls["status"] == "fallback", "reason"].fillna("").value_counts()
    return {
        "n_calls": len(calls),
        "p50_ms": float(calls["latency_ms"].quantile(0.5)),
        "p95_ms": float(calls["latency_ms"].quantile(0.95)),
        "within_2s": float((calls["latency_ms"] <= 2000).mean()),
        "status_share": {
            str(k): float(v) for k, v in calls["status"].value_counts(normalize=True).items()
        },
        "fallback_reasons": {str(k): int(v) for k, v in failed.items()},
    }


def run(engine: Engine) -> dict[str, Any]:
    df = prepare(features.load_sessions(engine))
    if df.empty:
        raise SystemExit("Нет сессий с назначенной группой: A/B-эксперимент не запускался")
    n_a, n_b = (int((df["ab_group"] == g).sum()) for g in "AB")
    start, end = df["started_at"].min(), df["started_at"].max()
    result: dict[str, Any] = {
        "from": start.isoformat(), "to": end.isoformat(),
        "days": round((end - start).total_seconds() / 86400, 1),
        "split_check_p": float(stats.binomtest(n_a, n_a + n_b, 0.5).pvalue),
        "all": compare(df),
        "triggered": compare(df[df["n_unknown"] > 0]),
        "one_per_ip": compare(df.sort_values("started_at").drop_duplicates("src_ip")),
        "llm": llm_stats(engine),
    }
    save_result(engine, "ab_test", result)
    return result
