from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd
from sqlalchemy import Engine, select

from honeylab import db, features
from honeylab.attack import load_result, session_techniques, title

METRIC_NAMES = {
    "duration_net_s": "Длительность без ожидания LLM, с",
    "n_commands": "Число команд",
    "aborted": "Доля прерванных после проверочной команды",
}


def num(value: Any, digits: int = 2) -> str:
    return "—" if value is None else f"{value:.{digits}f}".replace(".", ",")


def pct(value: Any) -> str:
    return "—" if value is None else num(100 * value, 1) + " %"


def p_value(value: float) -> str:
    return "< 0,001" if value < 0.001 else num(value, 3)


def overview(df: pd.DataFrame) -> list[str]:
    start, end = df["started_at"].min(), df["started_at"].max()
    rows = [
        ("Период", f"{start:%d.%m.%Y} — {end:%d.%m.%Y} "
                   f"({num((end - start).total_seconds() / 86400, 1)} дн.)"),
        ("Всего сессий", len(df)),
        ("Сессий с успешным входом (цель ≥ 500)", int(df["login_success"].astype(bool).sum())),
        ("Сессий с командами", int((df["n_commands"] > 0).sum())),
        ("Уникальных IP", df["src_ip"].nunique()),
        ("Стран", df["country_code"].nunique()),
        ("Команд", int(df["n_commands"].sum())),
        ("из них незнакомых Cowrie", int(df["n_unknown"].sum())),
        ("Загруженных файлов", int(df["n_downloads"].sum())),
    ]
    return ["| Показатель | Значение |", "|---|---|", *(f"| {k} | {v} |" for k, v in rows)]


def clusters(engine: Engine) -> list[str]:
    r, n = db.cluster_runs, db.cluster_names
    with engine.connect() as conn:
        runs = conn.execute(select(r).order_by(r.c.score.desc())).mappings().all()
        names = conn.execute(
            select(n).join(r, r.c.run == n.c.run).where(r.c.is_best).order_by(n.c.size.desc())
        ).mappings().all()
    if not runs:
        return ["Кластеризация ещё не запускалась."]
    out = ["| Решение | Параметры | Кластеров | Шум | Silhouette | Davies–Bouldin | Score |",
           "|---|---|---|---|---|---|---|"]
    for row in runs:
        params = ", ".join(f"{k}={v}" for k, v in row["params"].items())
        name = f"**{row['run']}** (выбрано)" if row["is_best"] else row["run"]
        out.append(
            f"| {name} | {params} | {row['n_clusters']} | {pct(row['noise_share'])} | "
            f"{num(row['silhouette'], 3)} | {num(row['davies_bouldin'], 3)} | "
            f"{num(row['score'], 3)} |"
        )
    out += ["", "| Кластер | Сессий | Название | Частые техники |", "|---|---|---|---|"]
    for row in names:
        top = ", ".join(f"{t} ({pct(s)})" for t, s in list(row["techniques"].items())[:4])
        name = row["name"].replace("<", "&lt;").replace("|", "/")
        out.append(f"| {row['label']} | {row['size']} | {name} | {top or '—'} |")
    return out


def attack(engine: Engine) -> list[str]:
    out: list[str] = []
    coverage = load_result(engine, "attack_coverage")
    if coverage:
        out += [f"Правил: {coverage['n_rules']} техник. Покрыто команд правилами: "
                f"{pct(coverage['covered_by_rules'])}, дополнительно LLM: "
                f"{pct(coverage['covered_by_llm'])}. Уникальных команд: "
                f"{coverage['commands_unique']}.", ""]
        techs = session_techniques(engine)
        counts = pd.Series([t for s in techs.values() for t in s]).value_counts()
        out += ["| Техника | Сессий | Доля сессий с командами |", "|---|---|---|"]
        out += [f"| {title(t)} | {c} | {pct(c / len(techs))} |" for t, c in counts.head(20).items()]
        out.append("")
    labeling = load_result(engine, "labeling")
    if not labeling:
        return [*out, "Ручная разметка ещё не оценена."]
    a = labeling["agreement"]
    out.append(
        f"Ручная разметка: {a['n_sessions']} сессий, полное совпадение {pct(a['exact_match'])}, "
        f"Cohen's kappa {num(a['kappa_pooled'])} (общая), {num(a['kappa_macro'])} "
        "(средняя по техникам)."
    )
    if "quality" in labeling:
        q = labeling["quality"]["micro"]
        out += ["", f"Авторазметка против эталона: precision {num(q['precision'])}, "
                    f"recall {num(q['recall'])}, F1 {num(q['f1'])} (micro)."]
    return out


def compare_table(part: dict[str, Any]) -> list[str]:
    head = f"Сессий: A — {part['n_a']}, B — {part['n_b']}."
    if "tests" not in part:
        return [f"{head} Внимание: {part['note']}."]
    out = [head, "", "| Метрика | A | B | Эффект | p | p (Холм) | Значимо |",
           "|---|---|---|---|---|---|---|"]
    for key, t in part["tests"].items():
        if key == "aborted":
            a, b = pct(t["share_a"]), pct(t["share_b"])
            effect = num(100 * (t["share_b"] - t["share_a"]), 1) + " п. п."
        else:
            a, b = num(t["median_a"], 1), num(t["median_b"], 1)
            effect = "r = " + num(t["rank_biserial"])
        out.append(f"| {METRIC_NAMES[key]} | {a} | {b} | {effect} | {p_value(t['p'])} | "
                   f"{p_value(t['p_holm'])} | {'да' if t['significant'] else 'нет'} |")
    return out


def experiment(engine: Engine) -> list[str]:
    ab = load_result(engine, "ab_test")
    if not ab:
        return ["Тест ещё не запускался."]
    out = [f"Длительность: {num(ab['days'], 1)} дн. Проверка деления 50/50: "
           f"p = {p_value(ab['split_check_p'])}.", "",
           "Для длительности и числа команд показаны медианы; r — ранговая бисериальная "
           "корреляция (> 0 — в B больше).", ""]
    for key, name in (("all", "Все сессии"), ("triggered", "Сессии с незнакомой командой"),
                      ("one_per_ip", "Одна сессия на IP (проверка устойчивости)")):
        out += [f"### {name}", "", *compare_table(ab[key]), ""]
    llm = ab["llm"]
    if llm["n_calls"]:
        shares = ", ".join(f"{k} {pct(v)}" for k, v in llm["status_share"].items())
        out += ["### Работа LLM-модуля", "",
                f"Вызовов: {llm['n_calls']} ({shares}). Задержка: p50 {num(llm['p50_ms'], 0)} мс, "
                f"p95 {num(llm['p95_ms'], 0)} мс; не дольше 2 с — {pct(llm['within_2s'])} "
                "(требование ≥ 95 %)."]
    return out


def render(engine: Engine) -> str:
    df = features.load_sessions(engine, with_commands_only=False)
    if df.empty:
        raise SystemExit("В базе нет завершённых сессий")
    out = ["# Результаты (сгенерировано `python -m honeylab results`)", "",
           f"Дата: {datetime.now(timezone.utc):%d.%m.%Y %H:%M} UTC", ""]
    if features.is_synthetic(df):
        out += ["> ⚠️ **СИНТЕТИЧЕСКИЕ ДАННЫЕ.** Эти числа проверяют работу конвейера. "
                "Переносить их в отчёт как результаты исследования нельзя.", ""]
    out += ["## 1. Данные", "", *overview(df), "", "## 2. Кластеризация", "", *clusters(engine),
            "", "## 3. MITRE ATT&CK", "", *attack(engine),
            "", "## 4. A/B-эксперимент", "", *experiment(engine)]
    return "\n".join(out).rstrip() + "\n"
