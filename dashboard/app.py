from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import pycountry
import streamlit as st
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from honeylab import db, digest, features
from honeylab.abtest import prepare
from honeylab.attack import load_result, session_techniques, techniques, title
from honeylab.export import best_clusters
from honeylab.report import METRIC_NAMES, num, p_value, pct

BLUE, ORANGE, GRAY = "#257de0", "#f47230", "#b5b5b2"
PALETTE = [BLUE, ORANGE, "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
SYMBOLS = ["circle", "square", "diamond", "triangle-up", "cross", "star", "hexagon", "x"]
SEQUENTIAL = [[0, "#eef5fd"], [0.35, "#9cc6f3"], [0.7, "#257de0"], [1, "#0c3f7a"]]
TACTICS = [
    "initial-access", "execution", "persistence", "privilege-escalation", "stealth",
    "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]

st.set_page_config(page_title="honeylab", page_icon="🍯", layout="wide")


@st.cache_resource
def engine():
    return db.get_engine()


@st.cache_data(ttl=60)
def load() -> dict:
    e = engine()
    df = features.load_sessions(e, with_commands_only=False)
    with e.connect() as conn:
        logins = pd.read_sql(
            select(db.login_attempts.c.username, db.login_attempts.c.password), conn
        )
        names = pd.read_sql(
            select(db.cluster_names).join(
                db.cluster_runs, db.cluster_runs.c.run == db.cluster_names.c.run
            ).where(db.cluster_runs.c.is_best), conn,
        )
        runs = pd.read_sql(select(db.cluster_runs), conn)
        calls = pd.read_sql(
            select(db.llm_calls.c.input, db.llm_calls.c.status, db.llm_calls.c.latency_ms,
                   db.llm_calls.c.output).order_by(db.llm_calls.c.id.desc()).limit(50), conn,
        )
    return {
        "df": df, "logins": logins, "clusters": best_clusters(e), "names": names, "runs": runs,
        "calls": calls, "techs": session_techniques(e), "ab": load_result(e, "ab_test"),
    }


def layout(fig: go.Figure, height: int = 340, **kw) -> go.Figure:
    fig.update_layout(
        height=height, margin={"l": 8, "r": 8, "t": 8, "b": 8}, paper_bgcolor="#ffffff",
        plot_bgcolor="#ffffff", font={"color": "#666666", "size": 12},
        hoverlabel={"bgcolor": "#ffffff", "font": {"color": "#191919"}}, **kw,
    )
    fig.update_xaxes(gridcolor="#ececea", zeroline=False)
    fig.update_yaxes(gridcolor="#ececea", zeroline=False)
    return fig


def show(fig: go.Figure) -> None:
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})


def bars(values: pd.Series) -> go.Figure:
    values = values.iloc[::-1]
    fig = go.Figure(go.Bar(
        x=values.values, y=[str(v) for v in values.index], orientation="h",
        marker={"color": BLUE, "cornerradius": 4}, text=values.values, textposition="outside",
        textfont={"color": "#191919"}, cliponaxis=False,
        hovertemplate="%{y}: %{x}<extra></extra>",
    ))
    fig.update_yaxes(type="category", showgrid=False)
    fig.update_xaxes(visible=False)
    return layout(fig, 300, bargap=0.35)


def world(df: pd.DataFrame) -> go.Figure:
    counts = df.groupby("country_code").size()
    iso3, names = [], []
    for code in counts.index:
        country = pycountry.countries.get(alpha_2=code)
        iso3.append(country.alpha_3 if country else None)
        names.append(country.name if country else code)
    fig = go.Figure(go.Choropleth(
        locations=iso3, z=counts.values, text=names, colorscale=SEQUENTIAL,
        marker_line_color="#ffffff", marker_line_width=0.5,
        colorbar={"thickness": 10, "len": 0.7, "title": "сессий"},
        hovertemplate="%{text}: %{z}<extra></extra>",
    ))
    fig.update_geos(showframe=False, showcoastlines=False, landcolor="#ececea", showland=True,
                    projection_type="natural earth", projection_rotation_lon=10,
                    bgcolor="#ffffff")
    return layout(fig)


def daily(df: pd.DataFrame) -> go.Figure:
    day = df["started_at"].dt.floor("D")
    total = df.groupby(day).size()
    ok = df[df["login_success"].astype(bool)].groupby(day).size().reindex(total.index, fill_value=0)
    fig = go.Figure()
    for name, series, color in (("Все сессии", total, BLUE), ("С успешным входом", ok, ORANGE)):
        fig.add_scatter(x=series.index, y=series.values, name=name, mode="lines+markers",
                        line={"color": color, "width": 2}, marker={"size": 7},
                        hovertemplate="%{y}")
    fig.update_yaxes(rangemode="tozero")
    return layout(fig, hovermode="x unified", legend={"orientation": "h", "y": 1.1})


def cluster_map(points: pd.DataFrame, names: pd.DataFrame) -> go.Figure:
    fig = go.Figure()
    order = names.sort_values("size", ascending=False)["label"].tolist()
    noise = points[points["label"] < 0]
    if len(noise):
        fig.add_scatter(x=noise["x"], y=noise["y"], mode="markers", name="шум",
                        marker={"color": "#d9d9d6", "size": 5}, hoverinfo="skip")
    for rank, label in enumerate(order):
        part = points[points["label"] == label]
        top = rank < len(PALETTE)
        fig.add_scatter(
            x=part["x"], y=part["y"], mode="markers", name=f"{label}",
            marker={"color": PALETTE[rank] if top else GRAY, "size": 8,
                    "symbol": SYMBOLS[rank] if top else "circle",
                    "line": {"color": "#ffffff", "width": 1}},
            hovertemplate=f"Кластер {label}: {part['name'].iloc[0]}<extra></extra>",
        )
        fig.add_annotation(x=part["x"].median(), y=part["y"].median(), text=f"<b>{label}</b>",
                           showarrow=False, font={"color": "#191919", "size": 13},
                           bgcolor="rgba(255,255,255,0.85)", borderpad=2)
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return layout(fig, 430, showlegend=False)


def attack_heatmap(techs: dict[str, set[str]], clusters: pd.DataFrame) -> go.Figure:
    rows = [(sid, t) for sid, found in techs.items() for t in found]
    long = pd.DataFrame(rows, columns=["session_id", "technique"]).merge(
        clusters[["session_id", "label"]], on="session_id"
    )
    long = long[long["label"] >= 0]
    sizes = clusters[clusters["label"] >= 0].groupby("label").size()
    table = long.groupby(["technique", "label"]).size().unstack(fill_value=0)
    table = table.reindex(columns=sizes.index, fill_value=0) / sizes
    top = long["technique"].value_counts().head(18).index

    def tactic(t: str) -> int:
        return min((TACTICS.index(x) for x in techniques()[t]["tactics"] if x in TACTICS),
                   default=99)

    table = table.loc[sorted(top, key=lambda t: (tactic(t), t), reverse=True)]
    fig = go.Figure(go.Heatmap(
        z=table.values * 100, x=[str(c) for c in table.columns], y=[title(t) for t in table.index],
        colorscale=SEQUENTIAL, zmin=0, zmax=100, xgap=2, ygap=2,
        colorbar={"thickness": 10, "ticksuffix": " %"},
        hovertemplate="Кластер %{x}<br>%{y}<br>%{z:.0f} % сессий<extra></extra>",
    ))
    fig.update_xaxes(title="кластер", type="category", showgrid=False)
    fig.update_yaxes(showgrid=False)
    return layout(fig, 480)


def ecdf(df: pd.DataFrame, column: str, label: str) -> go.Figure:
    fig = go.Figure()
    for group, name, color in (("A", "A — обычный Cowrie", BLUE), ("B", "B — с LLM", ORANGE)):
        values = df.loc[df["ab_group"] == group, column].sort_values().to_numpy(float)
        if len(values):
            share = 100 * (1 - pd.Series(range(len(values))) / len(values))
            fig.add_scatter(x=values, y=share, name=name, mode="lines",
                            line={"color": color, "width": 2, "shape": "hv"},
                            hovertemplate="%{y:.0f} % сессий больше %{x:.1f}")
    fig.update_xaxes(title=label, type="log")
    fig.update_yaxes(title="доля сессий больше, %", range=[0, 102])
    return layout(fig, 320, legend={"orientation": "h", "y": 1.12})


def ab_panel(df: pd.DataFrame, ab: dict | None) -> None:
    st.subheader("A/B-эксперимент: удерживает ли LLM атакующих дольше")
    if not ab:
        st.info("Эксперимент ещё не посчитан: запустите `python -m honeylab ab`.")
        return
    choices = {"Все сессии": "all", "С незнакомой командой": "triggered",
               "Одна сессия на IP": "one_per_ip"}
    part = ab[choices[st.radio("Выборка", list(choices), horizontal=True)]]
    if "tests" not in part:
        st.warning(part["note"])
        return
    rows = []
    for key, t in part["tests"].items():
        share = key == "aborted"
        rows.append({
            "Метрика": METRIC_NAMES[key],
            f"A (n={part['n_a']})": pct(t["share_a"]) if share else num(t["median_a"], 1),
            f"B (n={part['n_b']})": pct(t["share_b"]) if share else num(t["median_b"], 1),
            "p (Холм)": p_value(t["p_holm"]),
            "Вывод": "различие значимо" if t["significant"] else "различие не доказано",
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.caption("Медианы; для доли — процент. Mann–Whitney U и точный тест Фишера, α = 0,05. "
               "Графики ниже — по всем сессиям эксперимента.")
    exp = prepare(df)
    left, right = st.columns(2)
    with left:
        show(ecdf(exp[exp["duration_net_s"] > 0], "duration_net_s",
                  "длительность без ожидания LLM, с"))
    with right:
        show(ecdf(exp, "n_commands", "число команд"))


@st.cache_data(ttl=60)
def daily_digest() -> dict:
    return digest.collect(engine())


data = load()
df, clusters, names = data["df"], data["clusters"], data["names"]
st.title("SSH-ловушка: кто атакует и как")
if df.empty:
    st.info("В базе пока нет завершённых сессий.")
    st.stop()
if features.is_synthetic(df):
    st.error("СИНТЕТИЧЕСКИЕ ДАННЫЕ для отладки. Это не реальные атаки.", icon="⚠️")
else:
    sensors = ", ".join(sorted(df["sensor"].dropna().unique()))
    st.success(
        f"Реальные атаки, собранные ловушкой ({sensors}) "
        f"с {df['started_at'].min():%d.%m.%Y %H:%M} UTC.", icon="✅",
    )

day = daily_digest()
st.subheader(f"За последние 24 часа (до {day['now']:%d.%m %H:%M} UTC)")
dcells = st.columns(5)
dcells[0].metric("Сессий", f"{day['sessions']:,}".replace(",", " "))
dcells[1].metric("Успешных входов", f"{day['logins']:,}".replace(",", " "))
dcells[2].metric("Сессий с командами", f"{day['with_commands']:,}".replace(",", " "))
dcells[3].metric("Уникальных IP", day["ips"])
dcells[4].metric("Загруженных файлов", day["downloads"])
st.caption(
    f"Страны: {digest.fmt_top(day['top_countries'])} · "
    f"Логины: {digest.fmt_top(day['top_users'])} · "
    f"Пароли: {digest.fmt_top(day['top_passwords'])}"
)

st.subheader("За всё время")
llm = (data["ab"] or {}).get("llm") or {}
cells = st.columns(6)
cells[0].metric("Сессий всего", f"{len(df):,}".replace(",", " "))
cells[1].metric("Успешных входов", int(df["login_success"].astype(bool).sum()),
                help="Цель проекта — не менее 500")
cells[2].metric("Уникальных IP", df["src_ip"].nunique())
cells[3].metric("Загруженных файлов", int(df["n_downloads"].sum()),
                help="Хранятся в архиве с паролем и не запускаются")
cells[4].metric("Кластеров поведения", len(names) or "—")
cells[5].metric("Ответ LLM, p95", f"{llm['p95_ms']:.0f} мс" if llm.get("n_calls") else "—",
                help="Требование — не более 2000 мс")
st.caption("Данные обновляются каждую минуту (требование ТЗ — не реже раза в час); анализ ATT&CK и кластеров — каждые 3 часа.")

left, right = st.columns(2)
with left:
    st.subheader("Откуда атакуют")
    if df["country_code"].notna().any():
        show(world(df))
    else:
        st.info("Страны не определены: нет базы геолокации.")
with right:
    st.subheader("Сессии по дням")
    show(daily(df))

left, right = st.columns(2)
with left:
    st.subheader("Топ логинов")
    show(bars(data["logins"]["username"].value_counts().head(10)))
with right:
    st.subheader("Топ паролей")
    show(bars(data["logins"]["password"].value_counts().head(10)))

if names.empty:
    st.info("Кластеры ещё не посчитаны: запустите `python -m honeylab analyze`.")
else:
    left, right = st.columns([5, 6])
    with left:
        st.subheader("Карта кластеров (UMAP)")
        show(cluster_map(clusters, names))
        st.caption("Точка — сессия, номер — кластер. Расстояния между группами условны.")
    with right:
        st.subheader("Техники ATT&CK по кластерам")
        show(attack_heatmap(data["techs"], clusters))
    table = names.sort_values("size", ascending=False)[["label", "size", "name", "example"]]
    st.dataframe(table.rename(columns={"label": "Кластер", "size": "Сессий", "name": "Название",
                                       "example": "Типичный сценарий"}),
                 hide_index=True, width="stretch")
    with st.expander("Сравнение алгоритмов кластеризации"):
        st.dataframe(data["runs"].sort_values("score", ascending=False)[
            ["run", "n_clusters", "noise_share", "silhouette", "davies_bouldin", "score"]
        ].round(3), hide_index=True, width="stretch")

left, right = st.columns([3, 2])
with left:
    ab_panel(df, data["ab"])
with right:
    st.subheader("Ответ LLM на незнакомые команды")
    answered = data["calls"][data["calls"]["status"].isin(["llm", "cache"])]
    if answered.empty:
        st.info("Ответов LLM пока нет: модуль работает в группе B (AB_MODE=ab или all).")
    else:
        lines = []
        for row in answered.head(4).itertuples():
            output = "\n".join(str(row.output or "").splitlines()[:6])
            lines.append(f"root@shop-db-02:~# {row.input}\n{output}".rstrip())
        st.code("\n".join(lines), language="text")
        st.caption("Последние ответы модуля; полный журнал — ниже.")
    if not data["calls"].empty:
        with st.expander("Журнал вызовов LLM (статус, задержка)"):
            st.dataframe(data["calls"], hide_index=True, width="stretch")
