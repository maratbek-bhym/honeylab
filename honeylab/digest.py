"""Сводка за сутки: текст для Telegram и команды `python -m honeylab digest`.

Worker раз в проход вызывает DailyDigest.check(): один раз в сутки, начиная с часа
DIGEST_HOUR_UTC, сводка за последние 24 часа уходит в Telegram. Дата последней
отправки хранится в таблице results, поэтому перезапуск worker не даёт дубля.
"""
from __future__ import annotations

import logging
import os
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Engine, delete, distinct, func, insert, select

from honeylab import db

log = logging.getLogger("honeylab.digest")
STATE_KEY = "digest_sent"


def _top(conn: Any, column: Any, *where: Any, limit: int = 3) -> list[tuple[Any, int]]:
    query = (
        select(column, func.count().label("n")).where(column.is_not(None), *where)
        .group_by(column).order_by(func.count().desc(), column).limit(limit)
    )
    return [(value, n) for value, n in conn.execute(query)]


def collect(engine: Engine, hours: int = 24, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    s, la, c = db.sessions.c, db.login_attempts.c, db.commands.c
    with engine.connect() as conn:
        day = conn.execute(
            select(
                func.count(),
                func.count().filter(s.login_success),
                func.count().filter(s.n_commands > 0),
                func.count(distinct(s.src_ip)),
                func.count(distinct(s.country_code)),
                func.coalesce(func.sum(s.n_downloads), 0),
            ).where(s.started_at >= since)
        ).one()
        total = conn.execute(
            select(func.count(), func.count().filter(s.login_success), func.min(s.started_at))
        ).one()
        return {
            "since": since, "now": now, "hours": hours,
            "sessions": day[0], "logins": day[1], "with_commands": day[2],
            "ips": day[3], "countries": day[4], "downloads": int(day[5]),
            "total_sessions": total[0], "total_logins": total[1], "first": total[2],
            "top_countries": _top(conn, s.country, s.started_at >= since),
            "top_users": _top(conn, la.username, la.ts >= since),
            "top_passwords": _top(conn, la.password, la.ts >= since),
            "top_commands": _top(conn, c.normalized, c.ts >= since),
        }


def fmt_top(items: list[tuple[Any, int]], width: int = 40) -> str:
    if not items:
        return "—"
    out = []
    for value, n in items:
        text = str(value).replace("\n", " ")
        out.append(f"{text[:width] + '…' if len(text) > width else text} ({n})")
    return ", ".join(out)


def render(d: dict[str, Any]) -> str:
    first = d["first"]
    first_s = f"{first:%d.%m %H:%M} UTC" if first else "—"
    return "\n".join([
        f"🍯 honeylab: сводка за {d['hours']} ч (до {d['now']:%d.%m %H:%M} UTC)",
        "",
        f"Сессий: {d['sessions']}",
        f"Успешных входов: {d['logins']}",
        f"Сессий с командами: {d['with_commands']}",
        f"Уникальных IP: {d['ips']}, стран: {d['countries']}",
        f"Загруженных файлов: {d['downloads']}",
        "",
        f"Страны: {fmt_top(d['top_countries'])}",
        f"Логины: {fmt_top(d['top_users'])}",
        f"Пароли: {fmt_top(d['top_passwords'])}",
        f"Команды: {fmt_top(d['top_commands'])}",
        "",
        f"Всего с начала сбора ({first_s}): {d['total_sessions']} сессий, "
        f"{d['total_logins']} входов (цель ТЗ — 500).",
    ])


def telegram_configured() -> bool:
    return bool(os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
                and os.environ.get("TELEGRAM_CHAT_ID", "").strip())


class DailyDigest:
    def __init__(
        self, engine: Engine, hour_utc: int | None = None,
        send: Callable[[str], bool] | None = None,
    ) -> None:
        from honeylab.monitor import send_telegram

        self.engine = engine
        self.hour = int(os.environ.get("DIGEST_HOUR_UTC", "4")) if hour_utc is None else hour_utc
        self.send = send or send_telegram
        self.custom_sender = send is not None
        self.warned = False

    def _last_sent(self) -> str | None:
        with self.engine.connect() as conn:
            value = conn.execute(
                select(db.results.c.value).where(db.results.c.key == STATE_KEY)
            ).scalar()
        return (value or {}).get("date")

    def _mark_sent(self, today: str, now: datetime) -> None:
        with self.engine.begin() as conn:
            conn.execute(delete(db.results).where(db.results.c.key == STATE_KEY))
            conn.execute(insert(db.results).values(
                key=STATE_KEY, value={"date": today}, updated_at=now
            ))

    def check(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        if now.hour < self.hour:
            return False
        if not self.custom_sender and not telegram_configured():
            if not self.warned:
                log.info("Telegram не настроен, суточная сводка не отправляется")
                self.warned = True
            return False
        today = now.date().isoformat()
        if self._last_sent() == today:
            return False
        if not self.send(render(collect(self.engine, now=now))):
            return False
        self._mark_sent(today, now)
        log.info("суточная сводка отправлена")
        return True
