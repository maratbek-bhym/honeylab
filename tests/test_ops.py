import os
import time

import pytest
from sqlalchemy import create_mock_engine, select

from honeylab import db, monitor, quarantine


def test_watchdog_alerts_once_and_recovers(tmp_path):
    sent = []
    log = tmp_path / "cowrie.json"
    log.write_text("x")
    dog = monitor.Watchdog(tmp_path, 6, send=lambda text: sent.append(text) or True)
    now = time.time()
    dog.check(now + 5 * 3600)
    assert not sent
    dog.check(now + 7 * 3600)
    dog.check(now + 8 * 3600)
    assert len(sent) == 1
    os.utime(log, (now + 9 * 3600, now + 9 * 3600))
    dog.check(now + 9 * 3600)
    assert len(sent) == 2 and not dog.alerted


def test_watchdog_retries_when_telegram_is_down(tmp_path):
    dog = monitor.Watchdog(tmp_path, 6, send=lambda text: False)
    dog.check(time.time() + 7 * 3600)
    assert not dog.alerted


def test_quarantine(engine, tmp_path):
    pyzipper = pytest.importorskip("pyzipper")
    downloads, archive = tmp_path / "dl", tmp_path / "q"
    downloads.mkdir()
    sample, fresh = downloads / "sample", downloads / "fresh"
    sample.write_bytes(b"harmless test bytes")
    fresh.write_bytes(b"still being written")
    old = time.time() - 3600
    os.utime(sample, (old, old))

    assert quarantine.archive_downloads(engine, downloads, archive, "") == 0
    assert sample.exists()
    assert quarantine.archive_downloads(engine, downloads, archive, "pw") == 1
    assert not sample.exists() and fresh.exists()
    with engine.connect() as conn:
        sha = conn.execute(select(db.artifacts.c.sha256)).scalar()
    with pyzipper.AESZipFile(archive / f"{sha}.zip") as z:
        with pytest.raises(RuntimeError):
            z.read(sha)
        z.setpassword(b"pw")
        assert z.read(sha) == b"harmless test bytes"


def test_schema_compiles_for_postgres():
    ddl = []
    mock = create_mock_engine("postgresql+psycopg://", lambda s, *a, **k: ddl.append(
        str(s.compile(dialect=mock.dialect))))
    db.metadata.create_all(mock, checkfirst=False)
    text = "\n".join(ddl)
    assert "JSONB" in text and "TIMESTAMP WITH TIME ZONE" in text and "BIGSERIAL" in text


def _digest_engine(engine):
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import insert

    now = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
    base = dict(
        sensor="honeylab-01", protocol="ssh", country_code="DE", country="Germany",
        duration_s=5.0, n_login_attempts=1, n_commands=1, n_unknown=0, n_downloads=0,
        llm_wait_s=0.0,
    )
    rows = [
        dict(base, session_id="new1", src_ip="10.0.0.1", started_at=now - timedelta(hours=1),
             ended_at=now, login_success=True),
        dict(base, session_id="new2", src_ip="10.0.0.2", started_at=now - timedelta(hours=2),
             ended_at=now, login_success=False, n_commands=0),
        dict(base, session_id="old", src_ip="10.0.0.3", started_at=now - timedelta(days=2),
             ended_at=now - timedelta(days=2), login_success=True),
    ]
    with engine.begin() as conn:
        conn.execute(insert(db.sessions), rows)
        conn.execute(insert(db.login_attempts), [
            {"session_id": "new1", "ts": now - timedelta(hours=1), "username": "root",
             "password": "123456", "success": True},
        ])
    return now


def test_digest_counts_last_24_hours(engine):
    from honeylab import digest

    now = _digest_engine(engine)
    d = digest.collect(engine, now=now)
    assert (d["sessions"], d["logins"], d["with_commands"], d["ips"]) == (2, 1, 1, 2)
    assert (d["total_sessions"], d["total_logins"]) == (3, 2)
    assert d["top_passwords"] == [("123456", 1)]
    text = digest.render(d)
    assert "Сессий: 2" in text and "Успешных входов: 1" in text and "123456 (1)" in text


def test_daily_digest_sends_once_per_day(engine):
    from datetime import timedelta

    from honeylab import digest

    now = _digest_engine(engine)
    sent = []
    daily = digest.DailyDigest(engine, hour_utc=4, send=lambda t: sent.append(t) or True)
    assert not daily.check(now.replace(hour=3))
    assert daily.check(now)
    assert not daily.check(now + timedelta(hours=5))
    again = digest.DailyDigest(engine, hour_utc=4, send=lambda t: sent.append(t) or True)
    assert not again.check(now + timedelta(hours=6))
    assert again.check(now + timedelta(days=1))
    assert len(sent) == 2


def test_daily_digest_retries_when_telegram_fails(engine):
    from honeylab import digest

    now = _digest_engine(engine)
    calls = []
    daily = digest.DailyDigest(engine, hour_utc=4, send=lambda t: calls.append(t) and False)
    assert not daily.check(now)
    assert not daily.check(now)
    assert len(calls) == 2
