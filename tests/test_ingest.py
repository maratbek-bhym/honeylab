import json

from sqlalchemy import func, select

from honeylab import db, ingest, synth


def line(eventid, sid="s1", sec=0, **data):
    return json.dumps({
        "eventid": eventid, "session": sid, "timestamp": f"2026-01-01T00:00:{sec:02d}.000000Z",
        "src_ip": "192.0.2.1", "sensor": "t", **data,
    }) + "\n"


def one(engine, sid="s1"):
    with engine.connect() as conn:
        return conn.execute(
            select(db.sessions).where(db.sessions.c.session_id == sid)
        ).mappings().one()


def count(engine, table):
    with engine.connect() as conn:
        return conn.execute(select(func.count()).select_from(table)).scalar()


def test_incremental_session_across_reads_and_rotation(engine, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(line("cowrie.session.connect", protocol="ssh")
                   + line("cowrie.login.success", sec=1, username="root", password="x"))
    assert ingest.ingest_dir(engine, tmp_path) == 2
    assert one(engine)["ended_at"] is None

    with log.open("a") as f:
        f.write(line("cowrie.command.input", sec=2, input="ls") + '{"eventid": "cowr')
    assert ingest.ingest_dir(engine, tmp_path) == 1

    log.write_text(log.read_text().rsplit("\n", 1)[0] + "\n"
                   + line("cowrie.session.closed", sec=9, duration_ms=9000))
    log.rename(tmp_path / "cowrie.json.2026-01-01")
    log.write_text(line("cowrie.session.connect", sid="s2"))
    assert ingest.ingest_dir(engine, tmp_path) == 2
    assert ingest.ingest_dir(engine, tmp_path) == 0

    session = one(engine)
    assert session["login_success"] and session["duration_s"] == 9.0 and session["n_commands"] == 1
    assert count(engine, db.sessions) == 2 and count(engine, db.events) == 5


def test_hostile_input(engine, tmp_path):
    (tmp_path / "cowrie.json").write_text(
        line("cowrie.session.connect")
        + "это не JSON\n" + '{"no": "session"}\n' + "[1, 2]\n"
        + line("cowrie.command.input", sec=1, input="echo \x00 \ud800 '; DROP TABLE sessions;--")
        + line("cowrie.session.closed", sec=2, duration="2.5"),
        encoding="utf-8",
    )
    assert ingest.ingest_dir(engine, tmp_path) == 3
    assert one(engine)["duration_s"] == 2.5
    with engine.connect() as conn:
        text = conn.execute(select(db.commands.c.input)).scalar()
    assert "\x00" not in text and "DROP TABLE" in text


def test_llm_and_ab_events(engine, tmp_path):
    (tmp_path / "cowrie.json").write_text(
        line("cowrie.session.connect")
        + line("honeylab.ab.assign", ab_group="B")
        + line("cowrie.command.input", sec=1, input="foo")
        + line("honeylab.command.unknown", sec=1, input="foo")
        + line("honeylab.llm.response", sec=2, input="foo", status="llm", latency_ms=800)
        + line("cowrie.command.input", sec=3, input="./nofile")
        + line("cowrie.command.failed", sec=3, input="./nofile")
        + line("cowrie.session.closed", sec=4, duration_ms=4000)
    )
    ingest.ingest_dir(engine, tmp_path)
    session = one(engine)
    assert (session["ab_group"], session["n_unknown"], session["llm_wait_s"]) == ("B", 1, 0.8)


def test_synthetic_logs_are_marked(engine, tmp_path):
    events = synth.generate(tmp_path, n_sessions=40)
    assert ingest.ingest_dir(engine, tmp_path) == events
    assert count(engine, db.sessions) == 40
    with engine.connect() as conn:
        sensors = conn.execute(select(db.sessions.c.sensor).distinct()).scalars().all()
    assert sensors == ["synthetic-demo"]
