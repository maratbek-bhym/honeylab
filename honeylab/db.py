from __future__ import annotations

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Engine,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
)
from sqlalchemy.dialects.postgresql import JSONB

metadata = MetaData()
_Id = BigInteger().with_variant(Integer, "sqlite")
_Json = JSON().with_variant(JSONB(), "postgresql")
_Ts = DateTime(timezone=True)


def _session_fk() -> Column:
    return Column(
        "session_id", String(64), ForeignKey("sessions.session_id", ondelete="CASCADE"),
        nullable=False, index=True,
    )


ingest_files = Table(
    "ingest_files", metadata,
    Column("fingerprint", String(64), primary_key=True),
    Column("path", Text, nullable=False),
    Column("offset", BigInteger, nullable=False),
    Column("updated_at", _Ts, nullable=False),
)

events = Table(
    "events", metadata,
    Column("id", _Id, primary_key=True, autoincrement=True),
    Column("session_id", String(64), nullable=False, index=True),
    Column("ts", _Ts, nullable=False),
    Column("eventid", String(64), nullable=False),
    Column("data", _Json, nullable=False),
)

sessions = Table(
    "sessions", metadata,
    Column("session_id", String(64), primary_key=True),
    Column("sensor", String(64)),
    Column("protocol", String(16)),
    Column("src_ip", String(45), index=True),
    Column("country_code", String(2)),
    Column("country", String(80)),
    Column("started_at", _Ts, nullable=False, index=True),
    Column("ended_at", _Ts),
    Column("duration_s", Float),
    Column("client_version", Text),
    Column("hassh", String(64)),
    Column("login_success", Boolean, nullable=False),
    Column("username", Text),
    Column("password", Text),
    Column("n_login_attempts", Integer, nullable=False),
    Column("n_commands", Integer, nullable=False),
    Column("n_unknown", Integer, nullable=False),
    Column("n_downloads", Integer, nullable=False),
    Column("ab_group", String(1)),
    Column("llm_wait_s", Float, nullable=False),
)

login_attempts = Table(
    "login_attempts", metadata,
    Column("id", _Id, primary_key=True, autoincrement=True),
    _session_fk(),
    Column("ts", _Ts, nullable=False),
    Column("username", Text),
    Column("password", Text),
    Column("success", Boolean, nullable=False),
)

commands = Table(
    "commands", metadata,
    Column("id", _Id, primary_key=True, autoincrement=True),
    _session_fk(),
    Column("seq", Integer, nullable=False),
    Column("ts", _Ts, nullable=False),
    Column("input", Text, nullable=False),
    Column("normalized", Text, nullable=False),
    Column("norm_hash", String(64), nullable=False),
    Column("unknown", Boolean, nullable=False),
    Index("ix_commands_session_seq", "session_id", "seq"),
)

downloads = Table(
    "downloads", metadata,
    Column("id", _Id, primary_key=True, autoincrement=True),
    _session_fk(),
    Column("ts", _Ts, nullable=False),
    Column("kind", String(16), nullable=False),
    Column("url", Text),
    Column("sha256", String(64), index=True),
)

llm_calls = Table(
    "llm_calls", metadata,
    Column("id", _Id, primary_key=True, autoincrement=True),
    _session_fk(),
    Column("ts", _Ts, nullable=False),
    Column("input", Text),
    Column("status", String(16), nullable=False),
    Column("reason", Text),
    Column("latency_ms", Integer, nullable=False),
    Column("output", Text),
)

artifacts = Table(
    "artifacts", metadata,
    Column("sha256", String(64), primary_key=True),
    Column("size", BigInteger, nullable=False),
    Column("archived_at", _Ts, nullable=False),
    Column("vt_malicious", Integer),
    Column("vt_total", Integer),
    Column("vt_checked_at", _Ts),
)


command_techniques = Table(
    "command_techniques", metadata,
    Column("norm_hash", String(64), primary_key=True),
    Column("technique", String(16), primary_key=True),
    Column("source", String(8), nullable=False),
    Column("normalized", Text, nullable=False),
)

cluster_runs = Table(
    "cluster_runs", metadata,
    Column("run", String(32), primary_key=True),
    Column("representation", String(16), nullable=False),
    Column("algorithm", String(16), nullable=False),
    Column("params", _Json, nullable=False),
    Column("n_sessions", Integer, nullable=False),
    Column("n_clusters", Integer, nullable=False),
    Column("noise_share", Float, nullable=False),
    Column("silhouette", Float),
    Column("davies_bouldin", Float),
    Column("score", Float),
    Column("is_best", Boolean, nullable=False),
)

cluster_sessions = Table(
    "cluster_sessions", metadata,
    Column("run", String(32), primary_key=True),
    Column("session_id", String(64), primary_key=True),
    Column("label", Integer, nullable=False),
    Column("x", Float, nullable=False),
    Column("y", Float, nullable=False),
)

cluster_names = Table(
    "cluster_names", metadata,
    Column("run", String(32), primary_key=True),
    Column("label", Integer, primary_key=True),
    Column("name", Text, nullable=False),
    Column("size", Integer, nullable=False),
    Column("keywords", Text, nullable=False),
    Column("techniques", _Json, nullable=False),
    Column("example", Text, nullable=False),
)

results = Table(
    "results", metadata,
    Column("key", String(32), primary_key=True),
    Column("value", _Json, nullable=False),
    Column("updated_at", _Ts, nullable=False),
)


def get_engine(url: str | None = None) -> Engine:
    from honeylab.secrets import database_url

    url = url or database_url()
    if not url:
        raise SystemExit("Не задана переменная DATABASE_URL (или POSTGRES_HOST и пароль)")
    engine = create_engine(url, pool_pre_ping=True)
    if engine.dialect.name == "sqlite":
        from sqlalchemy import event

        @event.listens_for(engine, "connect")
        def _fk(conn, _record):
            conn.execute("PRAGMA foreign_keys=ON")

    metadata.create_all(engine)
    return engine
