from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import Connection, Engine, delete, insert, select, update

from honeylab import db
from honeylab.geo import Geo
from honeylab.normalize import normalize, text_hash

log = logging.getLogger("honeylab.ingest")
BATCH_BYTES = 8 * 1024 * 1024


def clean(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def parse_ts(text: str) -> datetime:
    ts = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def parse_lines(chunk: bytes) -> Iterator[dict[str, Any]]:
    for line in chunk.split(b"\n"):
        if not line.strip():
            continue
        try:
            raw = clean(json.loads(line))
            yield {
                "session_id": str(raw["session"])[:64],
                "ts": parse_ts(raw["timestamp"]),
                "eventid": str(raw["eventid"])[:64],
                "data": raw,
            }
        except (ValueError, KeyError, TypeError) as e:
            log.warning("строка лога пропущена: %r", e)


def build_session(rows: Iterable[dict[str, Any]], geo: Geo | None = None) -> dict[str, Any] | None:
    rows = sorted(rows, key=lambda r: r["ts"])
    if not rows:
        return None
    first = rows[0]["data"]
    session: dict[str, Any] = {
        "session_id": rows[0]["session_id"],
        "sensor": first.get("sensor"),
        "protocol": None,
        "src_ip": None,
        "country_code": None,
        "country": None,
        "started_at": rows[0]["ts"],
        "ended_at": None,
        "duration_s": None,
        "client_version": None,
        "hassh": None,
        "login_success": False,
        "username": None,
        "password": None,
        "ab_group": None,
        "llm_wait_s": 0.0,
    }
    logins: list[dict[str, Any]] = []
    cmds: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    for row in rows:
        data, ts, eventid = row["data"], row["ts"], row["eventid"]
        session["src_ip"] = session["src_ip"] or data.get("src_ip")
        if eventid == "cowrie.session.connect":
            session["protocol"] = data.get("protocol")
            session["started_at"] = ts
            session["country_code"] = data.get("demo_country_code")
            session["country"] = data.get("demo_country")
        elif eventid == "cowrie.client.version":
            session["client_version"] = str(data.get("version", ""))[:500]
        elif eventid == "cowrie.client.kex":
            session["hassh"] = data.get("hassh")
        elif eventid in ("cowrie.login.success", "cowrie.login.failed"):
            ok = eventid.endswith("success")
            logins.append({
                "ts": ts, "username": data.get("username"),
                "password": data.get("password"), "success": ok,
            })
            if ok:
                session.update(
                    login_success=True, username=data.get("username"),
                    password=data.get("password"),
                )
        elif eventid == "cowrie.command.input":
            text = str(data.get("input", ""))
            if text.strip():
                norm = normalize(text)
                cmds.append({
                    "seq": len(cmds), "ts": ts, "input": text, "normalized": norm,
                    "norm_hash": text_hash(norm), "unknown": False,
                })
        elif eventid == "honeylab.command.unknown":
            if cmds:
                cmds[-1]["unknown"] = True
        elif eventid.startswith("cowrie.session.file_"):
            kind = {"file_download": "download", "file_upload": "upload"}.get(
                eventid.removeprefix("cowrie.session."), "failed"
            )
            files.append({
                "ts": ts, "kind": kind, "url": data.get("url"), "sha256": data.get("shasum"),
            })
        elif eventid == "honeylab.ab.assign":
            session["ab_group"] = data.get("ab_group")
        elif eventid == "honeylab.llm.response":
            latency = int(data.get("latency_ms", 0))
            session["llm_wait_s"] += latency / 1000
            calls.append({
                "ts": ts, "input": data.get("input"), "status": data.get("status", ""),
                "reason": data.get("reason"), "latency_ms": latency, "output": data.get("output"),
            })
        elif eventid == "cowrie.session.closed":
            session["ended_at"] = ts
            if data.get("duration_ms") is not None:
                session["duration_s"] = float(data["duration_ms"]) / 1000
            else:
                session["duration_s"] = float(
                    data.get("duration", (ts - session["started_at"]).total_seconds())
                )
    if geo and not session["country_code"]:
        session["country_code"], session["country"] = geo.lookup(session["src_ip"])
    session.update(
        n_login_attempts=len(logins),
        n_commands=len(cmds),
        n_unknown=sum(c["unknown"] for c in cmds),
        n_downloads=sum(f["kind"] != "failed" for f in files),
    )
    return {"session": session, "logins": logins, "commands": cmds, "files": files, "calls": calls}


def rebuild(conn: Connection, session_ids: Iterable[str], geo: Geo | None) -> None:
    ids = sorted(session_ids)
    for start in range(0, len(ids), 500):
        part = ids[start : start + 500]
        grouped: dict[str, list[dict[str, Any]]] = {}
        query = select(db.events).where(db.events.c.session_id.in_(part)).order_by(db.events.c.id)
        for row in conn.execute(query).mappings():
            grouped.setdefault(row["session_id"], []).append(dict(row))
        for table in (db.login_attempts, db.commands, db.downloads, db.llm_calls, db.sessions):
            conn.execute(delete(table).where(table.c.session_id.in_(part)))
        built = [s for rows in grouped.values() if (s := build_session(rows, geo))]
        if not built:
            continue
        conn.execute(insert(db.sessions), [s["session"] for s in built])
        for key, table in (
            ("logins", db.login_attempts), ("commands", db.commands),
            ("files", db.downloads), ("calls", db.llm_calls),
        ):
            rows_ = [
                {"session_id": s["session"]["session_id"], **r} for s in built for r in s[key]
            ]
            if rows_:
                conn.execute(insert(table), rows_)


def ingest_file(engine: Engine, path: Path, geo: Geo | None) -> int:
    total = 0
    with path.open("rb") as f:
        first = f.readline()
        if not first.endswith(b"\n"):
            return 0
        fingerprint = hashlib.sha256(first).hexdigest()
        while True:
            with engine.begin() as conn:
                table = db.ingest_files
                offset = conn.execute(
                    select(table.c.offset).where(table.c.fingerprint == fingerprint)
                ).scalar()
                f.seek(offset or 0)
                chunk = f.read(BATCH_BYTES)
                end = chunk.rfind(b"\n") + 1
                if end == 0 and len(chunk) == BATCH_BYTES:
                    chunk += f.readline()
                    end = chunk.rfind(b"\n") + 1
                if end == 0:
                    return total
                rows = list(parse_lines(chunk[:end]))
                if rows:
                    conn.execute(insert(db.events), rows)
                    rebuild(conn, {r["session_id"] for r in rows}, geo)
                values = {
                    "path": str(path), "offset": (offset or 0) + end,
                    "updated_at": datetime.now(timezone.utc),
                }
                if offset is None:
                    conn.execute(insert(table).values(fingerprint=fingerprint, **values))
                else:
                    conn.execute(
                        update(table).where(table.c.fingerprint == fingerprint).values(**values)
                    )
                total += len(rows)


def ingest_dir(engine: Engine, log_dir: Path, geo: Geo | None = None) -> int:
    total = 0
    for path in sorted(log_dir.glob("cowrie.json*"), key=lambda p: (p.suffix == ".json", p.name)):
        total += ingest_file(engine, path, geo)
    if total:
        log.info("загружено событий: %d", total)
    return total
