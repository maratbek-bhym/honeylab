from __future__ import annotations

import hashlib
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Engine, insert, select, update

from honeylab import db

log = logging.getLogger("honeylab.quarantine")
MIN_AGE_S = 600


def archive_downloads(engine: Engine, downloads: Path, archive_dir: Path, password: str) -> int:
    import pyzipper

    if not password:
        log.warning("QUARANTINE_PASSWORD не задан, карантин не работает")
        return 0
    if not downloads.is_dir():
        return 0
    archive_dir.mkdir(parents=True, exist_ok=True)
    done = 0
    for path in sorted(downloads.iterdir()):
        if path.is_symlink() or not path.is_file() or path.name.startswith("."):
            continue
        if time.time() - path.stat().st_mtime < MIN_AGE_S:
            continue
        data = path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        target = archive_dir / f"{sha256}.zip"
        if not target.exists():
            tmp = target.with_suffix(".tmp")
            with pyzipper.AESZipFile(
                tmp, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
            ) as z:
                z.setpassword(password.encode())
                z.writestr(sha256, data)
            os.chmod(tmp, 0o400)
            tmp.replace(target)
        with engine.begin() as conn:
            known = conn.execute(
                select(db.artifacts.c.sha256).where(db.artifacts.c.sha256 == sha256)
            ).scalar()
            if known is None:
                conn.execute(insert(db.artifacts).values(
                    sha256=sha256, size=len(data), archived_at=datetime.now(timezone.utc)
                ))
        path.unlink()
        done += 1
    if done:
        log.info("в карантин перемещено файлов: %d", done)
    return done


def check_virustotal(engine: Engine, limit: int = 4) -> int:
    import httpx

    key = os.environ.get("VT_API_KEY", "").strip()
    if not key:
        return 0
    table, done = db.artifacts, 0
    with engine.connect() as conn:
        hashes = conn.execute(
            select(table.c.sha256).where(table.c.vt_checked_at.is_(None)).limit(limit)
        ).scalars().all()
    for sha256 in hashes:
        response = httpx.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": key}, timeout=30,
        )
        values = {"vt_checked_at": datetime.now(timezone.utc)}
        if response.status_code == 200:
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            values |= {"vt_malicious": stats["malicious"], "vt_total": sum(stats.values())}
        elif response.status_code != 404:
            log.warning("VirusTotal ответил %d", response.status_code)
            break
        with engine.begin() as conn:
            conn.execute(update(table).where(table.c.sha256 == sha256).values(**values))
        done += 1
    return done
