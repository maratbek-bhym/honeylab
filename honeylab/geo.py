from __future__ import annotations

import gzip
import io
import logging
import os
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

log = logging.getLogger("honeylab.geo")
MAX_AGE_DAYS = 30


def geo_path() -> Path:
    return Path(os.environ.get("GEO_DB", "data/geo/country.mmdb"))


class Geo:
    def __init__(self, path: Path | None = None) -> None:
        import maxminddb

        path = path or geo_path()
        self.reader = maxminddb.open_database(str(path)) if path.exists() else None
        if self.reader is None:
            log.warning("нет базы геолокации %s, страны не определяются", path)

    def lookup(self, ip: str | None) -> tuple[str | None, str | None]:
        if not ip or self.reader is None:
            return None, None
        try:
            record = self.reader.get(ip) or {}
        except ValueError:
            return None, None
        country = record.get("country") or {}
        return country.get("iso_code"), (country.get("names") or {}).get("en")


def update(path: Path | None = None) -> bool:
    import httpx

    path = path or geo_path()
    if path.exists() and time.time() - path.stat().st_mtime < MAX_AGE_DAYS * 86400:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
    account = os.environ.get("MAXMIND_ACCOUNT_ID", "").strip()
    with httpx.Client(timeout=120, follow_redirects=True) as client:
        if key and account:
            response = client.get(
                "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download",
                params={"suffix": "tar.gz"},
                auth=(account, key),
            )
            response.raise_for_status()
            with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as tar:
                member = next(m for m in tar if m.name.endswith(".mmdb"))
                source = tar.extractfile(member)
                assert source is not None
                data = source.read()
        else:
            now = datetime.now(timezone.utc)
            previous = now.replace(day=1) - timedelta(days=1)
            for month in (now, previous):
                response = client.get(
                    f"https://download.db-ip.com/free/dbip-country-lite-{month:%Y-%m}.mmdb.gz"
                )
                if response.status_code == 200:
                    break
            response.raise_for_status()
            data = gzip.decompress(response.content)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)
    log.info("база геолокации обновлена: %s, %d КБ", path, len(data) // 1024)
    return True
