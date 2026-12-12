from __future__ import annotations

import logging
import os
import time
from pathlib import Path

log = logging.getLogger("honeylab.monitor")


def send_telegram(text: str) -> bool:
    import httpx

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat:
        log.warning("Telegram не настроен, сообщение не отправлено: %s", text)
        return False
    try:
        response = httpx.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": text},
            timeout=20,
        )
        response.raise_for_status()
    except httpx.HTTPError as e:
        log.error("Telegram недоступен: %s", type(e).__name__)
        return False
    return True


class Watchdog:
    def __init__(self, log_dir: Path, max_silence_h: float = 6.0, send=send_telegram) -> None:
        self.log_dir = log_dir
        self.max_silence = max_silence_h * 3600
        self.send = send
        self.started = time.time()
        self.alerted = False

    def check(self, now: float | None = None) -> None:
        now = now or time.time()
        newest = max(
            (p.stat().st_mtime for p in self.log_dir.glob("cowrie.json*")), default=self.started
        )
        silence = now - newest
        if silence > self.max_silence and not self.alerted:
            self.alerted = self.send(
                f"⚠️ honeylab: Cowrie не пишет логи {silence / 3600:.1f} ч. "
                "Проверьте docker compose ps и docker compose logs cowrie."
            )
        elif silence <= self.max_silence and self.alerted:
            self.send("✅ honeylab: логи снова пишутся.")
            self.alerted = False
