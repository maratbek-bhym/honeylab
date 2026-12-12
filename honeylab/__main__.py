from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("honeylab")


def env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def worker(interval: int) -> None:
    from honeylab import db, digest, geo, ingest, monitor, quarantine
    from honeylab.secrets import secret

    engine = db.get_engine()
    logs = env_path("COWRIE_LOG_DIR", "data/logs")
    downloads = env_path("COWRIE_DOWNLOADS", "data/downloads")
    archive = env_path("QUARANTINE_DIR", "data/quarantine")
    password = secret("QUARANTINE_PASSWORD")
    watchdog = monitor.Watchdog(logs, float(os.environ.get("ALERT_SILENCE_HOURS", "6")))
    daily = digest.DailyDigest(engine)
    steps: list[tuple[str, Callable[[], object]]] = [
        ("геобаза", geo.update),
        ("загрузка", lambda: ingest.ingest_dir(engine, logs, geo.Geo())),
        ("карантин", lambda: quarantine.archive_downloads(engine, downloads, archive, password)),
        ("virustotal", lambda: quarantine.check_virustotal(engine)),
        ("сторож", watchdog.check),
        ("сводка", daily.check),
    ]
    while True:
        for name, step in steps:
            try:
                step()
            except Exception:
                log.exception("шаг «%s» завершился ошибкой", name)
        env_path("HEARTBEAT", "/tmp/honeylab-worker").touch()
        time.sleep(interval)


def show(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="honeylab")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("worker", help="фоновый процесс на сервере")
    p.add_argument("--interval", type=int, default=600, help="секунд между проходами")
    p = sub.add_parser("ingest", help="разово загрузить логи")
    p.add_argument("--logs", type=Path, default=env_path("COWRIE_LOG_DIR", "data/logs"))
    sub.add_parser("attack", help="разметить команды техниками ATT&CK")
    sub.add_parser("cluster", help="кластеризация и сравнение алгоритмов")
    sub.add_parser("ab", help="статистика A/B-эксперимента")
    sub.add_parser("analyze", help="attack + cluster + ab")
    p = sub.add_parser("label", help="ручная разметка")
    p.add_argument("action", choices=["sample", "merge", "evaluate"])
    p.add_argument("--dir", type=Path, default=Path("labeling"))
    p.add_argument("-n", type=int, default=100)
    p = sub.add_parser("export", help="анонимизированный датасет")
    p.add_argument("--out", type=Path, default=Path("data/dataset"))
    p = sub.add_parser("digest", help="сводка за последние сутки (--send — в Telegram)")
    p.add_argument("--hours", type=int, default=24)
    p.add_argument("--send", action="store_true")
    p = sub.add_parser("results", help="сводка результатов в Markdown")
    p.add_argument("--out", type=Path, default=Path("results/RESULTS.md"))
    p = sub.add_parser("synth", help="синтетические логи для отладки (не реальные атаки)")
    p.add_argument("--out", type=Path, default=Path("data/synthetic"))
    p.add_argument("-n", type=int, default=1500)
    p.add_argument("--ab-effect", type=float, default=0.0)
    p = sub.add_parser("attack-sync", help="пересобрать справочник ATT&CK из STIX")
    p.add_argument("stix", type=Path)
    return parser


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    for name in ("httpx", "httpx2"):
        logging.getLogger(name).setLevel(logging.WARNING)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args()

    if args.cmd == "worker":
        worker(args.interval)
        return
    if args.cmd == "synth":
        from honeylab import synth

        print("Событий:", synth.generate(args.out, n_sessions=args.n, ab_effect=args.ab_effect))
        return
    if args.cmd == "attack-sync":
        from honeylab import attack

        out = Path(__file__).parent / "data" / "attack_techniques.csv"
        print("Техник:", attack.build_reference(args.stix, out))
        return

    from honeylab import db

    engine = db.get_engine()
    if args.cmd == "ingest":
        from honeylab import geo, ingest

        print("Событий:", ingest.ingest_dir(engine, args.logs, geo.Geo()))
    if args.cmd in ("attack", "analyze"):
        from honeylab import attack
        from honeylab.llm.providers import make_provider

        show(attack.label_commands(engine, make_provider(fast=False)))
    if args.cmd in ("cluster", "analyze"):
        from honeylab import cluster

        print(cluster.run(engine).to_string())
    if args.cmd in ("ab", "analyze"):
        from honeylab import abtest

        show(abtest.run(engine))
    if args.cmd == "label":
        from honeylab import labeling

        if args.action == "sample":
            print("Сессий в выборке:", labeling.sample(engine, args.dir, args.n))
        elif args.action == "merge":
            agreed, disputed = labeling.merge(args.dir)
            print(f"Совпало {agreed}, спорных {disputed}: замените «?» в gold.csv")
        else:
            show(labeling.evaluate(engine, args.dir))
    if args.cmd == "export":
        from honeylab import export

        print("Сессий:", export.run(engine, args.out))
    if args.cmd == "digest":
        from honeylab import digest, monitor

        text = digest.render(digest.collect(engine, args.hours))
        print(text)
        if args.send and not monitor.send_telegram(text):
            raise SystemExit("Не отправлено: проверьте TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID")
    if args.cmd == "results":
        from honeylab import report

        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report.render(engine), encoding="utf-8")
        print(args.out)


if __name__ == "__main__":
    main()
