#!/bin/bash
# Периодический анализ (запускается cron'ом, см. deploy/install_cron.sh):
# ATT&CK-разметка, кластеризация, A/B-статистика и results/RESULTS.md.
# Каждый шаг независим: пока данных мало, cluster и ab честно отказываются
# («нужно ≥ 30 сессий», «A/B не запускался»), остальные всё равно выполняются.
set -u
cd "$(dirname "$0")/.."
exec 9>/tmp/honeylab-analyze.lock
flock -n 9 || { echo "предыдущий анализ ещё идёт, пропуск"; exit 0; }

echo "== $(date -u '+%F %T') UTC"
for step in attack cluster ab results; do
    echo "-- $step"
    docker compose --profile analysis run --rm -T analysis "$step" 2>&1 | tail -25
done
echo "== готово $(date -u '+%F %T') UTC"
