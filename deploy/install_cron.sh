#!/bin/bash
# Ставит cron-задачу: анализ каждые 3 часа, журнал — /var/log/honeylab-analyze.log.
# Запускать от root на сервере: bash deploy/install_cron.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cat > /etc/cron.d/honeylab <<CRON
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
15 */3 * * * root bash $DIR/deploy/auto_analyze.sh >> /var/log/honeylab-analyze.log 2>&1
CRON
chmod 644 /etc/cron.d/honeylab
echo "cron установлен: анализ в 00:15, 03:15, 06:15 … UTC; журнал /var/log/honeylab-analyze.log"
