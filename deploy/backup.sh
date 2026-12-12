#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p data/backup
file="data/backup/honeylab_$(date -u +%Y%m%d_%H%M).dump"
docker compose exec -T db pg_dump -U honeylab -Fc honeylab > "$file"
ls -lh "$file"
