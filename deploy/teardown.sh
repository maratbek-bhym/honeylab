#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
read -r -p "Удалить ВСЕ данные ловушки на этом сервере? Введите УДАЛИТЬ: " answer
[ "$answer" = "УДАЛИТЬ" ] || { echo "Отменено"; exit 1; }
docker compose --profile ollama --profile analysis down -v --rmi local
echo "Контейнеры и тома удалены. Теперь удалите сам VPS в панели хостинга."
