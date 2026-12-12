#!/bin/bash
# Показать секреты, созданные службой init. Сохраните их в менеджер паролей:
# без quarantine_password не открыть архивы образцов, без anon_salt не
# воспроизвести псевдонимы датасета.
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose run --rm --no-deps --entrypoint sh init -c \
    'for f in /run/secrets/*; do printf "%s=%s\n" "$(basename "$f")" "$(cat "$f")"; done'
