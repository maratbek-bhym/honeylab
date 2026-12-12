#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -e .env ]; then
    echo ".env уже есть, ничего не меняю"
    exit 0
fi
umask 077
secret() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(secret)/" \
    -e "s/^QUARANTINE_PASSWORD=.*/QUARANTINE_PASSWORD=$(secret)/" \
    -e "s/^ANON_SALT=.*/ANON_SALT=$(secret)/" .env.example > .env
echo "Создан .env. Впишите туда LLM_PROVIDER и ключ, TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID."
