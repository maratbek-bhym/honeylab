#!/bin/sh
# Служба init: при первом запуске создаёт секреты в томе secrets.
# Значение из .env используется, если задано; иначе генерируется случайное.
# Существующие файлы не перезаписываются: пароль базы задаётся один раз.
set -eu
umask 022
dir=/run/secrets

make() {
    file="$dir/$1"
    if [ -s "$file" ]; then
        return
    fi
    value="$2"
    if [ -z "$value" ]; then
        value=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    printf '%s' "$value" > "$file.tmp"
    chmod 0444 "$file.tmp"
    mv "$file.tmp" "$file"
    echo "init: создан секрет $1"
}

make postgres_password "${POSTGRES_PASSWORD:-}"
make quarantine_password "${QUARANTINE_PASSWORD:-}"
make anon_salt "${ANON_SALT:-}"
echo "init: секреты на месте"
