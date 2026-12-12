#!/bin/bash
set -euo pipefail
PORT="${ADMIN_SSH_PORT:-52222}"

[ "$(id -u)" = 0 ] || { echo "Нужен root: sudo bash $0"; exit 1; }
[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -gt 1024 ] && [ "$PORT" -lt 65536 ] ||
    { echo "ADMIN_SSH_PORT должен быть от 1025 до 65535"; exit 1; }
. /etc/os-release
[ "$ID" = ubuntu ] || { echo "Скрипт рассчитан на Ubuntu, а здесь $ID"; exit 1; }

ADMIN="${SUDO_USER:-root}"
KEYS="$(getent passwd "$ADMIN" | cut -d: -f6)/.ssh/authorized_keys"
grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS" 2>/dev/null ||
    { echo "Нет ключа в $KEYS. С вашего компьютера: ssh-copy-id $ADMIN@<адрес>"; exit 1; }

echo "== Пакеты"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq docker.io docker-compose-v2 ufw unattended-upgrades
systemctl enable --now docker

echo "== Файрвол"
ufw default deny incoming
ufw default allow outgoing
ufw allow "$PORT"/tcp comment 'admin ssh'
ufw allow 22/tcp comment 'honeypot'
ufw --force enable

echo "== Административный SSH на порту $PORT"
cat > /etc/ssh/sshd_config.d/00-honeylab.conf <<CONF
Port $PORT
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
X11Forwarding no
CONF
sshd -t
systemctl daemon-reload
if systemctl is-active --quiet ssh.socket; then systemctl restart ssh.socket; fi
systemctl restart ssh
sleep 2
ss -Htln "sport = :$PORT" | grep -q . ||
    { echo "ОШИБКА: порт $PORT не слушается. Не закрывайте сессию, см. journalctl -u ssh"; exit 1; }
if ss -Htln "sport = :22" | grep -q .; then
    echo "ОШИБКА: порт 22 всё ещё занят, ловушка не запустится: $(ss -Htlnp 'sport = :22')"
    exit 1
fi

bash "$(dirname "$0")/make_env.sh"
[ "$ADMIN" = root ] || chown "$ADMIN" "$(dirname "$0")/../.env"
cat <<MSG

Готово. Дальше:
 1. В НОВОМ окне проверьте вход: ssh -p $PORT $ADMIN@<адрес>
 2. Заполните .env (LLM, Telegram).
 3. Запустите: docker compose up -d --build
 4. Проверьте изоляцию: bash deploy/check_isolation.sh
MSG
