#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
ADMIN_PORT="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}' || true)"
echo "Проверка изоляции: $(date -u +%FT%TZ)"
docker compose exec -T -e ADMIN_PORT="${ADMIN_PORT:-52222}" cowrie \
    /cowrie/cowrie-env/bin/python3 - <<'PY'
import os, socket, struct, sys

def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=4).close()
        return "открыто"
    except ConnectionRefusedError:
        return "отказ"
    except OSError:
        return "закрыто"

def gateways():
    """Адреса самого сервера во всех сетях контейнера: первый адрес подсети."""
    found = set()
    for line in open("/proc/net/route").read().splitlines()[1:]:
        _, dest, _, _, _, _, _, mask, *_ = line.split()
        if dest != "00000000":
            net = struct.unpack("<I", struct.pack(">I", int(dest, 16)))[0]
            found.add(socket.inet_ntoa(struct.pack(">I", net + 1)))
    return sorted(found)

ok = True
def expect(name, actual, wanted):
    global ok
    good = actual == wanted
    ok &= good
    print(f"[{'OK' if good else 'ОШИБКА'}] {name}: {actual} (должно быть: {wanted})")

for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("1.1.1.1", 22), ("1.1.1.1", 80)):
    expect(f"интернет {host}:{port}", tcp(host, port), "закрыто")
for gw in gateways():
    expect(f"сам сервер {gw}:{os.environ['ADMIN_PORT']}", tcp(gw, int(os.environ["ADMIN_PORT"])), "закрыто")
try:
    socket.getaddrinfo("example.com", 80)
    dns = "работает"
except OSError:
    dns = "не работает"
expect("внешний DNS", dns, "не работает")
for name in ("db", "worker", "dashboard"):
    try:
        socket.getaddrinfo(name, 80)
        seen = "видна"
    except OSError:
        seen = "не видна"
    expect(f"служба {name}", seen, "не видна")
expect("сервис llm:8000", tcp("llm", 8000), "открыто")
expect("uid процесса не root", str(os.getuid() != 0), "True")
print("ИТОГ:", "изоляция в порядке" if ok else "ЕСТЬ НАРУШЕНИЯ, остановите ловушку: docker compose stop cowrie")
sys.exit(not ok)
PY
