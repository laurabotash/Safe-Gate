#!/usr/bin/env bash
# Прозрачный режим SafeGate: перенаправление HTTP/HTTPS рабочих станций в mitmproxy.
#
# Условие: Raspberry Pi — шлюз по умолчанию для рабочих станций
# (в настройках сети рабочих станций или маршрутизатора полигона).
#
#   sudo ./transparent.sh up       — включить
#   sudo ./transparent.sh down     — выключить
#   sudo ./transparent.sh status   — показать правила
#
# Параметры (переменные окружения):
#   LAN_IF   — интерфейс, на который приходит трафик рабочих станций (по умолчанию eth0)
#   LAN_NET  — подсеть рабочих станций (по умолчанию 192.168.50.0/24)
#   PORT     — порт прозрачного режима mitmproxy (по умолчанию 8443)
set -euo pipefail

LAN_IF="${LAN_IF:-eth0}"
LAN_NET="${LAN_NET:-192.168.50.0/24}"
PORT="${PORT:-8443}"
TABLE="safegate"

up() {
  sysctl -q -w net.ipv4.ip_forward=1
  sysctl -q -w net.ipv4.conf.all.send_redirects=0
  nft delete table ip "$TABLE" 2>/dev/null || true
  nft -f - <<EOF
table ip $TABLE {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    # трафик к самому шлюзу не трогаем
    fib daddr type local return
    iifname "$LAN_IF" ip saddr $LAN_NET tcp dport { 80, 443 } redirect to :$PORT
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    # HTTP/3 (QUIC, UDP 443) шёл бы мимо прокси: отклоняем его, и браузер
    # переходит на HTTPS поверх TCP, который перехватывается
    iifname "$LAN_IF" ip saddr $LAN_NET udp dport 443 reject
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    # остальной трафик рабочих станций уходит дальше через шлюз
    ip saddr $LAN_NET oifname "$LAN_IF" masquerade
  }
}
EOF
  echo "Прозрачный режим включён: $LAN_NET ($LAN_IF) -> :$PORT, QUIC (UDP 443) отклоняется"
}

down() {
  nft delete table ip "$TABLE" 2>/dev/null && echo "Прозрачный режим выключен" || echo "Правил SafeGate нет"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) nft list table ip "$TABLE" 2>/dev/null || echo "Правил SafeGate нет" ;;
  *) echo "Использование: sudo $0 up|down|status"; exit 1 ;;
esac
