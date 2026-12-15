#!/usr/bin/env bash
# Установка модуля DNS-контроля SafeGate (служба safegate-dns).
# Ставит dnsmasq-base (только программа, без системной службы dnsmasq),
# проверяет, что порт 53 свободен, и запускает службу.
#   ./deploy/install-dns.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
CONTROL="$REPO/control"
USER_NAME="$(id -un)"

command -v dnsmasq >/dev/null || [ -x /usr/sbin/dnsmasq ] || sudo apt-get install -y dnsmasq-base
BUSY="$(sudo ss -lunpH 'sport = :53' | grep -v safegate || true)"
if [ -n "$BUSY" ] && ! systemctl is-active --quiet safegate-dns; then
  echo "Порт 53 уже занят:"; echo "$BUSY"; echo "Освободите его или задайте другой порт в control/config/dns.env"; exit 1
fi
[ -f "$CONTROL/config/dns.env" ] || cp "$CONTROL/config/dns.env.example" "$CONTROL/config/dns.env"
mkdir -p "$CONTROL/logs"
sed -e "s#__USER__#$USER_NAME#g" -e "s#__CONTROL__#$CONTROL#g" \
    "$REPO/deploy/systemd/safegate-dns.service" | sudo tee /etc/systemd/system/safegate-dns.service > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable safegate-dns >/dev/null 2>&1
sudo systemctl restart safegate-dns
sleep 3
printf "%-18s %s\n" safegate-dns "$(systemctl is-active safegate-dns)"
