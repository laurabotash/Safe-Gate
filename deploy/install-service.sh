#!/usr/bin/env bash
# Установка SafeGate как службы systemd на Raspberry Pi.
# Запуск из папки репозитория:  ./deploy/install-service.sh
# Нужны: виртуальное окружение control/.venv и корневой сертификат control/pki.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
CONTROL="$REPO/control"
USER_NAME="$(id -un)"
UNIT=/etc/systemd/system/safegate-proxy.service

[ -x "$CONTROL/.venv/bin/mitmdump" ] || { echo "Нет $CONTROL/.venv с mitmproxy: pip install -e \".[proxy]\""; exit 1; }
[ -f "$CONTROL/pki/mitmproxy-ca.pem" ] || { echo "Нет корневого сертификата: python -m safegate_control.pki init"; exit 1; }
mkdir -p "$CONTROL/logs"

sed -e "s#__USER__#$USER_NAME#g" -e "s#__CONTROL__#$CONTROL#g" \
    "$REPO/deploy/systemd/safegate-proxy.service" | sudo tee "$UNIT" > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now safegate-proxy.service
sleep 3
systemctl --no-pager --lines=8 status safegate-proxy.service
