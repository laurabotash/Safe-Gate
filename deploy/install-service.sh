#!/usr/bin/env bash
# Установка служб SafeGate на Raspberry Pi:
#   safegate-proxy   — перехват трафика (порты 8082 — явный, 8443 — прозрачный)
#   safegate-api     — API-шлюз для корпоративных приложений (порт 8000)
#   safegate-mock-ai — тестовый ИИ-сервис стенда (127.0.0.1:9000)
#   safegate-icap    — ICAP-интерфейс для промышленных прокси (порт 1344)
# Запуск из папки репозитория:  ./deploy/install-service.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
CONTROL="$REPO/control"
USER_NAME="$(id -un)"
SERVICES="safegate-proxy safegate-api safegate-mock-ai safegate-icap"

[ -x "$CONTROL/.venv/bin/mitmdump" ] || { echo "Нет mitmproxy в $CONTROL/.venv: pip install -e \".[proxy,api]\""; exit 1; }
[ -x "$CONTROL/.venv/bin/uvicorn" ]  || { echo "Нет uvicorn в $CONTROL/.venv: pip install -e \".[proxy,api]\""; exit 1; }
[ -f "$CONTROL/pki/mitmproxy-ca.pem" ] || { echo "Нет корневого сертификата: python -m safegate_control.pki init"; exit 1; }
[ -f "$CONTROL/config/api.env" ] || cp "$CONTROL/config/api.env.example" "$CONTROL/config/api.env"
mkdir -p "$CONTROL/logs"

for s in $SERVICES; do
  sed -e "s#__USER__#$USER_NAME#g" -e "s#__CONTROL__#$CONTROL#g" \
      "$REPO/deploy/systemd/$s.service" | sudo tee "/etc/systemd/system/$s.service" > /dev/null
done
sudo systemctl daemon-reload
for s in $SERVICES; do sudo systemctl enable "$s" >/dev/null 2>&1; sudo systemctl restart "$s"; done
sleep 4
for s in $SERVICES; do printf "%-18s %s\n" "$s" "$(systemctl is-active $s)"; done
