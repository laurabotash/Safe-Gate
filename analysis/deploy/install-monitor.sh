#!/usr/bin/env bash
# Установка модуля пассивного мониторинга сети (служба safegate-monitor).
#   ./deploy/install-monitor.sh eth1      # интерфейс, на который приходит копия трафика (SPAN)
# Без аргумента показывает интерфейсы и выходит.
set -euo pipefail
ANALYSIS="$(cd "$(dirname "$0")/.." && pwd)"
IFACE="${1:-}"
if [ -z "$IFACE" ]; then
  echo "Укажите интерфейс копии трафика. Доступные интерфейсы:"; ip -br link; exit 1
fi
ip link show "$IFACE" >/dev/null || { echo "Интерфейс $IFACE не найден"; exit 1; }
"$ANALYSIS/.venv/bin/pip" install -q -e "$ANALYSIS"
[ -f "$ANALYSIS/config/analysis.env" ] || { echo "Нет config/analysis.env: сначала ./deploy/install-service.sh"; exit 1; }
if grep -q '^SAFEGATE_MONITOR_IFACE=' "$ANALYSIS/config/analysis.env"; then
  sed -i "s|^SAFEGATE_MONITOR_IFACE=.*|SAFEGATE_MONITOR_IFACE=$IFACE|" "$ANALYSIS/config/analysis.env"
else
  echo "SAFEGATE_MONITOR_IFACE=$IFACE" >> "$ANALYSIS/config/analysis.env"
fi
sudo ip link set "$IFACE" up
sed -e "s|__USER__|$USER|g" -e "s|__ANALYSIS__|$ANALYSIS|g" \
    "$ANALYSIS/deploy/safegate-monitor.service" | sudo tee /etc/systemd/system/safegate-monitor.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable safegate-monitor >/dev/null 2>&1
sudo systemctl restart safegate-monitor
sleep 3
systemctl --no-pager --lines=6 status safegate-monitor
