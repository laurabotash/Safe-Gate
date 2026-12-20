#!/usr/bin/env bash
# Приём копии трафика виртуальных машин от гипервизора Proxmox (программное
# зеркалирование вместо порта SPAN). На сервере Proxmox:
#   tcpdump -i tap102i0 -U -s 2048 -w - 'udp dst port 53 or tcp dst port 443' | ssh aigateway@<Pi>
# На Pi этот скрипт задаётся принудительной командой ключа в ~/.ssh/authorized_keys,
# поэтому ключ гипервизора не даёт ни консоли, ни других команд.
set -euo pipefail
ANALYSIS="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ANALYSIS/data"
set -a; source "$ANALYSIS/config/analysis.env"; set +a
exec "$ANALYSIS/.venv/bin/python" -m safegate_analysis.monitor pcap - \
     --policy "$ANALYSIS/../control/config/policy.json" 2>>"$ANALYSIS/data/monitor-mirror.log"
