#!/usr/bin/env bash
# Установка службы safegate-analysis (systemd) на Raspberry Pi.
# Запуск из папки analysis/:  ./deploy/install-service.sh
set -euo pipefail
ANALYSIS="$(cd "$(dirname "$0")/.." && pwd)"
if [ ! -x "$ANALYSIS/.venv/bin/uvicorn" ]; then
  echo "Нет $ANALYSIS/.venv: сначала python3 -m venv .venv && .venv/bin/pip install -e ." >&2; exit 1
fi
if [ ! -f "$ANALYSIS/config/analysis.env" ]; then
  cp "$ANALYSIS/config/analysis.env.example" "$ANALYSIS/config/analysis.env"
  KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  sed -i "s|^SAFEGATE_API_KEY=.*|SAFEGATE_API_KEY=$KEY|" "$ANALYSIS/config/analysis.env"
  chmod 600 "$ANALYSIS/config/analysis.env"
  echo "Создан config/analysis.env с новым ключом API."
fi
if ! grep -q '^SAFEGATE_EXTENSION_KEY=.\+' "$ANALYSIS/config/analysis.env"; then
  EKEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  if grep -q '^SAFEGATE_EXTENSION_KEY=' "$ANALYSIS/config/analysis.env"; then
    sed -i "s|^SAFEGATE_EXTENSION_KEY=.*|SAFEGATE_EXTENSION_KEY=$EKEY|" "$ANALYSIS/config/analysis.env"
  else
    echo "SAFEGATE_EXTENSION_KEY=$EKEY" >> "$ANALYSIS/config/analysis.env"
  fi
  echo "Добавлен ключ расширения браузера (SAFEGATE_EXTENSION_KEY)."
fi
sed -e "s|__USER__|$USER|g" -e "s|__ANALYSIS__|$ANALYSIS|g" \
    "$ANALYSIS/deploy/safegate-analysis.service" | sudo tee /etc/systemd/system/safegate-analysis.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now safegate-analysis
sleep 2
systemctl --no-pager --lines=5 status safegate-analysis
echo
echo "Ключ для подсистемы контроля (SAFEGATE_ANALYSIS_KEY):"
grep '^SAFEGATE_API_KEY=' "$ANALYSIS/config/analysis.env" | cut -d= -f2-
echo "Ключ для расширения браузера:"
grep '^SAFEGATE_EXTENSION_KEY=' "$ANALYSIS/config/analysis.env" | cut -d= -f2-
