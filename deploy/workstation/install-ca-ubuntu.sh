#!/usr/bin/env bash
# Установка корневого сертификата SafeGate на рабочую станцию Ubuntu.
#   sudo ./install-ca-ubuntu.sh safegate-root-ca.crt
# Сертификат добавляется в системное хранилище, а также в Firefox (через политику)
# и в хранилище Chrome текущего пользователя (если установлен certutil).
set -euo pipefail
CRT="${1:-safegate-root-ca.crt}"
[ -f "$CRT" ] || { echo "Нет файла $CRT"; exit 1; }

install -m 644 "$CRT" /usr/local/share/ca-certificates/safegate-root-ca.crt
update-ca-certificates

# Firefox (в том числе snap) читает политики из /etc/firefox/policies
mkdir -p /etc/firefox/policies
cat > /etc/firefox/policies/policies.json <<'EOF'
{"policies": {"Certificates": {"ImportEnterpriseRoots": true,
  "Install": ["/usr/local/share/ca-certificates/safegate-root-ca.crt"]}}}
EOF

# Chrome/Chromium в Linux используют хранилище NSS пользователя
if command -v certutil >/dev/null && [ -n "${SUDO_USER:-}" ]; then
  NSS="/home/$SUDO_USER/.pki/nssdb"
  sudo -u "$SUDO_USER" mkdir -p "$NSS"
  sudo -u "$SUDO_USER" certutil -d "sql:$NSS" -A -t "C,," -n "SafeGate Root CA" -i "$CRT" || true
fi
echo "Сертификат SafeGate установлен. Перезапустите браузер."
