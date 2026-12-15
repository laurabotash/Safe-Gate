#!/usr/bin/env bash
# Испытание отказоустойчивости подсистемы контроля на Raspberry Pi.
# Сценарии (каждый восстанавливает исходное состояние):
#   1. подсистема анализа недоступна  -> запросы обрабатываются правилами, события копятся
#      в outbox.jsonl и досылаются после восстановления;
#   2. повреждён файл политики        -> шлюз продолжает работать по прежней политике;
#   3. ИИ-сервис недоступен           -> приложение получает ошибку 502 без исходных значений;
#   4. аварийное завершение шлюза     -> systemd перезапускает службу.
# Запуск из папки репозитория:  ./deploy/test-faults.sh
set -uo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
CONTROL="$REPO/control"
GW="http://127.0.0.1:8000"
POLICY="$CONTROL/config/policy.json"
OUTBOX="$CONTROL/logs/outbox.jsonl"
PASS=0; FAIL=0
ok()   { echo "  [OK]   $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }
ask()  { curl -s -m 15 -o /tmp/sg_body -w "%{http_code}" "$GW/v1/chat/completions" -H 'Content-Type: application/json' \
           -d "{\"model\":\"echo-1\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"; }
sudo -v || exit 1

echo "1) Подсистема анализа недоступна"
if systemctl list-unit-files safegate-analysis.service >/dev/null 2>&1 && systemctl is-active --quiet safegate-analysis; then
  sudo systemctl stop safegate-analysis
  code=$(ask "Позвони Айбеку: +996 700 123 456")
  grep -q "+996 700 123 456" /tmp/sg_body && [ "$code" = 200 ] && ok "запрос обработан (200), значение восстановлено" || bad "код $code"
  sleep 4
  [ -s "$OUTBOX" ] && ok "событие сохранено в outbox ($(wc -l < "$OUTBOX") шт.)" || bad "outbox пуст"
  sudo systemctl start safegate-analysis
  for i in $(seq 1 20); do [ ! -s "$OUTBOX" ] && break; sleep 1; done
  [ ! -s "$OUTBOX" ] && ok "после восстановления события досланы ($i с)" || bad "outbox не очистился"
else
  echo "  пропущено: служба safegate-analysis не запущена"
fi

echo "2) Повреждён файл политики"
cp "$POLICY" /tmp/sg_policy.bak
trap 'cp /tmp/sg_policy.bak "$POLICY"' EXIT
echo "{ повреждено" > "$POLICY"
sleep 3
code=$(ask "Позвони Айбеку: 0555123456")
[ "$code" = 200 ] && ok "шлюз работает по прежней политике (200)" || bad "код $code"
cp /tmp/sg_policy.bak "$POLICY"; trap - EXIT

echo "3) ИИ-сервис недоступен"
sudo systemctl stop safegate-mock-ai
code=$(ask "Позвони Айбеку: 0555123456")
if [ "$code" = 502 ] && ! grep -q "0555123456" /tmp/sg_body; then ok "ошибка 502, исходные значения не раскрыты"; else bad "код $code"; fi
sudo systemctl start safegate-mock-ai

echo "4) Аварийное завершение API-шлюза"
pid=$(systemctl show -p MainPID --value safegate-api)
sudo kill -9 "$pid"
for i in $(seq 1 15); do sleep 1; new=$(systemctl show -p MainPID --value safegate-api)
  [ "$new" != "0" ] && [ "$new" != "$pid" ] && curl -s -m 2 "$GW/health" >/dev/null && break; done
[ "$(systemctl is-active safegate-api)" = active ] && ok "служба перезапущена systemd за ~${i} с" || bad "служба не поднялась"

echo
echo "Итог: пройдено $PASS, не пройдено $FAIL"
