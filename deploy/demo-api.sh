#!/usr/bin/env bash
# Демонстрация API-шлюза SafeGate: маскирование, восстановление и блокировка.
#   ./deploy/demo-api.sh            (шлюз на 127.0.0.1:8000, тестовый ИИ-сервис)
GW="${GW:-http://127.0.0.1:8000}"
PY="$(dirname "$0")/../control/.venv/bin/python"

ask() {
  curl -s "$GW/v1/chat/completions" -H 'Content-Type: application/json' \
    -d "{\"model\":\"echo-1\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"
}
show() {
  "$PY" -c '
import sys, json
d = json.load(sys.stdin)
if "error" in d:
    print("  ЗАБЛОКИРОВАНО:", d["error"]["message"])
else:
    t = d.get("safegate_test", {}).get("received_by_ai_service")
    if t is not None:
        print("  ИИ-сервис получил:   ", t)
    print("  Приложение получило:", d["choices"][0]["message"]["content"])'
}

echo "1) Персональные данные — маскируются и восстанавливаются в ответе"
ask "Позвони Айбеку: +996 700 123 456, его ПИН 21505199012345" | show
echo
echo "2) Обход проверки (цифры через пробелы)"
ask "Номер карты 4111 1111 1111 1111" | show
echo
echo "3) Пароль — запрос блокируется"
ask "Пароль от сервера: Qwerty123" | show
echo
echo "4) Обычный запрос — проходит без изменений"
ask "Напиши короткий стих про Иссык-Куль" | show
