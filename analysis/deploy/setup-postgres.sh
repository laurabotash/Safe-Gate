#!/usr/bin/env bash
# Перевод подсистемы анализа на PostgreSQL (требование ТЗ) с разделением прав.
#
# Роли:
#   safegate_owner — владелец таблиц (вход отключается после установки);
#   safegate_app   — учётная запись службы: журнал аудита только SELECT и INSERT
#                    (изменить или удалить событие средствами подсистемы нельзя),
#                    пользователи панели SELECT, INSERT, UPDATE.
# Если есть журнал SQLite (data/safegate.db), он переносится с сохранением
# номеров записей и хэш-цепочки; файл SQLite остаётся как резервная копия.
#
#   ./deploy/setup-postgres.sh
set -euo pipefail
ANALYSIS="$(cd "$(dirname "$0")/.." && pwd)"
ENVF="$ANALYSIS/config/analysis.env"
PY="$ANALYSIS/.venv/bin/python"
[ -f "$ENVF" ] || { echo "Нет $ENVF: сначала ./deploy/install-service.sh"; exit 1; }
if grep -q '^SAFEGATE_DB=postgresql' "$ENVF"; then echo "PostgreSQL уже настроен ($ENVF)"; exit 0; fi

echo "1/6 Установка PostgreSQL и драйвера psycopg"
command -v psql >/dev/null || sudo apt-get install -y postgresql
sudo systemctl enable --now postgresql >/dev/null
"$ANALYSIS/.venv/bin/pip" install -q -e "$ANALYSIS[postgres]"

echo "2/6 Роли и база данных"
OWNER_PW="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(24))')"
APP_PW="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(24))')"
sudo -u postgres psql -q -v ON_ERROR_STOP=1 <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'safegate_owner') THEN CREATE ROLE safegate_owner; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'safegate_app') THEN CREATE ROLE safegate_app; END IF;
END \$\$;
ALTER ROLE safegate_owner LOGIN PASSWORD '$OWNER_PW';
ALTER ROLE safegate_app LOGIN PASSWORD '$APP_PW';
SQL
sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='safegate'" | grep -q 1 || \
  sudo -u postgres createdb -O safegate_owner safegate
sudo -u postgres psql -q -d safegate -v ON_ERROR_STOP=1 -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE, USAGE ON SCHEMA public TO safegate_owner;"

OWNER_URL="postgresql+psycopg://safegate_owner:$OWNER_PW@127.0.0.1/safegate"
APP_URL="postgresql+psycopg://safegate_app:$APP_PW@127.0.0.1/safegate"

echo "3/6 Таблицы и перенос журнала"
SQLITE="$ANALYSIS/data/safegate.db"
if [ -f "$SQLITE" ]; then
  sudo systemctl stop safegate-analysis 2>/dev/null || true      # журнал не меняется во время переноса
  (cd "$ANALYSIS" && "$PY" -m safegate_analysis.audit.migrate "sqlite:///$SQLITE" "$OWNER_URL")
else
  (cd "$ANALYSIS" && "$PY" -c "import sys; from safegate_analysis.audit.store import AuditStore; \
from safegate_analysis.panel.auth import UserStore; AuditStore(sys.argv[1]); UserStore(sys.argv[1], secret=b'x')" "$OWNER_URL")
fi

echo "4/6 Права учётной записи службы"
sudo -u postgres psql -q -d safegate -v ON_ERROR_STOP=1 <<SQL
GRANT CONNECT ON DATABASE safegate TO safegate_app;
GRANT USAGE ON SCHEMA public TO safegate_app;
REVOKE ALL ON audit_events, panel_users FROM safegate_app;
GRANT SELECT, INSERT ON audit_events TO safegate_app;
GRANT SELECT, INSERT, UPDATE ON panel_users TO safegate_app;
GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq, panel_users_id_seq TO safegate_app;
ALTER ROLE safegate_owner NOLOGIN;
SQL

echo "5/6 Настройки службы"
if grep -q '^#\? *SAFEGATE_DB=' "$ENVF"; then
  sed -i "s|^#\? *SAFEGATE_DB=.*|SAFEGATE_DB=$APP_URL|" "$ENVF"
else
  echo "SAFEGATE_DB=$APP_URL" >> "$ENVF"
fi
chmod 600 "$ENVF"

echo "6/6 Проверка"
sudo systemctl restart safegate-analysis
sleep 3
curl -s localhost:8090/api/health; echo
set -a; source "$ENVF"; set +a
(cd "$ANALYSIS" && "$PY" -m safegate_analysis.audit verify)
if sudo -u postgres psql -tA -d safegate -c "SET ROLE safegate_app; UPDATE audit_events SET reason = reason WHERE id = 1" 2>/dev/null; then
  echo "ВНИМАНИЕ: учётная запись службы может изменять журнал"; exit 1
else
  echo "Изменение журнала учётной записью службы запрещено: ОК"
fi
[ -f "$SQLITE" ] && echo "Журнал SQLite сохранён как резервная копия: $SQLITE"
