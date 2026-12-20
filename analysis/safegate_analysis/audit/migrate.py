"""Перенос журнала аудита и пользователей веб-панели между СУБД (SQLite -> PostgreSQL).

Записи переносятся с сохранением номеров (id), значений prev_hash и hash,
поэтому хэш-цепочка остаётся действительной; после переноса выполняется её
проверка в целевой базе. Время событий из SQLite хранится без часового пояса
и интерпретируется как UTC (так его записывает AuditStore); при переносе в
PostgreSQL (timestamptz) пояс указывается явно, иначе время сдвинулось бы на
пояс сервера и хэши перестали бы совпадать.

    python -m safegate_analysis.audit.migrate sqlite:///data/safegate.db postgresql+psycopg://...
"""

from __future__ import annotations

import argparse
import sys
from datetime import timezone

from sqlalchemy import create_engine, func, select, text

from safegate_analysis.audit.store import AuditStore, events
from safegate_analysis.panel.auth import UserStore, users


def migrate(src_url: str, dst_url: str) -> dict:
    src = create_engine(src_url, future=True)
    AuditStore(dst_url)                                  # создаёт таблицы, если их ещё нет
    UserStore(dst_url, secret=b"migration")
    dst = create_engine(dst_url, future=True)
    with dst.connect() as c:
        if c.execute(select(func.count()).select_from(events)).scalar():
            raise RuntimeError("в целевой базе уже есть записи журнала: перенос отменён")
    copied = {}
    with src.connect() as s, dst.begin() as d:
        rows = [dict(r._mapping) for r in s.execute(select(events).order_by(events.c.id))]
        for r in rows:
            if r["time"].tzinfo is None:
                r["time"] = r["time"].replace(tzinfo=timezone.utc)
        if rows:
            d.execute(events.insert(), rows)
        copied["audit_events"] = len(rows)
        urows = [dict(r._mapping) for r in s.execute(select(users).order_by(users.c.id))] \
            if src.dialect.has_table(s, "panel_users") else []
        if urows:
            d.execute(users.insert(), urows)
        copied["panel_users"] = len(urows)
        if dst.dialect.name == "postgresql":                 # счётчики id после явной вставки номеров
            for table in ("audit_events", "panel_users"):
                d.execute(text(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                               f"COALESCE((SELECT max(id) FROM {table}), 0) + 1, false)"))
    v = AuditStore(dst_url).verify()
    copied["verify"] = v.__dict__
    return copied


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.audit.migrate")
    ap.add_argument("src")
    ap.add_argument("dst")
    a = ap.parse_args()
    try:
        res = migrate(a.src, a.dst)
    except RuntimeError as e:
        sys.exit(str(e))
    print(f"Перенесено: журнал {res['audit_events']} записей, пользователей панели {res['panel_users']}")
    v = res["verify"]
    print("Хэш-цепочка в новой базе:", "целостна" if v["ok"] else f"НАРУШЕНА на записи {v['broken_id']}: {v['message']}",
          f"(проверено {v['checked']})")
    if not v["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
