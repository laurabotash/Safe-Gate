"""Отчёты аудита: выгрузка журнала в CSV.

PDF-отчёт будет добавлен вместе с веб-панелью.
"""

from __future__ import annotations

import csv
import io

COLUMNS = ["id", "time", "point", "user", "service", "action", "reason", "categories", "risk", "hash"]


def events_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(COLUMNS)
    for r in rows:
        w.writerow([r["id"], r["time"], r["point"], r["user"], r["service"], r["action"],
                    r["reason"], ",".join(r["categories"]),
                    "" if r["risk"] is None else f"{r['risk']:.3f}", r["hash"]])
    return "﻿" + buf.getvalue()                    # BOM, чтобы Excel открыл кириллицу
