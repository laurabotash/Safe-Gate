"""Командная строка журнала аудита.

    python -m safegate_analysis.audit import ../control/logs/events.jsonl          # разовый импорт
    python -m safegate_analysis.audit import ../control/logs/events.jsonl --follow # следить за файлом
    python -m safegate_analysis.audit verify                                       # проверка хэш-цепочки
    python -m safegate_analysis.audit stats

Импорт нужен, пока подсистема контроля пишет события в файл JSON Lines
(control/logs/events.jsonl). Позиция в файле запоминается в
data/import.offset, поэтому повторный запуск не дублирует события.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from safegate_analysis.alerts.notifier import Notifier
from safegate_analysis.audit.store import AuditStore
from safegate_analysis.config import BASE, db_url

OFFSET = BASE / "data" / "import.offset"


def import_jsonl(store: AuditStore, path: Path, notifier: Notifier | None = None) -> int:
    pos = int(OFFSET.read_text()) if OFFSET.exists() else 0
    if path.stat().st_size < pos:                        # файл журнала пересоздан
        pos = 0
    n = 0
    with path.open(encoding="utf-8") as f:
        f.seek(pos)
        while line := f.readline():
            if not line.endswith("\n"):                  # строка ещё дописывается
                break
            pos = f.tell()
            if not line.strip():
                continue
            try:
                rec = store.append(json.loads(line))
            except (ValueError, json.JSONDecodeError) as e:
                print(f"пропущено событие: {e}")
                continue
            if notifier:
                notifier.notify_event(rec)
            n += 1
    OFFSET.parent.mkdir(parents=True, exist_ok=True)
    OFFSET.write_text(str(pos))
    return n


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("import")
    i.add_argument("path", type=Path)
    i.add_argument("--follow", action="store_true")
    sub.add_parser("verify")
    sub.add_parser("stats")
    a = ap.parse_args()
    store = AuditStore(db_url())

    if a.cmd == "import":
        notifier = Notifier() if a.follow else None
        while True:
            n = import_jsonl(store, a.path, notifier)
            if n:
                print(f"импортировано событий: {n}")
            if not a.follow:
                break
            time.sleep(1)
    elif a.cmd == "verify":
        print(json.dumps(store.verify().__dict__, ensure_ascii=False))
    else:
        print(json.dumps(store.stats(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
