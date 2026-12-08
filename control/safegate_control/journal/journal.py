"""Журнал событий подсистемы контроля.

Каждое событие — одна строка JSON в файле (JSON Lines). Исходные
конфиденциальные значения в журнал не пишутся. Позже события будут
передаваться в подсистему анализа по REST API.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path


class Journal:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, event: dict) -> dict:
        event = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), **event}
        line = json.dumps(event, ensure_ascii=False)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return event
