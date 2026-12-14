"""Журнал событий подсистемы контроля.

Каждое событие — одна строка JSON в локальном файле (JSON Lines) и,
если подключена подсистема анализа, запись в её журнал аудита
по REST API (см. analysis_client.py). Исходные конфиденциальные
значения в событие не попадают.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .analysis_client import AnalysisClient


class Journal:
    def __init__(self, path: str | Path, client: Optional[AnalysisClient] = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.client = client
        self._lock = threading.Lock()

    def write(self, event: dict) -> dict:
        event = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), **event}
        line = json.dumps(event, ensure_ascii=False)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        if self.client is not None:
            self.client.send_event(event)
        return event
