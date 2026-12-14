"""Связь с подсистемой интеллектуального анализа и аудита (часть 1 ВКР).

Интерфейсы — contracts/events.md:
  POST /api/events — передача события в журнал аудита;
  POST /api/risk   — оценка смыслового риска текста запроса (ML).

Требования надёжности:
  * отправка событий не задерживает обработку запроса: события ставятся
    в очередь и передаются фоновым потоком;
  * если подсистема анализа недоступна, события сохраняются в файл
    outbox.jsonl и досылаются, когда связь восстановится;
  * если ML-сервис недоступен или отвечает дольше тайм-аута, проверка
    продолжается только правилами ядра обнаружения.

Настройки (переменные окружения):
  SAFEGATE_ANALYSIS_URL   — адрес подсистемы анализа, например http://127.0.0.1:8090
                            (если не задан — связь выключена, события только в файл)
  SAFEGATE_ANALYSIS_KEY   — ключ X-API-Key
  SAFEGATE_RISK           — on/off: запрашивать ли оценку смыслового риска (по умолчанию on)
  SAFEGATE_RISK_TIMEOUT   — тайм-аут запроса оценки риска, секунд (по умолчанию 0.5)
"""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

log = logging.getLogger("safegate.analysis")


class AnalysisClient:
    def __init__(self, url: str, key: str, outbox: str | Path,
                 risk_enabled: bool = True, risk_timeout: float = 0.5, event_timeout: float = 3.0,
                 retry_every: float = 10.0):
        self.url = url.rstrip("/")
        self.key = key
        self.outbox = Path(outbox)
        self.outbox.parent.mkdir(parents=True, exist_ok=True)
        self.risk_enabled = risk_enabled
        self.risk_timeout = risk_timeout
        self.event_timeout = event_timeout
        self.retry_every = retry_every
        self._q: "queue.Queue[dict]" = queue.Queue(maxsize=10000)
        self._lock = threading.Lock()
        self.sent = 0
        self.deferred = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="safegate-events", daemon=True)
        self._thread.start()

    # ---------- HTTP ----------
    def _post(self, path: str, body: dict, timeout: float) -> dict:
        req = urllib.request.Request(
            self.url + path, data=json.dumps(body, ensure_ascii=False).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": self.key})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")

    # ---------- оценка смыслового риска ----------
    def risk(self, text: str) -> Optional[dict]:
        """Ответ ML-сервиса {"risk", "leak", "category", ...} или None, если сервис недоступен."""
        if not self.risk_enabled or not text.strip():
            return None
        try:
            return self._post("/api/risk", {"text": text[:20000]}, self.risk_timeout)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            log.debug("ML-сервис недоступен: %s", e)
            return None

    # ---------- события ----------
    def send_event(self, event: dict) -> None:
        """Ставит событие в очередь на отправку; не блокирует вызывающего."""
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self._defer(event)

    def _defer(self, event: dict) -> None:
        with self._lock:
            with self.outbox.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
            self.deferred += 1

    def _deliver(self, event: dict) -> bool:
        try:
            self._post("/api/events", event, self.event_timeout)
            self.sent += 1
            return True
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500 and e.code not in (401, 408, 429):
                log.warning("подсистема анализа отклонила событие (%s): %s", e.code, event.get("action"))
                return True          # некорректное событие повторно не отправляется
            return False
        except (urllib.error.URLError, TimeoutError, OSError):
            return False

    def _flush_outbox(self) -> None:
        with self._lock:
            if not self.outbox.exists() or self.outbox.stat().st_size == 0:
                return
            lines = self.outbox.read_text(encoding="utf-8").splitlines()
            rest: list[str] = []
            for i, line in enumerate(lines):
                if not line.strip():
                    continue
                if not self._deliver(json.loads(line)):
                    rest = lines[i:]
                    break
            self.outbox.write_text("".join(l + "\n" for l in rest), encoding="utf-8")

    def _run(self) -> None:
        last_retry = 0.0
        while not self._stop.is_set():
            try:
                ev = self._q.get(timeout=0.2)
            except queue.Empty:
                ev = None
            if ev is not None and not self._deliver(ev):
                self._defer(ev)
            if time.monotonic() - last_retry >= self.retry_every:
                last_retry = time.monotonic()
                self._flush_outbox()

    def close(self, timeout: float = 5.0) -> None:
        """Дождаться отправки очереди (для тестов и корректного завершения)."""
        end = time.monotonic() + timeout
        while not self._q.empty() and time.monotonic() < end:
            time.sleep(0.05)
        self._stop.set()
        self._thread.join(timeout=2)


def from_env(base: Path) -> Optional[AnalysisClient]:
    url = os.environ.get("SAFEGATE_ANALYSIS_URL", "").strip()
    if not url:
        return None
    return AnalysisClient(
        url=url,
        key=os.environ.get("SAFEGATE_ANALYSIS_KEY", ""),
        outbox=base / "logs" / "outbox.jsonl",
        risk_enabled=os.environ.get("SAFEGATE_RISK", "on").lower() not in ("off", "0", "no"),
        risk_timeout=float(os.environ.get("SAFEGATE_RISK_TIMEOUT", "0.5")),
    )
