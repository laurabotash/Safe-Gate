"""Оповещения администратора безопасности: Telegram-бот и электронная почта (SMTP).

Отправка выполняется в фоновом потоке, чтобы приём событий не ждал сети.
Для каждого оповещения фиксируется задержка от приёма события до отправки
(гипотеза H4: не более 10 с). Последние задержки доступны через API.
"""

from __future__ import annotations

import json
import logging
import queue
import smtplib
import threading
import time
import urllib.request
from email.message import EmailMessage
from typing import Callable

from safegate_analysis.config import env

log = logging.getLogger("safegate.alerts")


def _local_time(t) -> str:
    """Время события в часовом поясе сервера (на Pi — Asia/Bishkek), без микросекунд."""
    from datetime import datetime
    try:
        d = t if isinstance(t, datetime) else datetime.fromisoformat(str(t))
        return d.astimezone().strftime("%d.%m.%Y %H:%M:%S")
    except ValueError:
        return str(t)


def format_event(e: dict) -> str:
    cats = ", ".join(c for c in (e.get("categories") or []) if c != "NEW_AI_SERVICE") or "—"
    if "NEW_AI_SERVICE" in (e.get("categories") or []):
        return (f"SafeGate: НОВЫЙ ИИ-СЕРВИС\nСервис: {e['service']}\nПользователь: {e['user']}\n"
                f"Основание: {e.get('reason') or '—'}\nВремя: {_local_time(e['time'])}")
    return (f"SafeGate: {e['action'].upper()}\n"
            f"Пользователь: {e['user']}\nСервис: {e['service']}\n"
            f"Точка контроля: {e['point']}\nКатегории: {cats}\n"
            f"Причина: {e.get('reason') or '—'}\nВремя: {_local_time(e['time'])}")


def telegram_sender(token: str, chat_id: str) -> Callable[[str], None]:
    url = f"https://api.telegram.org/bot{token}/sendMessage"

    def send(text: str) -> None:
        data = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
        req = urllib.request.Request(url, data, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as r:
            r.read()
    return send


def smtp_sender(host: str, port: int, user: str, password: str, to: str) -> Callable[[str], None]:
    def send(text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = text.splitlines()[0]
        msg["From"] = user
        msg["To"] = to
        msg.set_content(text)
        with smtplib.SMTP(host, port, timeout=8) as s:
            s.starttls()
            s.login(user, password)
            s.send_message(msg)
    return send


class Notifier:
    """Очередь оповещений. senders — функции отправки текста (Telegram, почта, тестовые)."""

    TRIGGERS = {"block"}                                 # действия, о которых оповещаем

    def __init__(self, senders: list[Callable[[str], None]] | None = None):
        self.senders = senders if senders is not None else self._from_env()
        self.latencies: list[float] = []
        self._q: queue.Queue = queue.Queue()
        threading.Thread(target=self._worker, daemon=True).start()

    @staticmethod
    def _from_env() -> list[Callable[[str], None]]:
        senders = []
        if env("SAFEGATE_TG_TOKEN") and env("SAFEGATE_TG_CHAT"):
            senders.append(telegram_sender(env("SAFEGATE_TG_TOKEN"), env("SAFEGATE_TG_CHAT")))
        if env("SAFEGATE_SMTP_HOST") and env("SAFEGATE_MAIL_TO"):
            senders.append(smtp_sender(env("SAFEGATE_SMTP_HOST"), int(env("SAFEGATE_SMTP_PORT", "587")),
                                       env("SAFEGATE_SMTP_USER"), env("SAFEGATE_SMTP_PASSWORD"),
                                       env("SAFEGATE_MAIL_TO")))
        return senders

    def notify_event(self, event: dict) -> None:
        # блокировки и обнаружение нового ИИ-сервиса модулем мониторинга
        if event["action"] in self.TRIGGERS or "NEW_AI_SERVICE" in (event.get("categories") or []):
            self.notify(format_event(event))

    def notify(self, text: str) -> None:
        self._q.put((time.perf_counter(), text))

    def _worker(self) -> None:
        while True:
            t0, text = self._q.get()
            for send in self.senders:
                try:
                    send(text)
                except Exception as e:                    # сеть недоступна — шлюз продолжает работу
                    log.warning("оповещение не отправлено: %s", e)
            self.latencies.append(time.perf_counter() - t0)
            self.latencies = self.latencies[-1000:]
            self._q.task_done()

    def wait(self) -> None:
        self._q.join()
