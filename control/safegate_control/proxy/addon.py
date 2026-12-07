"""Модуль перехвата трафика: дополнение (addon) для mitmproxy.

Запуск в явном режиме (прокси указывается в браузере):
    mitmdump -s safegate_control/proxy/addon.py --listen-port 8080

Что делает с каждым запросом:
  1. По домену определяет ИИ-сервис (список сервисов — в политике).
     Запросы к другим сайтам проходят без изменений.
  2. Если сервис запрещён целиком — блокирует.
  3. Разборщиком протокола достаёт текст запроса.
  4. Ядро обнаружения + политика решают: пропустить, замаскировать или заблокировать.
  5. Пишет событие в журнал (без исходных значений).

Настройки через переменные окружения:
    SAFEGATE_POLICY   — путь к policy.json (по умолчанию config/policy.json)
    SAFEGATE_JOURNAL  — путь к журналу (по умолчанию logs/events.jsonl)
    SAFEGATE_FAIL     — что делать при внутренней ошибке: block (по умолчанию) или allow
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from mitmproxy import http

from safegate_control.journal.journal import Journal
from safegate_control.parsers.parsers import parse
from safegate_control.policy.engine import Engine
from safegate_control.policy.policy import BLOCK, MASK, Policy

BASE = Path(__file__).resolve().parents[2]          # папка control/
MAX_BODY = 2 * 1024 * 1024                          # тела больше 2 МБ пока не разбираются

log = logging.getLogger("safegate")


def block_response(service: str, reason: str) -> http.Response:
    body = {
        "detail": f"SafeGate: запрос к {service} заблокирован политикой безопасности компании. {reason}".strip(),
        "safegate": {"action": BLOCK, "service": service},
    }
    return http.Response.make(403, json.dumps(body, ensure_ascii=False).encode("utf-8"),
                              {"Content-Type": "application/json; charset=utf-8"})


class SafeGateAddon:
    def __init__(self):
        policy_path = os.environ.get("SAFEGATE_POLICY", str(BASE / "config" / "policy.json"))
        journal_path = os.environ.get("SAFEGATE_JOURNAL", str(BASE / "logs" / "events.jsonl"))
        self.fail_mode = os.environ.get("SAFEGATE_FAIL", "block")
        self.policy = Policy.load(policy_path)
        self.engine = Engine(self.policy)
        self.journal = Journal(journal_path)
        log.info("SafeGate: политика %s, сервисов %d", policy_path, len(self.policy.services))

    def request(self, flow: http.HTTPFlow) -> None:
        service = self.policy.service_for_host(flow.request.pretty_host)
        if service is None:
            return
        user = flow.client_conn.peername[0] if flow.client_conn.peername else "unknown"
        try:
            self._inspect(flow, service, user)
        except Exception as e:  # сбой ядра не должен пропускать данные молча
            log.exception("SafeGate: ошибка обработки запроса")
            self.journal.write({"point": "proxy", "user": user, "service": service,
                                "action": "error", "reason": type(e).__name__, "fail_mode": self.fail_mode})
            if self.fail_mode == "block":
                flow.response = block_response(service, "Внутренняя ошибка шлюза.")

    def _inspect(self, flow: http.HTTPFlow, service: str, user: str) -> None:
        if service in self.policy.blocked_services:
            flow.response = block_response(service, "Сервис запрещён.")
            self.journal.write({"point": "proxy", "user": user, "service": service,
                                "action": BLOCK, "reason": "сервис запрещён политикой"})
            return
        if flow.request.method != "POST":
            return
        body = flow.request.get_content(strict=False) or b""
        if not body or len(body) > MAX_BODY:
            return
        parsed = parse(service, flow.request.path, body)
        if parsed is None:
            return

        decisions = [self.engine.decide(t, user, service) for t in parsed.texts]
        if any(d.action == BLOCK for d in decisions):
            d = next(d for d in decisions if d.action == BLOCK)
            flow.response = block_response(service, d.reason)
            self.journal.write(d.to_event(user, service, "proxy"))
            return
        if any(d.action == MASK for d in decisions):
            flow.request.set_content(parsed.rebuild([d.text for d in decisions]))
        for d in decisions:
            if d.findings:
                self.journal.write(d.to_event(user, service, "proxy"))


addons = [SafeGateAddon()]
