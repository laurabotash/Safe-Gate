"""Модуль перехвата трафика: дополнение (addon) для mitmproxy.

Запуск (оба режима сразу, корневой сертификат SafeGate из папки pki):
    mitmdump -s safegate_control/proxy/addon.py \
        --mode regular@8082 --mode transparent@8443 --set confdir=pki

  regular@8082     — явный режим: прокси указывается в браузере;
  transparent@8443 — прозрачный режим: трафик перенаправляет nftables
                     (deploy/transparent.sh), браузер не настраивается.

TLS расшифровывается только для доменов ИИ-сервисов из политики.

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
    SAFEGATE_ANALYSIS_URL, SAFEGATE_ANALYSIS_KEY — связь с подсистемой анализа
                        (журнал аудита и оценка смыслового риска), см. journal/analysis_client.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from pathlib import Path

from mitmproxy import ctx, http

from safegate_control.journal.analysis_client import from_env as analysis_from_env
from safegate_control.inspect import HttpInspector
from safegate_control.journal.journal import Journal
from safegate_control.policy.engine import Engine
from safegate_control.policy.policy import BLOCK, MASK, Policy

BASE = Path(__file__).resolve().parents[2]          # папка control/

log = logging.getLogger("safegate")


def allow_hosts_for(policy: Policy) -> list[str]:
    """Регулярные выражения для выборочной TLS-инспекции.

    mitmproxy расшифровывает только соединения с доменами ИИ-сервисов;
    остальной HTTPS-трафик проходит туннелем без расшифровки.
    """
    return [rf"^(.+\.)?{re.escape(d)}(:\d+)?$" for d in sorted(policy.services)]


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
        self.analysis = analysis_from_env(BASE)
        self.engine = Engine.from_file(policy_path, risk_client=self.analysis)
        self.journal = Journal(journal_path, client=self.analysis)
        self.inspector = HttpInspector(self.engine, self.journal, "proxy")
        self._auto_allow_hosts = False
        log.info("SafeGate: политика %s, сервисов %d, подсистема анализа: %s", policy_path,
                 len(self.policy.services), self.analysis.url if self.analysis else "не подключена")

    @property
    def policy(self) -> Policy:
        return self.engine.policy

    def running(self) -> None:
        # Выборочная инспекция включается, если администратор не задал свой список.
        if not ctx.options.allow_hosts and not ctx.options.ignore_hosts:
            self._auto_allow_hosts = True
            self._update_allow_hosts()

    def _update_allow_hosts(self) -> None:
        if self._auto_allow_hosts:
            ctx.options.update(allow_hosts=allow_hosts_for(self.policy))
            log.info("SafeGate: TLS-инспекция только для: %s", ", ".join(sorted(self.policy.services)))

    def done(self) -> None:
        if self.analysis:
            self.analysis.close()

    async def request(self, flow: http.HTTPFlow) -> None:
        if self.engine.maybe_reload():          # политика изменена (например, из веб-панели)
            self._update_allow_hosts()
        host = flow.request.pretty_host
        service = self.policy.service_for_host(host)
        if service is None:
            return
        user = flow.client_conn.peername[0] if flow.client_conn.peername else "unknown"
        body = flow.request.get_content(strict=False) or b""
        try:
            # проверка (с запросом к ML-сервису) выполняется в отдельном потоке,
            # чтобы не останавливать обработку других соединений
            res = await asyncio.to_thread(
                self.inspector.inspect, host, flow.request.method, flow.request.path,
                flow.request.pretty_url, flow.request.headers.get("content-type", ""), body, user,
                dict(flow.request.headers))
        except Exception as e:  # сбой ядра не должен пропускать данные молча
            log.exception("SafeGate: ошибка обработки запроса")
            self.journal.write({"point": "proxy", "user": user, "service": self.policy.domain_for_host(host) or host,
                                "action": "error", "reason": type(e).__name__, "fail_mode": self.fail_mode})
            if self.fail_mode == "block":
                flow.response = block_response(service, "Внутренняя ошибка шлюза.")
            return
        if res.action == BLOCK:
            flow.response = block_response(service, res.reason)
        elif res.action == MASK and res.body is not None:
            flow.request.set_content(res.body)


addons = [SafeGateAddon()]
