"""Проверка HTTP-запроса к ИИ-сервису — общая логика для прокси и ICAP-интерфейса.

Порядок:
  1. по домену определяется ИИ-сервис из политики (остальные сайты не проверяются);
  2. запрещённый целиком сервис блокируется;
  3. текст запроса извлекается разборщиком протокола (ChatGPT, Gemini, DeepSeek,
     OpenAI API) и проверяется ядром; значения маскируются или запрос блокируется;
  4. если это загрузка файла, из файла извлекается текст и проверяется; файл
     с конфиденциальными данными блокируется (менять содержимое документа шлюз
     не должен — это может повредить файл);
  5. события пишутся в журнал без исходных значений и без имён файлов.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Optional

from .parsers.files import MAX_FILE, extract_text, files_in_request
from .parsers.parsers import parse
from .policy.engine import Engine
from .policy.policy import ALLOW, BLOCK, MASK

MAX_BODY = 2 * 1024 * 1024          # текстовые запросы больше 2 МБ не разбираются


@dataclass
class InspectResult:
    action: str = ALLOW              # allow | mask | block
    body: Optional[bytes] = None     # новое тело запроса (при mask)
    service: Optional[str] = None    # название ИИ-сервиса из политики
    domain: Optional[str] = None
    reason: str = ""
    events: list[dict] = field(default_factory=list)


class HttpInspector:
    def __init__(self, engine: Engine, journal, point: str):
        self.engine = engine
        self.journal = journal
        self.point = point

    def _event(self, ev: dict, res: InspectResult) -> None:
        res.events.append(self.journal.write(ev))

    def inspect(self, host: str, method: str, path: str, url: str, content_type: str,
                body: bytes, user: str, headers: Optional[dict] = None) -> InspectResult:
        policy = self.engine.policy
        service = policy.service_for_host(host)
        if service is None:
            return InspectResult()
        domain = policy.domain_for_host(host) or host
        res = InspectResult(service=service, domain=domain)

        if service in policy.blocked_services:
            res.action, res.reason = BLOCK, "Сервис запрещён."
            self._event({"point": self.point, "user": user, "service": domain, "action": BLOCK,
                         "reason": "сервис запрещён политикой"}, res)
            return res
        if method not in ("POST", "PUT") or not body:
            return res

        parsed = parse(service, path, body) if len(body) <= MAX_BODY else None
        if parsed is not None:
            decisions, session = self.engine.decide_all(parsed.texts, user, service)
            session.forget()
            blocked = next((d for d in decisions if d.action == BLOCK), None)
            if blocked:
                res.action, res.reason = BLOCK, blocked.reason
                self._event(blocked.to_event(user, domain, self.point), res)
                return res
            if any(d.action == MASK for d in decisions):
                res.action = MASK
                res.body = parsed.rebuild([d.text for d in decisions])
            for d in decisions:
                if d.needs_event:
                    self._event(d.to_event(user, domain, self.point), res)
            return res

        if len(body) > MAX_FILE:
            return res
        for f in files_in_request(method, url, content_type, body, headers):
            text = extract_text(f)
            if not text or not text.strip():
                continue                     # формат не поддерживается — файл не проверяется
            decisions, session = self.engine.decide_all([text], user, service)
            session.forget()
            d = decisions[0]
            ext = PurePosixPath(f.name.lower()).suffix or "без расширения"
            if d.action in (BLOCK, MASK):
                cats = sorted({x.category for x in d.findings})
                res.action = BLOCK
                res.reason = f"Файл {ext} содержит конфиденциальные данные: {', '.join(cats) or 'SEMANTIC'}."
                ev = d.to_event(user, domain, self.point)
                ev.update(action=BLOCK, reason=f"загрузка файла {ext}: " + (d.reason or "найдены " + ", ".join(cats)))
                self._event(ev, res)
                return res
            if d.needs_event:
                ev = d.to_event(user, domain, self.point)
                ev["reason"] = f"загрузка файла {ext}: " + ev.get("reason", "")
                self._event(ev, res)
        return res
