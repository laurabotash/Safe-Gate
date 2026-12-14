"""Принятие решения по запросу: ядро обнаружения + оценка смыслового риска + политика.

Этот модуль — общая точка, которую вызывают прокси, API-шлюз и ICAP.

Порядок проверки текста:
  1. ядро обнаружения находит структурированные данные по правилам;
  2. если подключена подсистема анализа, её ML-сервис оценивает смысловой
     риск (условия сделок, планы, внутренние показатели и т. п.);
     при недоступности сервиса проверка продолжается только правилами;
  3. политика назначает действие каждой находке; итоговое действие —
     самое строгое (block > mask > allow).

Смысловая утечка не имеет точных границ в тексте, поэтому её нельзя
замаскировать: политика для категории SEMANTIC задаёт block или allow
(при allow событие регистрируется с действием detect).
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..core.detector import Detector, Finding
from ..masking.masker import MaskResult, mask
from .policy import ALLOW, BLOCK, MASK, Policy, strongest

SEMANTIC = "SEMANTIC"
MIN_RISK_TEXT = 15          # короткие тексты в ML-сервис не отправляются

log = logging.getLogger("safegate.engine")


@dataclass
class Decision:
    action: str                         # итоговое действие по запросу
    text: str                           # текст для отправки (замаскированный или исходный)
    findings: list[Finding] = field(default_factory=list)
    mask_result: Optional[MaskResult] = None
    reason: str = ""
    risk: Optional[dict] = None         # ответ ML-сервиса, если он был опрошен

    @property
    def semantic_leak(self) -> bool:
        return bool(self.risk and self.risk.get("leak"))

    @property
    def needs_event(self) -> bool:
        return bool(self.findings) or self.semantic_leak or self.action == BLOCK

    def event_action(self) -> str:
        if self.action == ALLOW and self.semantic_leak:
            return "detect"
        return self.action

    def to_event(self, user: str, service: str, point: str) -> dict:
        """Событие для журнала (contracts/events.md): без исходных значений."""
        cats = {f.category for f in self.findings}
        if self.semantic_leak:
            cats.add(SEMANTIC)
        ev = {
            "point": point, "user": user, "service": service, "action": self.event_action(),
            "reason": self.reason,
            "categories": sorted(cats),
            "findings": [f.to_event() for f in self.findings],
        }
        if self.risk is not None:
            ev["risk"] = self.risk.get("risk")
            if self.semantic_leak:
                ev["findings"].append({"rule_id": "ml_classifier", "category": SEMANTIC,
                                       "label": self.risk.get("category", "")})
        return ev


class Engine:
    def __init__(self, policy: Policy, risk_client=None, policy_path: str | Path | None = None,
                 reload_every: float = 2.0):
        self.risk_client = risk_client
        self.policy_path = Path(policy_path) if policy_path else None
        self.reload_every = reload_every
        self._checked = time.monotonic()
        self._mtime = self.policy_path.stat().st_mtime if self.policy_path and self.policy_path.exists() else None
        self._apply(policy)

    @classmethod
    def from_file(cls, path: str | Path, risk_client=None) -> "Engine":
        return cls(Policy.load(path), risk_client=risk_client, policy_path=path)

    def _apply(self, policy: Policy) -> None:
        self.policy = policy
        self.detector = Detector(dictionary=policy.dictionary)

    def maybe_reload(self) -> bool:
        """Перечитывает политику, если файл изменился (например, из веб-панели)."""
        if not self.policy_path or time.monotonic() - self._checked < self.reload_every:
            return False
        self._checked = time.monotonic()
        try:
            mtime = self.policy_path.stat().st_mtime
            if mtime == self._mtime:
                return False
            new = Policy.load(self.policy_path)
        except (OSError, ValueError) as e:      # битый файл: продолжаем со старой политикой
            log.warning("политика не перечитана, используется прежняя: %s", e)
            return False
        self._mtime = mtime
        self._apply(new)
        log.info("политика перечитана: %s", self.policy_path)
        return True

    def decide(self, text: str, user: str, service: str,
               session: Optional[MaskResult] = None) -> Decision:
        """session — общий сеанс маскирования для всех текстов одного запроса."""
        if service in self.policy.blocked_services:
            return Decision(BLOCK, text, reason="сервис запрещён политикой")
        findings = self.detector.scan(text)

        risk = None
        if self.risk_client is not None and len(text.strip()) >= MIN_RISK_TEXT:
            risk = self.risk_client.risk(text)

        actions = {id(f): self.policy.action_for(user, service, f.category) for f in findings}
        sem_action = None
        if risk and risk.get("leak"):
            sem_action = self.policy.action_for(user, service, SEMANTIC)
            if sem_action == MASK:              # смысловую утечку нельзя замаскировать
                sem_action = ALLOW
        overall = strongest(list(actions.values()) + ([sem_action] if sem_action else []))

        if overall == BLOCK:
            cats = sorted({f.category for f in findings if actions[id(f)] == BLOCK}
                          | ({SEMANTIC} if sem_action == BLOCK else set()))
            reason = "запрещённые категории: " + ", ".join(cats)
            if sem_action == BLOCK:
                reason += f" (смысловая утечка: {risk.get('category')}, риск {risk.get('risk')})"
            return Decision(BLOCK, text, findings, reason=reason, risk=risk)
        to_mask = [f for f in findings if actions[id(f)] == MASK]
        if not to_mask:
            reason = f"смысловая утечка: {risk.get('category')}, риск {risk.get('risk')}" if sem_action else ""
            return Decision(ALLOW, text, findings, reason=reason, risk=risk)
        mr = mask(text, to_mask, session)
        return Decision(MASK, mr.text, findings, mr, risk=risk)

    def decide_all(self, texts: list[str], user: str, service: str) -> tuple[list[Decision], MaskResult]:
        """Решения по всем текстам запроса в одном сеансе маскирования."""
        self.maybe_reload()
        session = MaskResult()
        return [self.decide(t, user, service, session) for t in texts], session
