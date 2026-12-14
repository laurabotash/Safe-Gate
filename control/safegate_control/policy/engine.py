"""Принятие решения по запросу: ядро обнаружения + политика + маскирование.

Этот модуль — общая точка, которую вызывают прокси, API-шлюз и ICAP.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..core.detector import Detector, Finding
from ..masking.masker import MaskResult, mask
from .policy import ALLOW, BLOCK, MASK, Policy, strongest


@dataclass
class Decision:
    action: str                         # итоговое действие по запросу
    text: str                           # текст для отправки (замаскированный или исходный)
    findings: list[Finding] = field(default_factory=list)
    mask_result: Optional[MaskResult] = None
    reason: str = ""

    def to_event(self, user: str, service: str, point: str) -> dict:
        """Событие для журнала: без исходных значений."""
        return {
            "point": point, "user": user, "service": service, "action": self.action,
            "reason": self.reason,
            "categories": sorted({f.category for f in self.findings}),
            "findings": [f.to_event() for f in self.findings],
        }


class Engine:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.detector = Detector(dictionary=policy.dictionary)

    def decide(self, text: str, user: str, service: str,
               session: Optional[MaskResult] = None) -> Decision:
        """session — общий сеанс маскирования для всех текстов одного запроса."""
        if service in self.policy.blocked_services:
            return Decision(BLOCK, text, reason="сервис запрещён политикой")
        findings = self.detector.scan(text)
        if not findings:
            return Decision(ALLOW, text)
        actions = {id(f): self.policy.action_for(user, service, f.category) for f in findings}
        overall = strongest(list(actions.values()))
        if overall == BLOCK:
            cats = sorted({f.category for f in findings if actions[id(f)] == BLOCK})
            return Decision(BLOCK, text, findings, reason="запрещённые категории: " + ", ".join(cats))
        to_mask = [f for f in findings if actions[id(f)] == MASK]
        if not to_mask:
            return Decision(ALLOW, text, findings)
        mr = mask(text, to_mask, session)
        return Decision(MASK, mr.text, findings, mr)

    def decide_all(self, texts: list[str], user: str, service: str) -> tuple[list[Decision], MaskResult]:
        """Решения по всем текстам запроса в одном сеансе маскирования."""
        session = MaskResult()
        return [self.decide(t, user, service, session) for t in texts], session
