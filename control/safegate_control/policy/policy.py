"""Модуль политик.

Правило политики: «пользователь × ИИ-сервис × категория данных → действие».
Действия: allow (пропустить), mask (замаскировать), block (заблокировать
с уведомлением сотрудника). Правила просматриваются сверху вниз,
применяется первое подходящее; "*" подходит к любому значению.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

ALLOW, MASK, BLOCK = "allow", "mask", "block"
ACTIONS = (ALLOW, MASK, BLOCK)
_STRENGTH = {ALLOW: 0, MASK: 1, BLOCK: 2}


@dataclass(frozen=True)
class PolicyRule:
    user: str = "*"
    service: str = "*"
    category: str = "*"
    action: str = MASK

    def matches(self, user: str, service: str, category: str) -> bool:
        return all(p == "*" or p == v for p, v in
                   ((self.user, user), (self.service, service), (self.category, category)))


@dataclass
class Policy:
    rules: list[PolicyRule] = field(default_factory=list)
    default_action: str = MASK
    services: dict[str, str] = field(default_factory=dict)  # домен -> название ИИ-сервиса
    blocked_services: set[str] = field(default_factory=set)  # сервисы, запрещённые целиком
    dictionary: list[str] = field(default_factory=list)       # корпоративный словарь

    def action_for(self, user: str, service: str, category: str) -> str:
        for r in self.rules:
            if r.matches(user, service, category):
                return r.action
        return self.default_action

    def service_for_host(self, host: str) -> Optional[str]:
        """Определяет ИИ-сервис по домену (учитываются поддомены)."""
        host = host.lower().rstrip(".")
        for domain, name in self.services.items():
            if host == domain or host.endswith("." + domain):
                return name
        return None

    def domain_for_host(self, host: str) -> Optional[str]:
        """Домен ИИ-сервиса из списка политики (для событий журнала: chatgpt.com)."""
        host = host.lower().rstrip(".")
        for domain in self.services:
            if host == domain or host.endswith("." + domain):
                return domain
        return None

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        rules = [PolicyRule(**r) for r in d.get("rules", [])]
        for r in rules:
            if r.action not in ACTIONS:
                raise ValueError(f"неизвестное действие в политике: {r.action}")
        return cls(rules=rules,
                   default_action=d.get("default_action", MASK),
                   services=d.get("services", {}),
                   blocked_services=set(d.get("blocked_services", [])),
                   dictionary=d.get("dictionary", []))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def strongest(actions: list[str]) -> str:
    return max(actions, key=_STRENGTH.__getitem__, default=ALLOW)
