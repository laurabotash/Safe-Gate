"""Ядро обнаружения конфиденциальных данных.

Одно ядро используют все точки контроля подсистемы: прокси, API-шлюз
и ICAP-интерфейс. Вход — текст запроса, выход — список находок
с позициями в исходном тексте.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Iterable, Optional

from .normalize import normalize
from .rules import RULES, Rule, dictionary_rule


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    label: str
    start: int   # позиция в исходном тексте
    end: int
    value: str   # исходный фрагмент; в журнал не попадает

    def to_event(self) -> dict:
        """Описание находки для журнала — без исходного значения."""
        d = asdict(self)
        d.pop("value")
        return d


class Detector:
    def __init__(self, rules: Optional[Iterable[Rule]] = None, dictionary: Optional[list[str]] = None):
        self.rules = list(rules) if rules is not None else list(RULES)
        if dictionary:
            r = dictionary_rule(dictionary)
            if r:
                self.rules.append(r)

    def scan(self, text: str) -> list[Finding]:
        norm = normalize(text)
        candidates: list[tuple[int, Finding]] = []
        for rule in self.rules:
            for m in rule.pattern.finditer(norm.text):
                s, e = m.span(rule.group)
                if s == e:
                    continue
                if rule.validator and not rule.validator(norm.text[s:e]):
                    continue
                os_, oe = norm.span_to_original(s, e)
                candidates.append((rule.priority, Finding(
                    rule.rule_id, rule.category, rule.label, os_, oe, text[os_:oe])))
        return _resolve_overlaps(candidates)


def _resolve_overlaps(cands: list[tuple[int, Finding]]) -> list[Finding]:
    """Из пересекающихся находок оставляет более приоритетную (при равенстве — длинную)."""
    cands.sort(key=lambda c: (-c[0], -(c[1].end - c[1].start), c[1].start))
    chosen: list[Finding] = []
    for _, f in cands:
        if all(f.end <= c.start or f.start >= c.end for c in chosen):
            chosen.append(f)
    return sorted(chosen, key=lambda f: f.start)
