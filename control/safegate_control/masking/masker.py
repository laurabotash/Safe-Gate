"""Обратимое маскирование.

Найденные значения заменяются метками вида [ТЕЛЕФОН_1]. Одинаковые
значения получают одну метку. Таблица замен живёт только в памяти
на время одного запроса и удаляется после восстановления ответа.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..core.detector import Finding


@dataclass
class MaskResult:
    text: str
    replacements: dict[str, str] = field(default_factory=dict)  # метка -> исходное значение

    def restore(self, answer: str) -> str:
        """Подставляет исходные значения обратно в ответ ИИ-сервиса."""
        for tag, value in sorted(self.replacements.items(), key=lambda kv: -len(kv[0])):
            answer = answer.replace(tag, value)
        return answer

    def forget(self) -> None:
        self.replacements.clear()


def mask(text: str, findings: list[Finding]) -> MaskResult:
    counters: dict[str, int] = {}
    by_value: dict[tuple[str, str], str] = {}
    result = MaskResult(text="")
    parts: list[str] = []
    pos = 0
    for f in sorted(findings, key=lambda f: f.start):
        key = (f.label, f.value)
        tag = by_value.get(key)
        if tag is None:
            counters[f.label] = counters.get(f.label, 0) + 1
            tag = f"[{f.label}_{counters[f.label]}]"
            by_value[key] = tag
            result.replacements[tag] = f.value
        parts.append(text[pos:f.start])
        parts.append(tag)
        pos = f.end
    parts.append(text[pos:])
    result.text = "".join(parts)
    return result
