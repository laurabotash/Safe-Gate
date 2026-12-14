"""Обратимое маскирование.

Найденные значения заменяются метками вида [ТЕЛЕФОН_1]. Одинаковые
значения получают одну метку. Таблица замен (хранилище замен) живёт
только в памяти на время обработки одного запроса и очищается после
восстановления ответа.

MaskResult — сеанс маскирования: если в запросе несколько сообщений,
все они маскируются в одном сеансе, и метки не повторяются.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.detector import Finding

TAG_RE = re.compile(r"\[[A-ZА-ЯЁ_]+_\d+\]")


@dataclass
class MaskResult:
    text: str = ""
    replacements: dict[str, str] = field(default_factory=dict)  # метка -> исходное значение
    _counters: dict[str, int] = field(default_factory=dict, repr=False)
    _by_value: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)

    def tag_for(self, label: str, value: str) -> str:
        key = (label, value)
        tag = self._by_value.get(key)
        if tag is None:
            self._counters[label] = self._counters.get(label, 0) + 1
            tag = f"[{label}_{self._counters[label]}]"
            self._by_value[key] = tag
            self.replacements[tag] = value
        return tag

    def restore(self, answer: str) -> str:
        """Подставляет исходные значения обратно в ответ ИИ-сервиса."""
        if not self.replacements:
            return answer
        return TAG_RE.sub(lambda m: self.replacements.get(m.group(0), m.group(0)), answer)

    def forget(self) -> None:
        """Удаляет исходные значения из памяти после обработки ответа."""
        self.replacements.clear()
        self._by_value.clear()


def mask(text: str, findings: list[Finding], session: MaskResult | None = None) -> MaskResult:
    """Маскирует text. Если передан session, метки берутся из общего сеанса."""
    s = session if session is not None else MaskResult()
    parts: list[str] = []
    pos = 0
    for f in sorted(findings, key=lambda f: f.start):
        parts.append(text[pos:f.start])
        parts.append(s.tag_for(f.label, f.value))
        pos = f.end
    parts.append(text[pos:])
    s.text = "".join(parts)
    return s


class StreamRestorer:
    """Восстановление значений в потоковом ответе (stream=true).

    Метка может прийти разрезанной между фрагментами ("[ТЕЛЕ" + "ФОН_1]"),
    поэтому хвост, похожий на начало метки, придерживается до следующего фрагмента.
    """

    MAX_TAG = 40

    def __init__(self, session: MaskResult):
        self.session = session
        self.buf = ""

    def feed(self, chunk: str) -> str:
        self.buf += chunk
        cut = self.buf.rfind("[")
        if cut != -1 and "]" not in self.buf[cut:] and len(self.buf) - cut <= self.MAX_TAG:
            ready, self.buf = self.buf[:cut], self.buf[cut:]
        else:
            ready, self.buf = self.buf, ""
        return self.session.restore(ready)

    def flush(self) -> str:
        ready, self.buf = self.buf, ""
        return self.session.restore(ready)
