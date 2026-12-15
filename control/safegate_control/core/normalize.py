"""Нормализация текста запроса против приёмов обхода проверки.

Приёмы, которые снимает нормализация:
  * символы нулевой ширины и мягкие переносы внутри значения;
  * полноширинные и «математические» цифры и буквы (NFKC);
  * кириллические буквы-двойники в латинских значениях (О/0 в номерах и т. п.);
  * разделители между цифрами: "0 7 0 0-1 2 3 4 5 6" -> "0700123456"
    (пробел, дефис, подчёркивание, скобки).

Нормализованный текст хранит карту позиций: для каждого символа — индекс
в исходном тексте. По ней найденный фрагмент переводится обратно
в исходные координаты, и маскируется именно то, что написал сотрудник.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿", "­"}

# Буквы, похожие на цифры: применяются только между цифрами.
DIGIT_LOOKALIKES = {"O": "0", "О": "0", "o": "0", "о": "0", "l": "1", "I": "1", "З": "3"}

# Разделители, которые сотрудник может вставить между цифрами.
# Точка и косая черта не входят: иначе склеятся IP-адреса и даты.
DIGIT_SEPARATORS = {" ", "-", "_", "(", ")", " "}


@dataclass(frozen=True)
class Normalized:
    text: str
    index: list[int]  # index[i] — позиция символа text[i] в исходном тексте

    def span_to_original(self, start: int, end: int) -> tuple[int, int]:
        """Переводит интервал [start, end) нормализованного текста в исходный."""
        return self.index[start], self.index[end - 1] + 1


def _nfkc_with_index(src: str) -> tuple[list[str], list[int]]:
    chars: list[str] = []
    idx: list[int] = []
    for i, ch in enumerate(src):
        if ch in ZERO_WIDTH:
            continue
        for out in unicodedata.normalize("NFKC", ch):
            chars.append(out)
            idx.append(i)
    return chars, idx


def _is_digitish(ch: str) -> bool:
    return ch.isdigit() or ch in DIGIT_LOOKALIKES


def normalize(src: str, max_digit_gap: int = 2) -> Normalized:
    """Возвращает нормализованный текст и карту позиций.

    max_digit_gap — сколько подряд разделителей допускается между цифрами,
    чтобы они считались одним числом.
    """
    chars, idx = _nfkc_with_index(src)
    out: list[str] = []
    out_idx: list[int] = []
    n = len(chars)
    i = 0
    while i < n:
        ch = chars[i]
        prev_digit = bool(out) and out[-1].isdigit()

        # Буква-двойник превращается в цифру, если стоит после цифры и дальше идёт цифра
        # или конец слова («077262443О» — кириллическая «О» вместо последнего нуля).
        nxt = chars[i + 1] if i + 1 < n else ""
        if ch in DIGIT_LOOKALIKES and prev_digit and (_is_digitish(nxt) or not nxt.isalnum()):
            out.append(DIGIT_LOOKALIKES[ch])
            out_idx.append(idx[i])
            i += 1
            continue

        # Разделители между цифрами пропускаются.
        if ch in DIGIT_SEPARATORS and prev_digit:
            j = i
            while j < n and chars[j] in DIGIT_SEPARATORS and j - i < max_digit_gap:
                j += 1
            if j < n and chars[j].isdigit() and j - i <= max_digit_gap:
                i = j
                continue

        out.append(ch)
        out_idx.append(idx[i])
        i += 1
    return Normalized("".join(out), out_idx)
