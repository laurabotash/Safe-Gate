"""Правила распознавания конфиденциальных данных.

Каждое правило — регулярное выражение плюс необязательная проверка
(контрольная сумма, корректность даты). Правила применяются
к нормализованному тексту (см. normalize.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Callable, Optional


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str          # категория данных, по ней работает политика
    label: str             # метка для маскирования: [ТЕЛЕФОН_1]
    pattern: re.Pattern
    group: int = 0         # какая группа совпадения — само значение
    validator: Optional[Callable[[str], bool]] = None
    priority: int = 50     # при пересечении побеждает больший приоритет


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return len(digits) >= 13 and total % 10 == 0


def inn_kg_ok(inn: str) -> bool:
    """ПИН физического лица КР: 1|2 + ДДММГГГГ + 5 цифр; ИНН организации начинается с 0."""
    if len(inn) != 14 or not inn.isdigit():
        return False
    if inn[0] == "0":
        return True
    if inn[0] not in "12":
        return False
    try:
        born = date(int(inn[5:9]), int(inn[3:5]), int(inn[1:3]))
    except ValueError:
        return False
    return 1900 <= born.year <= date.today().year


def not_card(number: str) -> bool:
    return not luhn_ok(number)


# Цифровые значения не должны быть частью более длинного числа.
NB = r"(?<!\d)"
NA = r"(?!\d)"

RULES: list[Rule] = [
    Rule("private_key", "SECRET", "КЛЮЧ",
         re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
         priority=95),
    Rule("api_key_openai", "SECRET", "КЛЮЧ_API",
         re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"), priority=90),
    Rule("api_key_aws", "SECRET", "КЛЮЧ_API", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), priority=90),
    Rule("api_key_github", "SECRET", "КЛЮЧ_API",
         re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), priority=90),
    Rule("api_key_google", "SECRET", "КЛЮЧ_API",
         re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), priority=90),
    Rule("api_key_slack", "SECRET", "КЛЮЧ_API",
         re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"), priority=90),
    # «пароль: X», «password=X» — значение после двоеточия или знака равенства
    Rule("password", "SECRET", "ПАРОЛЬ",
         re.compile(r"(?i)(?<!\w)(?:парол\w*|password|passwd|pwd|pass)(?!\w)(?:\s+от(?:\s+[^\s:=]+){1,3})?\s*[:=]\s*([^\s,;]{4,})"),
         group=1, priority=85),
    # «пароль Qwerty123!», «пароль — Qwerty123»: без двоеточия значение должно содержать цифру
    # или спецсимвол, иначе это обычная фраза («пароль должен содержать…»)
    Rule("password_plain", "SECRET", "ПАРОЛЬ",
         re.compile(r"(?i)(?<!\w)(?:парол\w*|password|passwd|pwd)(?!\w)(?:\s+от(?:\s+[^\s:=,—–-]+){1,3})?(?:\s*[—–-]\s*|\s+)"
                    r"((?=[^\s,;]*[\d!@#$%^&*_+=?])[^\s,;]{4,})"),
         group=1, priority=84),
    Rule("passport_kg", "PERSONAL", "ПАСПОРТ",
         re.compile(r"(?i)\b(?:ID|AN|AC)\s?\d{7}" + NA), priority=80),
    Rule("inn_kg", "PERSONAL", "ИНН",
         re.compile(NB + r"[012]\d{13}" + NA), validator=inn_kg_ok, priority=75),
    Rule("card", "FINANCIAL", "КАРТА",
         re.compile(NB + r"\d{13,19}" + NA), validator=luhn_ok, priority=70),
    Rule("account_kg", "FINANCIAL", "СЧЁТ",
         re.compile(NB + r"1\d{15}" + NA), validator=not_card, priority=65),
    Rule("phone_kg", "PERSONAL", "ТЕЛЕФОН",
         re.compile(NB + r"(?:\+?996|0)[2-9]\d{8}" + NA), priority=60),
    Rule("email", "PERSONAL", "EMAIL",
         re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), priority=60),
    Rule("ip_private", "INFRA", "IP",
         re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"),
         priority=55),
]


def dictionary_rule(terms: list[str]) -> Optional[Rule]:
    """Правило для корпоративного словаря (названия проектов, клиентов и т. п.)."""
    terms = [t.strip() for t in terms if t.strip()]
    if not terms:
        return None
    alt = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return Rule("corp_dictionary", "CORPORATE", "КОРП_ТЕРМИН",
                re.compile(rf"(?i)(?<!\w)(?:{alt})(?!\w)"), priority=50)
