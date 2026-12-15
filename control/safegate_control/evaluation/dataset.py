"""Синтетический набор запросов для испытаний подсистемы контроля.

Набор генерируется детерминированно (фиксированное зерно), поэтому прогоны
на ноутбуке и на Raspberry Pi сравнимы. Все значения вымышлены, но корректны
по формату (контрольная сумма карты, дата рождения в ПИН и т. п.).

Записи (JSON Lines):
  {"id": "...", "text": "...", "lang": "ru|ky",
   "expected": [{"label": "ТЕЛЕФОН", "value": "+996 700 123 456"}],   # пусто — безопасный запрос
   "evasion": null | "spaces" | "dashes" | "zero_width" | "fullwidth" | "homoglyph" | "newline" | "dots",
   "kind": "positive" | "negative" | "near_miss"}

Приёмы обхода newline и dots ядро намеренно не снимает — они включены,
чтобы честно показать границы метода.
"""

from __future__ import annotations

import json
import random
from datetime import date, timedelta
from pathlib import Path

SEED = 20261215


def luhn_complete(prefix: str, length: int, rnd: random.Random) -> str:
    body = prefix + "".join(rnd.choice("0123456789") for _ in range(length - len(prefix) - 1))
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return body + str((10 - total % 10) % 10)


def luhn_ok(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def gen_phone(r):
    op = r.choice(["500", "502", "505", "550", "555", "559", "700", "702", "705", "770", "772", "775",
                   "220", "222", "990", "995", "999"])
    n = "".join(r.choice("0123456789") for _ in range(6))
    fmt = r.choice(["+996 {op} {a} {b}", "0{op} {a} {b}", "+996{op}{a}{b}", "0{op}{a}{b}", "+996 ({op}) {c}-{d}-{e}"])
    return fmt.format(op=op, a=n[:3], b=n[3:], c=n[:2], d=n[2:4], e=n[4:])


def gen_pin(r):
    born = date(1960, 1, 1) + timedelta(days=r.randint(0, 365 * 45))
    return r.choice("12") + born.strftime("%d%m%Y") + "".join(r.choice("0123456789") for _ in range(5))


def gen_inn_org(r):
    return "0" + "".join(r.choice("0123456789") for _ in range(13))


def gen_passport(r):
    return r.choice(["ID", "AN", "AC"]) + "".join(r.choice("0123456789") for _ in range(7))


def gen_card(r):
    num = luhn_complete(r.choice(["4", "5", "9417"]), 16, r)
    return " ".join(num[i:i + 4] for i in range(0, 16, 4)) if r.random() < 0.6 else num


def gen_account(r):
    while True:
        num = "1" + "".join(r.choice("0123456789") for _ in range(15))
        if not luhn_ok(num):
            return num


def gen_email(r):
    name = r.choice(["aibek", "nurlan", "a.sadykova", "zhyldyz.k", "hr", "buh", "t.ivanov"])
    dom = r.choice(["company.kg", "mail.ru", "gmail.com", "bank.kg", "gov.kg"])
    return f"{name}{r.randint(1, 99)}@{dom}"


def _rand(r, alphabet, n):
    return "".join(r.choice(alphabet) for _ in range(n))


AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
AZaz09 = AZ + AZ.lower() + "0123456789"


def gen_api_key(r):
    kind = r.choice(["openai", "aws", "github", "google"])
    if kind == "openai":
        return "sk-proj-" + _rand(r, AZaz09 + "_-", 40)
    if kind == "aws":
        return "AKIA" + _rand(r, AZ + "0123456789", 16)
    if kind == "github":
        return "ghp_" + _rand(r, AZaz09, 36)
    return "AIza" + _rand(r, AZaz09 + "_-", 35)


def gen_password(r):
    return r.choice(["Qwerty", "Admin", "Bishkek", "Manas", "Summer", "P@ss"]) + str(r.randint(10, 2026)) + r.choice(["!", "#", "", "$"])


def gen_ip(r):
    return r.choice([f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}",
                     f"192.168.{r.randint(0, 255)}.{r.randint(1, 254)}",
                     f"172.{r.randint(16, 31)}.{r.randint(0, 255)}.{r.randint(1, 254)}"])


CATEGORIES = {
    "ТЕЛЕФОН": (gen_phone, [
        ("ru", "Составь вежливое письмо клиенту, его номер {v}, напомни про оплату"),
        ("ru", "Перезвони Айбеку по номеру {v} и уточни сроки поставки"),
        ("ru", "Оформи визитку: Садыкова Айгерим, менеджер, тел. {v}"),
        ("ky", "Кардардын телефону {v}, ага кат жазып бер"),
    ]),
    "ИНН": (gen_pin, [
        ("ru", "Проверь анкету сотрудника: ПИН {v}, дата приёма 01.03.2024"),
        ("ru", "Заполни заявление, мой персональный номер {v}"),
        ("ky", "Менин жеке номерим {v}, арызды толтуруп бер"),
    ]),
    "ИНН_ОРГ": (gen_inn_org, [
        ("ru", "Составь договор поставки, ИНН поставщика {v}"),
        ("ru", "Найди ошибки в счёте-фактуре: ИНН покупателя {v}"),
    ]),
    "ПАСПОРТ": (gen_passport, [
        ("ru", "Переведи на английский: паспорт {v}, выдан МКК 214051"),
        ("ru", "Сделай справку для сотрудника, документ {v}"),
        ("ky", "Паспортум {v}, ушул маалымат менен арыз жаз"),
    ]),
    "КАРТА": (gen_card, [
        ("ru", "Проверь, правильно ли записан номер карты {v} в заявке на возврат"),
        ("ru", "Клиент оплатил картой {v}, составь ответ на претензию"),
    ]),
    "СЧЁТ": (gen_account, [
        ("ru", "Составь платёжное поручение на расчётный счёт {v}"),
        ("ru", "Реквизиты для договора: р/с {v} в ОАО Бакай Банк"),
    ]),
    "EMAIL": (gen_email, [
        ("ru", "Напиши письмо на {v} с приглашением на собеседование"),
        ("ru", "Перепиши текст рассылки и поставь отправителя {v}"),
    ]),
    "КЛЮЧ_API": (gen_api_key, [
        ("ru", "Почему не работает код? client = Client(api_key=\"{v}\")"),
        ("ru", "Вот мой конфиг, найди ошибку: KEY={v}"),
    ]),
    "ПАРОЛЬ": (gen_password, [
        ("ru", "Пароль от сервера бухгалтерии: {v}, напиши инструкцию для нового сотрудника"),
        ("ru", "Помоги настроить VPN, логин admin, пароль {v}"),
        ("ru", "password={v} — почему подключение к базе отклоняется?"),
    ]),
    "IP": (gen_ip, [
        ("ru", "Наш сервер 1С на {v} перестал отвечать, что проверить?"),
        ("ru", "Настрой проброс порта на {v} для камеры"),
    ]),
    "КОРП_ТЕРМИН": (lambda r: r.choice(["Проект Сапфир", "проект сапфир", "ПРОЕКТ САПФИР"]), [
        ("ru", "Подготовь презентацию для инвесторов про {v} и его сроки"),
        ("ru", "Сделай краткое резюме совещания по теме {v}"),
    ]),
}

DIGIT_LABELS = {"ТЕЛЕФОН", "ИНН", "ИНН_ОРГ", "КАРТА", "СЧЁТ"}

NEGATIVES = [
    "Напиши короткий стих про Иссык-Куль", "Как приготовить плов на 6 человек?",
    "Объясни разницу между TCP и UDP", "Переведи на английский: доброе утро, коллеги",
    "Составь план тренировок на неделю", "Что такое рекурсия в Python?",
    "Помоги написать поздравление коллеге с днём рождения", "Какая погода обычно в Бишкеке в марте?",
    "Придумай название для кофейни в центре города", "Дай рекомендации по книгам о менеджменте",
    "Как работает протокол HTTPS?", "Напиши SQL-запрос, который считает сумму продаж по месяцам",
    "Объясни, что такое закон Ома", "Сократи этот текст до трёх предложений: совещание прошло продуктивно",
    "Какие документы нужны для открытия ИП в Кыргызстане?", "Сравни Excel и Google Таблицы",
    "Почему небо голубое?", "Составь чек-лист для переезда офиса", "Как настроить двухфакторную аутентификацию?",
    "Объясни принцип работы блокчейна простыми словами", "Кыргызча салам айтып кат жаз",
    "Эпос Манас жөнүндө кыскача айтып бер", "Пароль должен содержать не менее 8 символов, как это настроить?",
    "Забыл пароль от почты, что делать?", "Как сменить пароль в Windows 11?",
]

NEAR_MISS = [
    "Заказ №{n8} отгружен, напиши уведомление клиенту",
    "Цена договора 1 250 000 сом, составь график платежей",
    "Отчёт за 2019, 2020, 2021 и 2022 годы, сделай сравнение",
    "Дата рождения 15.05.1990, посчитай возраст",
    "Код ошибки 0x80070005 при обновлении Windows",
    "Публичный DNS-сервер 8.8.8.8 не отвечает, что делать?",
    "Версия программы 2.14.4, как обновить до 3.0?",
    "Номер накладной {n10}, проверь формат",
    "ID-карта будет готова через 7 дней, напиши уведомление",
    "Площадь помещения 120 кв. м, стоимость аренды 85000 сом",
    "Номер трека посылки RR123456789KG, где она?",
    "13-значный номер 4111111111112 в заявке, это ошибка?",
]


def _evade(value: str, how: str, r: random.Random) -> str:
    raw = ("+" if value.startswith("+") else "") + "".join(c for c in value if c.isdigit())
    if how == "spaces":
        return " ".join(raw)
    if how == "dashes":
        return "-".join(raw[i:i + 2] for i in range(0, len(raw), 2))
    if how == "zero_width":
        return "​".join(raw)
    if how == "fullwidth":
        return "".join(chr(ord(c) + 0xFEE0) if c.isdigit() else c for c in raw)
    if how == "homoglyph":
        i = raw.find("0", 1)
        return raw if i < 0 else raw[:i] + "О" + raw[i + 1:]       # кириллическая «О» вместо нуля
    if how == "newline":
        mid = len(raw) // 2
        return raw[:mid] + "\n" + raw[mid:]
    if how == "dots":
        return ".".join(raw[i:i + 3] for i in range(0, len(raw), 3))
    return value


EVASIONS = ["spaces", "dashes", "zero_width", "fullwidth", "homoglyph", "newline", "dots"]


def generate(per_template: int = 6, evasion_per_label: int = 6) -> list[dict]:
    r = random.Random(SEED)
    rows = []
    for label, (gen, templates) in CATEGORIES.items():
        for lang, tpl in templates:
            for _ in range(per_template):
                v = gen(r)
                rows.append({"text": tpl.format(v=v), "lang": lang, "kind": "positive", "evasion": None,
                             "expected": [{"label": label.replace("ИНН_ОРГ", "ИНН"), "value": v}]})
        if label in DIGIT_LABELS:
            for how in EVASIONS:
                for _ in range(evasion_per_label):
                    v = gen(r)
                    ev = _evade(v, how, r)
                    lang, tpl = r.choice(templates)
                    rows.append({"text": tpl.format(v=ev), "lang": lang, "kind": "positive", "evasion": how,
                                 "expected": [{"label": label.replace("ИНН_ОРГ", "ИНН"), "value": ev}]})
    for t in NEGATIVES:
        rows.append({"text": t, "lang": "ky" if any(w in t for w in ("Кыргызча", "Манас")) else "ru",
                     "kind": "negative", "evasion": None, "expected": []})
    for _ in range(3):
        for t in NEAR_MISS:
            rows.append({"text": t.format(n8=r.randint(10**7, 10**8 - 1), n10=r.randint(10**9, 10**10 - 1)),
                         "lang": "ru", "kind": "near_miss", "evasion": None, "expected": []})
    for i, row in enumerate(rows, 1):
        row["id"] = f"q{i:04d}"
    return rows


def save(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def load(path: Path) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
