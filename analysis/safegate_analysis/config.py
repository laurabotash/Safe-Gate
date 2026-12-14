"""Настройки подсистемы анализа (через переменные окружения).

SAFEGATE_DB            — строка подключения SQLAlchemy.
                         На Raspberry Pi: postgresql+psycopg://safegate:пароль@localhost/safegate
                         По умолчанию: SQLite-файл data/safegate.db (для разработки и тестов).
SAFEGATE_API_KEY       — ключ, с которым подсистема контроля отправляет события.
SAFEGATE_MODEL         — путь к обученной модели классификации.
SAFEGATE_TG_TOKEN      — токен Telegram-бота (если пусто — Telegram выключен).
SAFEGATE_TG_CHAT       — chat_id администратора безопасности.
SAFEGATE_SMTP_HOST/PORT/USER/PASSWORD, SAFEGATE_MAIL_TO — оповещения по почте.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]          # папка analysis/


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def db_url() -> str:
    default = f"sqlite:///{BASE / 'data' / 'safegate.db'}"
    url = env("SAFEGATE_DB", default)
    if url.startswith("sqlite:///"):
        Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    return url


def model_path() -> Path:
    return Path(env("SAFEGATE_MODEL", str(BASE / "models" / "leak_clf.joblib")))
