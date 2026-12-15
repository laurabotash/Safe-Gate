"""Аутентификация веб-панели с разграничением ролей.

Роли:
  admin   — администратор безопасности: всё, что аудитор, плюс изменение
            политик, списка ИИ-сервисов и корпоративного словаря;
  auditor — аудитор: только просмотр журнала, статистики, отчётов, аномалий
            и проверка целостности журнала.

Пароли хранятся как PBKDF2-HMAC-SHA256 (200 000 итераций, соль 16 байт).
Сессия — подписанный HMAC-SHA256 токен в cookie (HttpOnly, SameSite=Strict)
со сроком действия 8 часов. Секрет подписи — SAFEGATE_PANEL_SECRET или
случайный ключ в data/panel.secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, select

from safegate_analysis.config import BASE, env

ROLES = ("admin", "auditor")
SESSION_TTL = 8 * 3600
ITERATIONS = 200_000

metadata = MetaData()
users = Table(
    "panel_users", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("username", String(64), unique=True, nullable=False),
    Column("password_hash", String(256), nullable=False),
    Column("role", String(16), nullable=False),
)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${dk.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except ValueError:
        return False


def _secret() -> bytes:
    if env("SAFEGATE_PANEL_SECRET"):
        return env("SAFEGATE_PANEL_SECRET").encode()
    path = BASE / "data" / "panel.secret"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_hex(32))
        path.chmod(0o600)
    return path.read_text().strip().encode()


class UserStore:
    def __init__(self, url: str, secret: bytes | None = None):
        self.engine = create_engine(url, future=True)
        metadata.create_all(self.engine)
        self.secret = secret or _secret()

    # --- пользователи ---------------------------------------------------
    def add(self, username: str, password: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError(f"роль должна быть одной из: {', '.join(ROLES)}")
        if len(password) < 8:
            raise ValueError("пароль должен быть не короче 8 символов")
        with self.engine.begin() as c:
            if c.execute(select(users.c.id).where(users.c.username == username)).first():
                c.execute(users.update().where(users.c.username == username)
                          .values(password_hash=hash_password(password), role=role))
            else:
                c.execute(users.insert().values(username=username, role=role,
                                                password_hash=hash_password(password)))

    def list(self) -> list[dict]:
        with self.engine.connect() as c:
            return [{"username": r.username, "role": r.role}
                    for r in c.execute(select(users).order_by(users.c.username))]

    def authenticate(self, username: str, password: str) -> dict | None:
        with self.engine.connect() as c:
            r = c.execute(select(users).where(users.c.username == username)).first()
        if r is None:
            hash_password(password)                      # одинаковое время ответа
            return None
        return {"username": r.username, "role": r.role} if check_password(password, r.password_hash) else None

    # --- сессии ---------------------------------------------------------
    def issue(self, user: dict) -> str:
        payload = json.dumps({"u": user["username"], "r": user["role"],
                              "exp": int(time.time()) + SESSION_TTL}).encode()
        body = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        sig = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def verify(self, token: str | None) -> dict | None:
        if not token or "." not in token:
            return None
        body, sig = token.rsplit(".", 1)
        good = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except ValueError:
            return None
        if data.get("exp", 0) < time.time():
            return None
        return {"username": data["u"], "role": data["r"]}
