"""Журнал аудита с защитой целостности хэш-цепочкой.

Каждая запись хранит хэш предыдущей записи (prev_hash) и собственный хэш:
    hash_i = SHA-256(hash_{i-1} || канонический JSON полей записи i)
Изменение, удаление или вставка любой записи нарушает цепочку,
что обнаруживается функцией verify() (гипотеза H4).

Хранилище: PostgreSQL на Raspberry Pi; SQLite — для разработки и тестов.
Исходные конфиденциальные значения в журнал не попадают: событие содержит
только категории, правило, позицию и решение (см. contracts/events.md).
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import (JSON, Column, DateTime, Float, Integer, MetaData, String, Table,
                        Text, create_engine, select)

GENESIS = "0" * 64
ACTIONS = {"allow", "mask", "block", "warn", "error", "detect", "config", "login"}
POINTS = {"proxy", "api", "dns", "extension", "monitor", "icap", "panel"}

metadata = MetaData()
events = Table(
    "audit_events", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("time", DateTime(timezone=True), nullable=False, index=True),
    Column("point", String(32), nullable=False),        # точка контроля
    Column("user", String(128), nullable=False, index=True),
    Column("service", String(128), nullable=False, index=True),
    Column("action", String(16), nullable=False, index=True),
    Column("reason", Text, default=""),
    Column("categories", JSON, default=list),
    Column("findings", JSON, default=list),
    Column("risk", Float, nullable=True),               # вероятность смысловой утечки (ML)
    Column("prev_hash", String(64), nullable=False),
    Column("hash", String(64), nullable=False, unique=True),
)

HASHED_FIELDS = ("time", "point", "user", "service", "action", "reason",
                 "categories", "findings", "risk")


def _iso(t: datetime) -> str:
    if t.tzinfo is None:                                # SQLite теряет часовой пояс
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc).isoformat(timespec="microseconds")


def canonical(rec: dict) -> str:
    data = {k: rec.get(k) for k in HASHED_FIELDS}
    data["time"] = _iso(data["time"])
    if data["risk"] is not None:
        data["risk"] = round(float(data["risk"]), 6)
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def chain_hash(prev_hash: str, rec: dict) -> str:
    return hashlib.sha256((prev_hash + canonical(rec)).encode("utf-8")).hexdigest()


def normalize(event: dict) -> dict:
    """Проверка и приведение события подсистемы контроля к записи журнала."""
    action = str(event.get("action", "")).lower()
    if action not in ACTIONS:
        raise ValueError(f"неизвестное действие: {action!r}")
    t = event.get("time")
    if isinstance(t, str):
        t = datetime.fromisoformat(t.replace("Z", "+00:00"))
    if t is None:
        t = datetime.now(timezone.utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    findings = event.get("findings") or []
    for f in findings:                                  # защита от утечки через журнал
        for key in ("value", "text", "original"):
            f.pop(key, None)
    return {
        "time": t,
        "point": str(event.get("point", "proxy")),
        "user": str(event.get("user") or "unknown"),
        "service": str(event.get("service") or "unknown"),
        "action": action,
        "reason": str(event.get("reason") or ""),
        "categories": sorted(set(event.get("categories") or [])),
        "findings": findings,
        "risk": event.get("risk"),
    }


@dataclass
class VerifyResult:
    ok: bool
    checked: int
    broken_id: int | None = None
    message: str = ""


class AuditStore:
    def __init__(self, url: str):
        self.engine = create_engine(url, future=True)
        metadata.create_all(self.engine)
        self._lock = threading.Lock()                   # последовательная запись цепочки

    # --- запись ---------------------------------------------------------
    def append(self, event: dict) -> dict:
        rec = normalize(event)
        with self._lock, self.engine.begin() as conn:
            last = conn.execute(select(events.c.hash).order_by(events.c.id.desc()).limit(1)).scalar()
            rec["prev_hash"] = last or GENESIS
            rec["hash"] = chain_hash(rec["prev_hash"], rec)
            rec["id"] = conn.execute(events.insert().values(**rec)).inserted_primary_key[0]
        return rec

    # --- проверка целостности (H4) ---------------------------------------
    def verify(self) -> VerifyResult:
        prev = GENESIS
        n = 0
        with self.engine.connect() as conn:
            for row in conn.execute(select(events).order_by(events.c.id)):
                rec = dict(row._mapping)
                n += 1
                if rec["prev_hash"] != prev:
                    return VerifyResult(False, n, rec["id"], "нарушена связь с предыдущей записью")
                if chain_hash(prev, rec) != rec["hash"]:
                    return VerifyResult(False, n, rec["id"], "содержимое записи изменено")
                prev = rec["hash"]
        return VerifyResult(True, n, None, "цепочка целостна")

    # --- выборка и статистика --------------------------------------------
    def query(self, *, user: str | None = None, service: str | None = None,
              action: str | None = None, since: datetime | None = None,
              until: datetime | None = None, limit: int = 200, offset: int = 0) -> list[dict]:
        q = select(events).order_by(events.c.id.desc())
        if user:
            q = q.where(events.c.user == user)
        if service:
            q = q.where(events.c.service == service)
        if action:
            q = q.where(events.c.action == action)
        if since:
            q = q.where(events.c.time >= since)
        if until:
            q = q.where(events.c.time <= until)
        with self.engine.connect() as conn:
            rows = conn.execute(q.limit(limit).offset(offset))
            return [self._out(dict(r._mapping)) for r in rows]

    def all(self) -> list[dict]:
        with self.engine.connect() as conn:
            return [self._out(dict(r._mapping))
                    for r in conn.execute(select(events).order_by(events.c.id))]

    def stats(self) -> dict:
        rows = self.all()
        cat = Counter(c for r in rows for c in r["categories"])
        hours = Counter(datetime.fromisoformat(r["time"]).hour for r in rows)
        return {
            "total": len(rows),
            "by_action": dict(Counter(r["action"] for r in rows)),
            "by_service": dict(Counter(r["service"] for r in rows)),
            "by_user": dict(Counter(r["user"] for r in rows)),
            "by_category": dict(cat),
            "by_hour": {h: hours.get(h, 0) for h in range(24)},
        }

    @staticmethod
    def _out(rec: dict) -> dict:
        rec["time"] = _iso(rec["time"])
        return rec
