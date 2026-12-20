"""Маршруты веб-панели администратора.

  GET  /panel                       — интерфейс (одна страница, static/index.html)
  POST /panel/api/login             — вход: {"username", "password"} -> cookie сессии
  POST /panel/api/logout            — выход
  GET  /panel/api/me                — текущий пользователь и роль
  GET  /panel/api/events            — журнал с фильтрами            (admin, auditor)
  GET  /panel/api/stats             — статистика                   (admin, auditor)
  GET  /panel/api/verify            — проверка хэш-цепочки          (admin, auditor)
  GET  /panel/api/anomalies         — аномалии UEBA                 (admin, auditor)
  GET  /panel/api/report.csv        — отчёт CSV                     (admin, auditor)
  GET  /panel/api/report.pdf        — отчёт PDF за период           (admin, auditor)
  POST /panel/api/check             — проверка текста ML-моделью    (admin, auditor)
  GET  /panel/api/policy            — политика подсистемы контроля  (admin, auditor)
  PUT  /panel/api/policy            — изменение политики            (только admin)

Вход, выход, неудачные попытки входа и изменения политики записываются
в журнал аудита (точка контроля panel), то есть сами защищены хэш-цепочкой.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from safegate_analysis.audit.reports import events_csv
from safegate_analysis.panel import policy_file
from safegate_analysis.panel.auth import UserStore
from safegate_analysis.ueba.model import user_days

STATIC = Path(__file__).parent / "static"
COOKIE = "safegate_session"


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class CheckIn(BaseModel):
    text: str = Field(max_length=20000)


def make_router(store, users: UserStore, get_classifier, get_behavior,
                policy_path: Path | None = None, secure_cookie: bool = False) -> APIRouter:
    r = APIRouter()

    def current(request: Request) -> dict:
        user = users.verify(request.cookies.get(COOKIE))
        if user is None:
            raise HTTPException(401, "требуется вход")
        return user

    def admin(user: dict = Depends(current)) -> dict:
        if user["role"] != "admin":
            raise HTTPException(403, "действие доступно только администратору")
        return user

    def journal(user: str, action: str, reason: str, request: Request) -> None:
        ip = request.client.host if request.client else "unknown"
        store.append({"point": "panel", "user": user, "service": f"panel@{ip}",
                      "action": action, "reason": reason})

    # --- страница -------------------------------------------------------
    @r.get("/panel", include_in_schema=False)
    def page():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    # --- сессия ---------------------------------------------------------
    @r.post("/panel/api/login")
    def login(body: LoginIn, request: Request, response: Response):
        user = users.authenticate(body.username, body.password)
        if user is None:
            journal(body.username[:64] or "unknown", "warn", "неудачная попытка входа в веб-панель", request)
            raise HTTPException(401, "неверное имя пользователя или пароль")
        response.set_cookie(COOKIE, users.issue(user), httponly=True, samesite="strict",
                            secure=secure_cookie, max_age=8 * 3600)
        journal(user["username"], "login", f"вход в веб-панель, роль {user['role']}", request)
        return user

    @r.post("/panel/api/logout")
    def logout(response: Response):
        response.delete_cookie(COOKIE)
        return {"ok": True}

    @r.get("/panel/api/me")
    def me(user: dict = Depends(current)):
        return user

    # --- журнал и аудит ---------------------------------------------------
    @r.get("/panel/api/events")
    def events(user: str | None = None, service: str | None = None, action: str | None = None,
               since: datetime | None = None, until: datetime | None = None,
               limit: int = 100, offset: int = 0, _: dict = Depends(current)):
        limit = max(1, min(limit, 1000))
        return store.query(user=user or None, service=service or None, action=action or None,
                           since=since, until=until, limit=limit, offset=max(0, offset))

    @r.get("/panel/api/stats")
    def stats(_: dict = Depends(current)):
        return store.stats()

    @r.get("/panel/api/verify")
    def verify(_: dict = Depends(current)):
        return store.verify().__dict__

    @r.get("/panel/api/anomalies")
    def anomalies(_: dict = Depends(current)):
        behavior = get_behavior()
        if behavior is None:
            raise HTTPException(503, "модель поведения не обучена")
        rows = [e for e in store.all() if e["point"] != "panel"]
        return [a for a in behavior.score(user_days(rows)) if a["anomaly"]]

    @r.get("/panel/api/report.csv")
    def report(_: dict = Depends(current)):
        return Response(events_csv(store.all()), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=safegate_events.csv"})

    @r.get("/panel/api/report.pdf")
    def report_pdf(since: datetime | None = None, until: datetime | None = None, _: dict = Depends(current)):
        from safegate_analysis.audit.pdf_report import build_pdf
        rows = store.query(since=since, until=until, limit=1_000_000)[::-1]
        behavior = get_behavior()
        anomalies = None
        if behavior is not None:
            anomalies = [a for a in behavior.score(user_days([e for e in rows if e["point"] != "panel"])) if a["anomaly"]]
        try:
            pdf = build_pdf(rows, store.verify().__dict__, anomalies, since, until)
        except RuntimeError as e:                        # нет шрифта с кириллицей
            raise HTTPException(500, str(e))
        return Response(pdf, media_type="application/pdf",
                        headers={"Content-Disposition": "attachment; filename=safegate_report.pdf"})

    @r.post("/panel/api/check")
    def check(body: CheckIn, _: dict = Depends(current)):
        clf = get_classifier()
        if clf is None:
            raise HTTPException(503, "модель классификации не загружена")
        return clf.predict(body.text)

    # --- политики -------------------------------------------------------
    @r.get("/panel/api/policy")
    def get_policy(_: dict = Depends(current)):
        path = policy_path or policy_file.policy_path()
        if not path.exists():
            raise HTTPException(404, f"файл политики не найден: {path}")
        return {"path": str(path), "policy": policy_file.load(path),
                "actions": policy_file.ACTIONS, "categories": policy_file.CATEGORIES}

    @r.put("/panel/api/policy")
    def put_policy(policy: dict, request: Request, user: dict = Depends(admin)):
        path = policy_path or policy_file.policy_path()
        old = policy_file.load(path) if path.exists() else {}
        try:
            new = policy_file.save(policy, path)
        except ValueError as e:
            raise HTTPException(422, str(e))
        journal(user["username"], "config", "изменена политика: " + policy_file.diff_summary(old, new), request)
        return {"ok": True, "policy": new}

    return r
