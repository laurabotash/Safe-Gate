"""REST API подсистемы анализа и аудита (FastAPI).

Интерфейсы с подсистемой контроля (contracts/events.md):
  POST /api/events          — приём события точки контроля в журнал аудита;
  POST /api/risk            — оценка смыслового риска текста запроса (ML);
Для веб-панели и аудитора:
  GET  /api/events          — журнал с фильтрами;
  GET  /api/stats           — статистика по сервисам, категориям, пользователям, часам;
  GET  /api/audit/verify    — проверка целостности хэш-цепочки (H4);
  GET  /api/reports/events.csv — отчёт CSV;
  GET  /api/ueba/anomalies  — аномальная активность пользователей (UEBA);
  GET  /api/alerts/latency  — задержки оповещений (H4);
  GET  /api/health          — состояние сервиса.

Все запросы, кроме /api/health, требуют заголовок X-API-Key.
Веб-панель администратора: /panel (вход с ролями admin и auditor), см. panel/routes.py.

Запуск:  uvicorn safegate_analysis.api.app:app --host 0.0.0.0 --port 8090
"""

from __future__ import annotations

import hmac
import logging
from datetime import datetime
from statistics import median

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import RedirectResponse, Response
from pydantic import BaseModel, Field

from safegate_analysis.alerts.notifier import Notifier
from safegate_analysis.audit.reports import events_csv
from safegate_analysis.audit.store import AuditStore
from safegate_analysis.config import BASE, db_url, env, model_path
from safegate_analysis.ml.model import LeakClassifier
from safegate_analysis.panel.auth import UserStore
from safegate_analysis.panel.routes import make_router
from safegate_analysis.ueba.model import BehaviorModel, user_days

log = logging.getLogger("safegate.api")


class EventIn(BaseModel):
    point: str = "proxy"
    user: str = "unknown"
    service: str = "unknown"
    action: str
    reason: str = ""
    categories: list[str] = Field(default_factory=list)
    findings: list[dict] = Field(default_factory=list)
    risk: float | None = None
    time: datetime | None = None


class RiskIn(BaseModel):
    text: str = Field(max_length=20000)


def _load(loader, path):
    try:
        return loader(path) if path.exists() else None
    except Exception as e:                               # повреждённая модель не роняет API
        log.warning("модель %s не загружена: %s", path, e)
        return None


def create_app(store: AuditStore | None = None, classifier: LeakClassifier | None = None,
               behavior: BehaviorModel | None = None, notifier: Notifier | None = None,
               api_key: str | None = None, users: UserStore | None = None,
               policy_path=None) -> FastAPI:
    store = store or AuditStore(db_url())
    classifier = classifier or _load(LeakClassifier.load, model_path())
    behavior = behavior or _load(BehaviorModel.load, BASE / "models" / "ueba.joblib")
    notifier = notifier or Notifier()
    key = api_key if api_key is not None else env("SAFEGATE_API_KEY", "change-me")

    users = users or UserStore(db_url())

    app = FastAPI(title="SafeGate Analysis API", version="0.2.0")
    app.include_router(make_router(store, users, lambda: classifier, lambda: behavior,
                                   policy_path=policy_path,
                                   secure_cookie=env("SAFEGATE_PANEL_HTTPS", "") == "1"))

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/panel")

    if not key:
        log.warning("SAFEGATE_API_KEY не задан: приём событий и /api/risk недоступны")

    def auth(x_api_key: str = Header(default="")):
        # пустой ключ не означает «без проверки»: без настроенного ключа доступ закрыт
        if not key or not hmac.compare_digest(x_api_key.encode(), key.encode()):
            raise HTTPException(401, "неверный ключ API")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "model": classifier is not None, "ueba": behavior is not None}

    @app.post("/api/events", dependencies=[Depends(auth)])
    def add_event(ev: EventIn):
        try:
            rec = store.append(ev.model_dump())
        except ValueError as e:
            raise HTTPException(422, str(e))
        notifier.notify_event(rec)
        return {"id": rec["id"], "hash": rec["hash"]}

    @app.post("/api/risk", dependencies=[Depends(auth)])
    def risk(body: RiskIn):
        if classifier is None:                           # подсистема контроля перейдёт на правила
            raise HTTPException(503, "модель классификации не загружена")
        return classifier.predict(body.text)

    @app.get("/api/events", dependencies=[Depends(auth)])
    def list_events(user: str | None = None, service: str | None = None, action: str | None = None,
                    since: datetime | None = None, until: datetime | None = None,
                    limit: int = Query(200, le=5000), offset: int = 0):
        return store.query(user=user, service=service, action=action, since=since, until=until,
                           limit=limit, offset=offset)

    @app.get("/api/stats", dependencies=[Depends(auth)])
    def stats():
        return store.stats()

    @app.get("/api/audit/verify", dependencies=[Depends(auth)])
    def verify():
        return store.verify().__dict__

    @app.get("/api/reports/events.csv", dependencies=[Depends(auth)])
    def report_csv():
        return Response(events_csv(store.all()), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=safegate_events.csv"})

    @app.get("/api/ueba/anomalies", dependencies=[Depends(auth)])
    def anomalies(all_days: bool = False):
        if behavior is None:
            raise HTTPException(503, "модель поведения не обучена")
        res = behavior.score(user_days(store.all()))
        return res if all_days else [r for r in res if r["anomaly"]]

    @app.get("/api/alerts/latency", dependencies=[Depends(auth)])
    def latency():
        lat = notifier.latencies
        return {"count": len(lat), "median_s": round(median(lat), 3) if lat else None,
                "max_s": round(max(lat), 3) if lat else None}

    app.state.store, app.state.notifier = store, notifier
    return app


def __getattr__(name):                                   # app создаётся лениво при запуске uvicorn
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
