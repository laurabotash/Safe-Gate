"""API-шлюз SafeGate: OpenAI-совместимый интерфейс для корпоративных приложений.

Приложение обращается к шлюзу так же, как к OpenAI API
(POST /v1/chat/completions). Шлюз:
  1. проверяет все сообщения ядром обнаружения и политикой;
  2. блокирует запрос или маскирует значения метками [ТЕЛЕФОН_1] и т. п.;
  3. отправляет замаскированный запрос в ИИ-сервис (UPSTREAM);
  4. восстанавливает исходные значения в ответе (в том числе в потоковом);
  5. удаляет таблицу замен из памяти и пишет событие в журнал.

Запуск:
    uvicorn safegate_control.api_gateway.app:app --host 0.0.0.0 --port 8000

Настройки (переменные окружения):
    SAFEGATE_UPSTREAM   — адрес OpenAI-совместимого ИИ-сервиса (по умолчанию https://api.openai.com/v1)
    SAFEGATE_UPSTREAM_KEY — ключ доступа к ИИ-сервису; если не задан, используется
                            заголовок Authorization из запроса приложения
    SAFEGATE_POLICY, SAFEGATE_JOURNAL — как у прокси
    SAFEGATE_ANALYSIS_URL, SAFEGATE_ANALYSIS_KEY — связь с подсистемой анализа
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse

from ..journal.analysis_client import from_env as analysis_from_env
from ..journal.journal import Journal
from ..masking.masker import MaskResult, StreamRestorer
from ..parsers.parsers import parse_openai_api
from ..policy.engine import Engine
from ..policy.policy import BLOCK, MASK

BASE = Path(__file__).resolve().parents[2]
SERVICE = "OpenAI API"


def _settings():
    return {
        "upstream": os.environ.get("SAFEGATE_UPSTREAM", "https://api.openai.com/v1").rstrip("/"),
        "key": os.environ.get("SAFEGATE_UPSTREAM_KEY", ""),
        "policy": os.environ.get("SAFEGATE_POLICY", str(BASE / "config" / "policy.json")),
        "journal": os.environ.get("SAFEGATE_JOURNAL", str(BASE / "logs" / "events.jsonl")),
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = _settings()
    app.state.cfg = s
    app.state.analysis = analysis_from_env(BASE)
    app.state.engine = Engine.from_file(s["policy"], risk_client=app.state.analysis)
    app.state.journal = Journal(s["journal"], client=app.state.analysis)
    app.state.domain = urlparse(s["upstream"]).hostname or "unknown"
    app.state.client = httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=10.0))
    yield
    await app.state.client.aclose()
    if app.state.analysis:
        app.state.analysis.close()


app = FastAPI(title="SafeGate API-шлюз", version="0.1.0", lifespan=lifespan)


def _error(status: int, message: str, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={
        "error": {"message": message, "type": "safegate_policy", "code": code}})


def _user(request: Request) -> str:
    return request.headers.get("x-safegate-user") or (request.client.host if request.client else "unknown")


def _upstream_headers(request: Request) -> dict:
    key = app.state.cfg["key"]
    auth = f"Bearer {key}" if key else request.headers.get("authorization", "")
    h = {"Content-Type": "application/json"}
    if auth:
        h["Authorization"] = auth
    return h


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "upstream": app.state.cfg["upstream"]}


@app.get("/v1/models")
async def models(request: Request):
    r = await app.state.client.get(app.state.cfg["upstream"] + "/models", headers=_upstream_headers(request))
    return JSONResponse(status_code=r.status_code, content=r.json())


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.body()
    parsed = parse_openai_api("/v1/chat/completions", body)
    if parsed is None:
        return _error(400, "Ожидается запрос в формате OpenAI Chat Completions", "bad_request")

    user = _user(request)
    engine: Engine = app.state.engine
    journal: Journal = app.state.journal
    domain = app.state.domain
    decisions, session = await run_in_threadpool(engine.decide_all, parsed.texts, user, SERVICE)

    blocked = next((d for d in decisions if d.action == BLOCK), None)
    if blocked:
        session.forget()
        journal.write(blocked.to_event(user, domain, "api"))
        return _error(403, "SafeGate: запрос заблокирован политикой безопасности компании. " + blocked.reason,
                      "blocked_by_policy")

    payload = parsed.rebuild([d.text for d in decisions]) if any(d.action == MASK for d in decisions) else body
    for d in decisions:
        if d.needs_event:
            journal.write(d.to_event(user, domain, "api"))

    url = app.state.cfg["upstream"] + "/chat/completions"
    headers = _upstream_headers(request)
    try:
        stream = bool(json.loads(payload).get("stream"))
    except (ValueError, AttributeError):
        stream = False

    if stream:
        return StreamingResponse(_stream(url, headers, payload, session), media_type="text/event-stream")

    try:
        r = await app.state.client.post(url, headers=headers, content=payload)
    except httpx.HTTPError as e:
        session.forget()
        return _error(502, f"ИИ-сервис недоступен: {type(e).__name__}", "upstream_unavailable")
    try:
        data = r.json()
    except ValueError:
        session.forget()
        return _error(502, "ИИ-сервис вернул некорректный ответ", "upstream_bad_response")
    _restore_completion(data, session)
    session.forget()
    return JSONResponse(status_code=r.status_code, content=data)


def _restore_completion(data: dict, session: MaskResult) -> None:
    for ch in data.get("choices", []) if isinstance(data, dict) else []:
        msg = ch.get("message") or {}
        if isinstance(msg.get("content"), str):
            msg["content"] = session.restore(msg["content"])


async def _stream(url: str, headers: dict, payload: bytes, session: MaskResult):
    """Пересылает поток SSE от ИИ-сервиса, восстанавливая значения в delta.content."""
    restorers: dict[int, StreamRestorer] = {}
    try:
        async with app.state.client.stream("POST", url, headers=headers, content=payload) as r:
            async for line in r.aiter_lines():
                if not line.startswith("data:"):
                    if line:
                        yield line + "\n"
                    else:
                        yield "\n"
                    continue
                raw = line[5:].strip()
                if raw == "[DONE]":
                    for idx, rs in restorers.items():
                        tail = rs.flush()
                        if tail:
                            yield "data: " + json.dumps({"choices": [{"index": idx, "delta": {"content": tail}}]},
                                                        ensure_ascii=False) + "\n\n"
                    yield "data: [DONE]\n\n"
                    continue
                try:
                    chunk = json.loads(raw)
                except ValueError:
                    yield line + "\n"
                    continue
                for ch in chunk.get("choices", []):
                    delta = ch.get("delta") or {}
                    if isinstance(delta.get("content"), str):
                        rs = restorers.setdefault(ch.get("index", 0), StreamRestorer(session))
                        delta["content"] = rs.feed(delta["content"])
                yield "data: " + json.dumps(chunk, ensure_ascii=False) + "\n"
    finally:
        session.forget()
