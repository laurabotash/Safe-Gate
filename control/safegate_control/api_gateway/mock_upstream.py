"""Тестовый ИИ-сервис для стенда (без настоящего ключа OpenAI).

OpenAI-совместимый сервер, который отвечает эхом: повторяет последнее
сообщение пользователя. Так видно, что ИИ-сервис получил замаскированный
текст, а приложение — ответ с восстановленными значениями.

Запуск:
    uvicorn safegate_control.api_gateway.mock_upstream:app --port 9000
"""

from __future__ import annotations

import json
import time

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

app = FastAPI(title="Тестовый ИИ-сервис (эхо)")


def _last_user_text(body: dict) -> str:
    for msg in reversed(body.get("messages", [])):
        if msg.get("role") == "user":
            c = msg.get("content")
            if isinstance(c, list):
                c = " ".join(p.get("text", "") for p in c if isinstance(p, dict))
            return c or ""
    return ""


@app.get("/v1/models")
def models():
    return {"object": "list", "data": [{"id": "echo-1", "object": "model", "owned_by": "safegate-test"}]}


@app.post("/v1/chat/completions")
async def chat(request: Request):
    body = await request.json()
    received = _last_user_text(body)
    answer = f"ИИ-сервис получил: «{received}». Ответ: записал, {received}"
    model = body.get("model", "echo-1")
    if body.get("stream"):
        def gen():
            for i in range(0, len(answer), 7):  # режем на мелкие куски, метки тоже разрежутся
                chunk = {"object": "chat.completion.chunk", "model": model,
                         "choices": [{"index": 0, "delta": {"content": answer[i:i + 7]}}]}
                yield "data: " + json.dumps(chunk, ensure_ascii=False) + "\n\n"
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")
    return {"id": "echo", "object": "chat.completion", "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": answer}}],
            "safegate_test": {"received_by_ai_service": received}}
