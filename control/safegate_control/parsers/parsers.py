"""Разбор протоколов ИИ-сервисов.

Разборщик находит в теле HTTP-запроса текст, который сотрудник отправляет
ИИ-сервису, и умеет записать обратно изменённый (замаскированный) текст.
Если разборщик не подходит к запросу, он возвращает None.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import parse_qsl, quote, urlencode


@dataclass
class ParsedRequest:
    texts: list[str]
    rebuild: Callable[[list[str]], bytes]   # новые тексты -> новое тело запроса


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _dump(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def parse_chatgpt(path: str, body: bytes) -> Optional[ParsedRequest]:
    """chatgpt.com: POST /backend-api/conversation (и /backend-api/f/conversation)."""
    if "/backend-api/" not in path or not path.rstrip("/").endswith("conversation"):
        return None
    data = _json(body)
    if not isinstance(data, dict) or not isinstance(data.get("messages"), list):
        return None
    slots: list[tuple[list, int]] = []
    for msg in data["messages"]:
        parts = (msg.get("content") or {}).get("parts") if isinstance(msg, dict) else None
        if isinstance(parts, list):
            for i, p in enumerate(parts):
                if isinstance(p, str):
                    slots.append((parts, i))
    if not slots:
        return None

    def rebuild(new: list[str]) -> bytes:
        for (parts, i), t in zip(slots, new):
            parts[i] = t
        return _dump(data)

    return ParsedRequest([parts[i] for parts, i in slots], rebuild)


def parse_deepseek(path: str, body: bytes) -> Optional[ParsedRequest]:
    """chat.deepseek.com: POST /api/v0/chat/completion, поле prompt."""
    if not path.startswith("/api/v0/chat/completion"):
        return None
    data = _json(body)
    if not isinstance(data, dict) or not isinstance(data.get("prompt"), str):
        return None

    def rebuild(new: list[str]) -> bytes:
        data["prompt"] = new[0]
        return _dump(data)

    return ParsedRequest([data["prompt"]], rebuild)


def parse_openai_api(path: str, body: bytes) -> Optional[ParsedRequest]:
    """OpenAI-совместимый API: /v1/chat/completions, messages[].content."""
    if not path.rstrip("/").endswith("/chat/completions"):
        return None
    data = _json(body)
    if not isinstance(data, dict) or not isinstance(data.get("messages"), list):
        return None
    slots: list[tuple[dict, str]] = []
    for msg in data["messages"]:
        if not isinstance(msg, dict):
            continue
        c = msg.get("content")
        if isinstance(c, str):
            slots.append((msg, "content"))
        elif isinstance(c, list):
            for part in c:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    slots.append((part, "text"))
    if not slots:
        return None

    def rebuild(new: list[str]) -> bytes:
        for (obj, key), t in zip(slots, new):
            obj[key] = t
        return _dump(data)

    return ParsedRequest([obj[key] for obj, key in slots], rebuild)


def parse_gemini(path: str, body: bytes) -> Optional[ParsedRequest]:
    """gemini.google.com: POST .../BardFrontendService/StreamGenerate (прежний формат Gemini).

    Тело — application/x-www-form-urlencoded с полем f.req:
        f.req = [null, "<строка JSON>"], где во внутреннем массиве inner[0][0] — текст запроса.
    Остальные поля (at — токен и др.) сохраняются без изменений.
    """
    if "StreamGenerate" not in path:
        return None
    try:
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return None
    idx = next((i for i, (k, _) in enumerate(pairs) if k == "f.req"), None)
    if idx is None:
        return None
    try:
        outer = json.loads(pairs[idx][1])
        inner = json.loads(outer[1])
        prompt = inner[0][0]
    except (ValueError, TypeError, IndexError, KeyError):
        return None
    if not isinstance(prompt, str):
        return None

    def rebuild(new: list[str]) -> bytes:
        inner[0][0] = new[0]
        outer[1] = json.dumps(inner, ensure_ascii=False, separators=(",", ":"))
        pairs[idx] = ("f.req", json.dumps(outer, ensure_ascii=False, separators=(",", ":")))
        return urlencode(pairs, quote_via=quote).encode("utf-8")

    return ParsedRequest([prompt], rebuild)


def parse_gemini_graphql(path: str, body: bytes) -> Optional[ParsedRequest]:
    """geminiweb-pa.clients6.google.com: POST /v1/executeGraphqlStream (формат Gemini с декабря 2026).

    Тело — application/x-www-form-urlencoded с полями reqN___data__ (JSON).
    Текст запроса: reqN___data__ -> start -> variablesJson (JSON в строке)
                   -> input.request.query.text
    Формат установлен по перехваченному запросу браузера на стенде (24.12.2026).
    Остальные поля, включая служебные count и ofs, сохраняются без изменений.
    """
    if "executeGraphqlStream" not in path:
        return None
    try:
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return None
    slots = []                                   # (индекс поля, data, variables)
    for i, (k, v) in enumerate(pairs):
        if not (k.startswith("req") and k.endswith("___data__")):
            continue
        try:
            data = json.loads(v)
            variables = json.loads(data["start"]["variablesJson"])
            text = variables["input"]["request"]["query"]["text"]
        except (ValueError, TypeError, KeyError):
            continue
        if isinstance(text, str):
            slots.append((i, data, variables))
    if not slots:
        return None

    def rebuild(new: list[str]) -> bytes:
        for (i, data, variables), t in zip(slots, new):
            variables["input"]["request"]["query"]["text"] = t
            data["start"]["variablesJson"] = json.dumps(variables, ensure_ascii=False, separators=(",", ":"))
            pairs[i] = (pairs[i][0], json.dumps(data, ensure_ascii=False, separators=(",", ":")))
        return urlencode(pairs, quote_via=quote).encode("utf-8")

    return ParsedRequest([v["input"]["request"]["query"]["text"] for _, _, v in slots], rebuild)


# ИИ-сервис -> разборщики, которые к нему применяются
PARSERS: dict[str, list] = {
    "ChatGPT": [parse_chatgpt],
    "DeepSeek": [parse_deepseek],
    "Gemini": [parse_gemini_graphql, parse_gemini],
    "OpenAI API": [parse_openai_api],
}


def parse(service: str, path: str, body: bytes) -> Optional[ParsedRequest]:
    for p in PARSERS.get(service, []):
        r = p(path, body)
        if r is not None:
            return r
    return None
