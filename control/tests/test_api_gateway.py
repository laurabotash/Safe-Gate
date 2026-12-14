"""API-шлюз против тестового ИИ-сервиса, без сети: httpx направляется прямо в mock_upstream."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from safegate_control.api_gateway import app as gw
from safegate_control.api_gateway import mock_upstream
from safegate_control.masking.masker import MaskResult, StreamRestorer


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEGATE_UPSTREAM", "http://upstream/v1")
    monkeypatch.setenv("SAFEGATE_JOURNAL", str(tmp_path / "events.jsonl"))
    with TestClient(gw.app) as c:
        # подменяем исходящий клиент: запросы уходят в тестовый ИИ-сервис в памяти
        gw.app.state.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=mock_upstream.app))
        yield c


def ask(client, text, stream=False):
    return client.post("/v1/chat/completions", json={
        "model": "echo-1", "stream": stream, "messages": [{"role": "user", "content": text}]})


def test_mask_and_restore(client, tmp_path):
    r = ask(client, "Позвони Айбеку: +996 700 123 456")
    assert r.status_code == 200
    data = r.json()
    assert data["safegate_test"]["received_by_ai_service"] == "Позвони Айбеку: [ТЕЛЕФОН_1]"
    assert "+996 700 123 456" in data["choices"][0]["message"]["content"]
    assert "[ТЕЛЕФОН_1]" not in data["choices"][0]["message"]["content"]
    assert "123 456" not in (tmp_path / "events.jsonl").read_text(encoding="utf-8")


def test_block(client):
    r = ask(client, "ключ sk-abcdefghijklmnopqrstuvwxyz123")
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "blocked_by_policy"


def test_clean_request_passes(client):
    r = ask(client, "Напиши стих про Иссык-Куль")
    assert r.status_code == 200 and "Иссык-Куль" in r.json()["choices"][0]["message"]["content"]


def test_stream_restore(client):
    r = ask(client, "ПИН 21505199012345 и тел 0555123456", stream=True)
    text = ""
    for line in r.text.splitlines():
        if line.startswith("data:") and line[5:].strip() != "[DONE]":
            for ch in json.loads(line[5:])["choices"]:
                text += ch["delta"].get("content", "")
    assert "21505199012345" in text and "0555123456" in text and "[" not in text.replace("[DONE]", "")


def test_stream_restorer_split_tag():
    s = MaskResult()
    s.tag_for("ТЕЛЕФОН", "0555123456")
    rs = StreamRestorer(s)
    out = rs.feed("тел [ТЕЛЕ") + rs.feed("ФОН_1], ок") + rs.flush()
    assert out == "тел 0555123456, ок"


def test_shared_session_tags_unique(client):
    r = client.post("/v1/chat/completions", json={"model": "echo-1", "messages": [
        {"role": "user", "content": "тел 0555111111"},
        {"role": "user", "content": "другой тел 0555222222"}]})
    assert r.json()["safegate_test"]["received_by_ai_service"] == "другой тел [ТЕЛЕФОН_2]"
