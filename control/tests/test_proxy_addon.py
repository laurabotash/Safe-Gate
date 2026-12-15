"""Проверка дополнения mitmproxy на искусственных запросах (без сети)."""

import asyncio
import json

import pytest

pytest.importorskip("mitmproxy")

from mitmproxy.test import tflow, tutils  # noqa: E402

from safegate_control.proxy.addon import SafeGateAddon  # noqa: E402


@pytest.fixture
def addon(tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEGATE_JOURNAL", str(tmp_path / "events.jsonl"))
    return SafeGateAddon()


def chatgpt_flow(text, host="chatgpt.com"):
    body = json.dumps({"messages": [{"content": {"content_type": "text", "parts": [text]}}]}).encode()
    req = tutils.treq(host=host, port=443, scheme=b"https", method=b"POST",
                      path=b"/backend-api/conversation", content=body)
    return tflow.tflow(req=req)


def test_mask_in_flight(addon):
    f = chatgpt_flow("Позвони Айбеку: +996 700 123 456")
    asyncio.run(addon.request(f))
    assert f.response is None
    sent = json.loads(f.request.content)["messages"][0]["content"]["parts"][0]
    assert sent == "Позвони Айбеку: [ТЕЛЕФОН_1]"
    events = addon.journal.path.read_text(encoding="utf-8")
    assert "123 456" not in events and '"action": "mask"' in events


def test_block_secret(addon):
    f = chatgpt_flow("мой пароль: Qwerty123!")
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403


def test_other_sites_untouched(addon):
    f = chatgpt_flow("тел 0555123456", host="example.com")
    asyncio.run(addon.request(f))
    assert f.response is None and b"0555123456" in f.request.content


def test_core_failure_blocks_request(addon, monkeypatch):
    """Сбой ядра не должен пропускать данные молча: при SAFEGATE_FAIL=block запрос блокируется."""
    def boom(*a, **k):
        raise RuntimeError("сбой ядра")
    monkeypatch.setattr(addon.inspector, "inspect", boom)
    f = chatgpt_flow("тел 0555123456")
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403
    assert '"action": "error"' in addon.journal.path.read_text(encoding="utf-8")
