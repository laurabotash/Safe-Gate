"""Связь с подсистемой анализа: события, оценка смыслового риска, недоступность, перечитывание политики.

Подсистема анализа заменена небольшим HTTP-сервером с тем же интерфейсом (contracts/events.md).
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from safegate_control.journal.analysis_client import AnalysisClient
from safegate_control.journal.journal import Journal
from safegate_control.policy.engine import Engine
from safegate_control.policy.policy import ALLOW, BLOCK, MASK, Policy

KEY = "test-key"


class FakeAnalysis(BaseHTTPRequestHandler):
    events: list = []
    slow = False

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("X-API-Key") != KEY:
            return self._send(401, {"detail": "неверный ключ API"})
        if self.path == "/api/events":
            FakeAnalysis.events.append(body)
            return self._send(200, {"id": len(FakeAnalysis.events), "hash": "x"})
        if self.path == "/api/risk":
            if FakeAnalysis.slow:
                time.sleep(1.0)
            leak = "скидк" in body["text"]
            return self._send(200, {"risk": 0.91 if leak else 0.05, "leak": leak,
                                    "category": "deal" if leak else "safe", "threshold": 0.54})
        self._send(404, {})

    def _send(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def server():
    FakeAnalysis.events = []
    FakeAnalysis.slow = False
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAnalysis)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def policy(semantic="block"):
    return Policy.from_dict({"rules": [{"category": "SECRET", "action": "block"},
                                       {"category": "SEMANTIC", "action": semantic}],
                             "default_action": "mask", "services": {"chatgpt.com": "ChatGPT"}})


def test_events_delivered(server, tmp_path):
    client = AnalysisClient(server, KEY, tmp_path / "outbox.jsonl")
    j = Journal(tmp_path / "events.jsonl", client=client)
    j.write({"point": "proxy", "user": "10.0.0.5", "service": "chatgpt.com", "action": "mask",
             "categories": ["PERSONAL"], "findings": []})
    client.close()
    assert FakeAnalysis.events[0]["action"] == "mask"
    assert FakeAnalysis.events[0]["service"] == "chatgpt.com"


def test_semantic_leak_blocked(server, tmp_path):
    client = AnalysisClient(server, KEY, tmp_path / "outbox.jsonl")
    d = Engine(policy(), risk_client=client).decide("Клиенту дадим скидку 30% до конца квартала", "u", "ChatGPT")
    client.close()
    assert d.action == BLOCK and "SEMANTIC" in d.reason
    ev = d.to_event("u", "chatgpt.com", "proxy")
    assert ev["risk"] == 0.91 and "SEMANTIC" in ev["categories"]


def test_semantic_leak_detect_only(server, tmp_path):
    client = AnalysisClient(server, KEY, tmp_path / "outbox.jsonl")
    d = Engine(policy("allow"), risk_client=client).decide("Клиенту дадим скидку 30% до конца квартала",
                                                           "u", "ChatGPT")
    client.close()
    assert d.action == ALLOW and d.needs_event and d.event_action() == "detect"


def test_rules_and_ml_together(server, tmp_path):
    client = AnalysisClient(server, KEY, tmp_path / "outbox.jsonl")
    d = Engine(policy("allow"), risk_client=client).decide("Позвони Айбеку 0555123456 насчёт погоды",
                                                           "u", "ChatGPT")
    client.close()
    assert d.action == MASK and d.risk["leak"] is False


def test_ml_unavailable_falls_back_to_rules(tmp_path):
    client = AnalysisClient("http://127.0.0.1:9", KEY, tmp_path / "outbox.jsonl", risk_timeout=0.2)
    eng = Engine(policy(), risk_client=client)
    d = eng.decide("Позвони Айбеку 0555123456 и обсуди скидку", "u", "ChatGPT")
    assert d.action == MASK and d.risk is None
    # событие не потерялось: лежит в очереди на досылку
    client.send_event({"point": "proxy", "user": "u", "service": "chatgpt.com", "action": "mask"})
    client.close()
    assert "chatgpt.com" in (tmp_path / "outbox.jsonl").read_text(encoding="utf-8")


def test_ml_timeout(server, tmp_path):
    FakeAnalysis.slow = True
    client = AnalysisClient(server, KEY, tmp_path / "outbox.jsonl", risk_timeout=0.2)
    t0 = time.perf_counter()
    d = Engine(policy(), risk_client=client).decide("Клиенту дадим скидку 30% до конца квартала", "u", "ChatGPT")
    elapsed = time.perf_counter() - t0
    client.close()
    assert d.risk is None and elapsed < 0.8


def test_outbox_resent_when_back(server, tmp_path):
    outbox = tmp_path / "outbox.jsonl"
    outbox.write_text(json.dumps({"point": "api", "user": "u", "service": "x", "action": "block"}) + "\n",
                      encoding="utf-8")
    client = AnalysisClient(server, KEY, outbox, retry_every=0.1)
    time.sleep(1.5)
    client.close()
    assert any(e["point"] == "api" for e in FakeAnalysis.events)
    assert outbox.read_text(encoding="utf-8").strip() == ""


def test_policy_reload(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"rules": [], "default_action": "mask"}), encoding="utf-8")
    eng = Engine.from_file(p)
    eng.reload_every = 0
    assert eng.decide("тел 0555123456", "u", "X").action == MASK
    time.sleep(0.05)
    p.write_text(json.dumps({"rules": [{"category": "PERSONAL", "action": "block"}],
                             "default_action": "mask"}), encoding="utf-8")
    import os
    os.utime(p, (time.time() + 5, time.time() + 5))
    assert eng.maybe_reload()
    assert eng.decide("тел 0555123456", "u", "X").action == BLOCK
    # битый файл не роняет шлюз: остаётся прежняя политика
    p.write_text("{ сломано", encoding="utf-8")
    os.utime(p, (time.time() + 10, time.time() + 10))
    assert not eng.maybe_reload()
    assert eng.decide("тел 0555123456", "u", "X").action == BLOCK
