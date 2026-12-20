"""Тесты веб-панели: аутентификация, роли, политики, аудит действий."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from safegate_analysis.alerts.notifier import Notifier
from safegate_analysis.api.app import create_app
from safegate_analysis.audit.store import AuditStore
from safegate_analysis.panel import policy_file
from safegate_analysis.panel.auth import UserStore, check_password, hash_password

POLICY = {
    "default_action": "mask",
    "rules": [{"category": "SECRET", "action": "block"},
              {"service": "DeepSeek", "category": "PERSONAL", "action": "block"}],
    "services": {"chatgpt.com": "ChatGPT", "chat.deepseek.com": "DeepSeek"},
    "blocked_services": [],
    "dictionary": ["Проект Сапфир"],
}


@pytest.fixture
def env(tmp_path):
    url = f"sqlite:///{tmp_path / 'p.db'}"
    store = AuditStore(url)
    users = UserStore(url, secret=b"test-secret")
    users.add("admin", "admin-pass-1", "admin")
    users.add("aud", "auditor-pass-1", "auditor")
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps(POLICY, ensure_ascii=False), encoding="utf-8")
    app = create_app(store=store, classifier=None, behavior=None, notifier=Notifier(senders=[]),
                     api_key="k", users=users, policy_path=pol)
    return TestClient(app), store, pol


def login(c, u, p):
    return c.post("/panel/api/login", json={"username": u, "password": p})


def test_password_hash():
    h = hash_password("секретный-пароль")
    assert check_password("секретный-пароль", h) and not check_password("другой", h)
    assert "секретный" not in h


def test_page_served(env):
    c, _, _ = env
    r = c.get("/panel")
    assert r.status_code == 200 and "SafeGate" in r.text


def test_requires_login(env):
    c, _, _ = env
    assert c.get("/panel/api/stats").status_code == 401
    assert c.get("/panel/api/policy").status_code == 401


def test_bad_password_logged(env):
    c, store, _ = env
    assert login(c, "admin", "wrong-password").status_code == 401
    ev = store.query(action="warn")
    assert ev and ev[0]["point"] == "panel"


def test_forged_cookie_rejected(env):
    c, _, _ = env
    c.cookies.set("safegate_session", "eyJ1IjoiYWRtaW4iLCJyIjoiYWRtaW4iLCJleHAiOjk5OTk5OTk5OTl9.deadbeef")
    assert c.get("/panel/api/me").status_code == 401


def test_auditor_read_only(env):
    c, _, pol = env
    assert login(c, "aud", "auditor-pass-1").status_code == 200
    assert c.get("/panel/api/me").json()["role"] == "auditor"
    assert c.get("/panel/api/stats").status_code == 200
    assert c.get("/panel/api/policy").json()["policy"]["dictionary"] == ["Проект Сапфир"]
    r = c.put("/panel/api/policy", json={**POLICY, "dictionary": []})
    assert r.status_code == 403
    assert json.loads(pol.read_text(encoding="utf-8"))["dictionary"] == ["Проект Сапфир"]


def test_admin_edits_policy_and_is_audited(env):
    c, store, pol = env
    login(c, "admin", "admin-pass-1")
    new = {**POLICY, "services": {**POLICY["services"], "claude.ai": "Claude"},
           "blocked_services": ["Claude"], "dictionary": ["Проект Сапфир", "Тулпар-2"]}
    r = c.put("/panel/api/policy", json=new)
    assert r.status_code == 200
    saved = json.loads(pol.read_text(encoding="utf-8"))
    assert saved["blocked_services"] == ["Claude"] and "Тулпар-2" in saved["dictionary"]
    assert pol.with_suffix(".json.bak").exists()               # резервная копия
    cfg = store.query(action="config")
    assert cfg and "claude.ai" in cfg[0]["reason"]
    assert "Тулпар-2" not in cfg[0]["reason"]                   # термины словаря не попадают в журнал
    assert store.verify().ok


def test_invalid_policy_rejected(env):
    c, _, pol = env
    login(c, "admin", "admin-pass-1")
    bad = {**POLICY, "rules": [{"category": "SECRET", "action": "explode"}]}
    assert c.put("/panel/api/policy", json=bad).status_code == 422
    bad2 = {**POLICY, "blocked_services": ["НетТакого"]}
    assert c.put("/panel/api/policy", json=bad2).status_code == 422
    assert json.loads(pol.read_text(encoding="utf-8")) == POLICY


def test_validate_normalizes():
    p = policy_file.validate({"rules": [{"user": "", "category": "*", "action": "block"}],
                              "services": {"ChatGPT.com.": "ChatGPT"}, "dictionary": [" а ", "а", ""]})
    assert p["rules"] == [{"action": "block"}]
    assert p["services"] == {"chatgpt.com": "ChatGPT"}
    assert p["dictionary"] == ["а"]


def test_journal_filters_via_panel(env):
    c, store, _ = env
    store.append({"point": "proxy", "user": "192.168.50.4", "service": "chatgpt.com", "action": "block"})
    store.append({"point": "proxy", "user": "192.168.50.3", "service": "chat.deepseek.com", "action": "mask"})
    login(c, "aud", "auditor-pass-1")
    rows = c.get("/panel/api/events?action=block").json()
    assert len(rows) == 1 and rows[0]["user"] == "192.168.50.4"
    assert "chat.deepseek.com" in c.get("/panel/api/report.csv").text
    assert c.get("/panel/api/verify").json()["ok"]


def test_pdf_report(env):
    c, store, _ = env
    store.append({"point": "proxy", "user": "192.168.50.4", "service": "chatgpt.com", "action": "block",
                  "categories": ["PERSONAL"], "reason": "номер банковской карты"})
    store.append({"point": "monitor", "user": "192.168.50.3", "service": "claude.ai", "action": "detect",
                  "categories": ["NEW_AI_SERVICE"], "reason": "новый ИИ-сервис вне списка контроля"})
    assert c.get("/panel/api/report.pdf").status_code == 401
    login(c, "aud", "auditor-pass-1")
    r = c.get("/panel/api/report.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and len(r.content) > 3000
    from io import BytesIO
    try:
        from pypdf import PdfReader
    except ImportError:
        return
    text = " ".join(" ".join(pg.extract_text() for pg in PdfReader(BytesIO(r.content)).pages).split())
    assert "claude.ai" in text and "номер банковской карты" in text and "целостна" in text
