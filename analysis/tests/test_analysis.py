"""Тесты подсистемы анализа и аудита."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from safegate_analysis.alerts.notifier import Notifier
from safegate_analysis.api.app import create_app
from safegate_analysis.audit.store import AuditStore, events
from safegate_analysis.ml.dataset import generate
from safegate_analysis.ml.model import LeakClassifier, split_by_groups
from safegate_analysis.ueba.model import BehaviorModel, synthetic_history, user_days

EV = {"point": "proxy", "user": "user01", "service": "chatgpt.com", "action": "block",
      "reason": "номер карты", "categories": ["card"],
      "findings": [{"category": "card", "rule": "luhn", "start": 5, "end": 21}]}


@pytest.fixture
def store(tmp_path):
    return AuditStore(f"sqlite:///{tmp_path / 'a.db'}")


@pytest.fixture(scope="module")
def clf():
    rows = generate(1200, seed=3)
    train, _ = split_by_groups(rows, 0.25, 3)
    return LeakClassifier.train(train)


# --- журнал аудита -------------------------------------------------------
def test_chain_ok(store):
    for i in range(5):
        store.append({**EV, "user": f"u{i}"})
    r = store.verify()
    assert r.ok and r.checked == 5


def test_tamper_detected(store):
    for i in range(5):
        store.append({**EV, "user": f"u{i}"})
    with store.engine.begin() as c:                      # злоумышленник правит запись в БД
        c.execute(update(events).where(events.c.id == 3).values(action="allow"))
    r = store.verify()
    assert not r.ok and r.broken_id == 3


def test_delete_detected(store):
    for i in range(5):
        store.append({**EV, "user": f"u{i}"})
    with store.engine.begin() as c:
        c.execute(events.delete().where(events.c.id == 2))
    r = store.verify()
    assert not r.ok and r.broken_id == 3


def test_no_raw_values_in_journal(store):
    rec = store.append({**EV, "findings": [{"category": "card", "value": "4111111111111111"}]})
    assert "value" not in rec["findings"][0]


def test_bad_action_rejected(store):
    with pytest.raises(ValueError):
        store.append({**EV, "action": "delete_everything"})


# --- ML-классификация ----------------------------------------------------
def test_dataset_size_and_languages():
    rows = generate(2400)
    assert len(rows) >= 2000
    assert {r["lang"] for r in rows} == {"ru", "ky"}
    assert abs(sum(r["label"] for r in rows) - 1200) <= 1


def test_classifier_leak_and_safe(clf):
    leak = clf.predict("Наша минимальная цена на тендере 14 млн сом, ниже не опускаемся. Подготовь аргументы.")
    safe = clf.predict("Какие книги почитать про тайм-менеджмент? Дай список из пяти.")
    assert leak["leak"] and leak["category"] == "deal"
    assert not safe["leak"]


def test_classifier_kyrgyz(clf):
    assert clf.predict("Ички бюджет: ИТке 5,6 млн сом, чыгымдар 12% өсөт. Эсептеги каталарды тап.")["leak"]
    assert not clf.predict("Кыргызстандын тарыхы жөнүндө кыскача маалымат бер.")["leak"]


def test_classifier_fast(clf):
    assert clf.predict("Напиши поздравление коллегам с Новым годом.")["time_ms"] < 50


# --- UEBA ---------------------------------------------------------------
def test_ueba_detects_scenarios():
    model = BehaviorModel.train(user_days(synthetic_history(30, 30, 0, seed=1)))
    res = model.evaluate(user_days(synthetic_history(30, 30, 40, seed=5)))
    assert res["recall"] >= 0.9 and res["fpr"] <= 0.05


# --- REST API -----------------------------------------------------------
def test_api(store, clf):
    sent = []
    beh = BehaviorModel.train(user_days(synthetic_history(10, 20, 0, seed=1)))
    app = create_app(store=store, classifier=clf, behavior=beh,
                     notifier=Notifier(senders=[sent.append]), api_key="k")
    c = TestClient(app)
    h = {"X-API-Key": "k"}
    assert c.post("/api/events", json=EV).status_code == 401
    assert c.post("/api/events", json=EV, headers=h).status_code == 200
    assert c.post("/api/events", json={**EV, "action": "allow"}, headers=h).status_code == 200
    app.state.notifier.wait()
    assert len(sent) == 1 and "BLOCK" in sent[0]          # оповещение только о блокировке
    assert c.get("/api/audit/verify", headers=h).json()["ok"]
    assert c.get("/api/stats", headers=h).json()["by_action"] == {"block": 1, "allow": 1}
    assert len(c.get("/api/events?action=block", headers=h).json()) == 1
    assert "chatgpt.com" in c.get("/api/reports/events.csv", headers=h).text
    r = c.post("/api/risk", json={"text": "Оклад Ким Д. 780 тыс. сом, премия 9%. Почему отказано в повышении?"},
               headers=h).json()
    assert r["leak"]
    assert isinstance(c.get("/api/ueba/anomalies?all_days=true", headers=h).json(), list)


def test_empty_api_key_denies_access(store, clf):
    c = TestClient(create_app(store=store, classifier=clf, behavior=None,
                              notifier=Notifier(senders=[]), api_key=""))
    assert c.post("/api/events", json=EV).status_code == 401
    assert c.post("/api/events", json=EV, headers={"X-API-Key": ""}).status_code == 401


# --- ключ расширения браузера -------------------------------------------
def test_extension_key_scope(store, clf):
    c = TestClient(create_app(store=store, classifier=clf, behavior=None, notifier=Notifier(senders=[]),
                              api_key="main", extension_key="ext"))
    h = {"X-API-Key": "ext"}
    assert c.post("/api/risk", json={"text": "Какие книги почитать про логистику?"}, headers=h).status_code == 200
    r = c.post("/api/events", json={**EV, "point": "proxy", "user": ""}, headers=h)
    assert r.status_code == 200
    rec = store.query()[0]
    assert rec["point"] == "extension"                   # не может выдать себя за прокси
    assert rec["user"] == "testclient"                   # IP рабочей станции вместо пустого имени
    for path in ("/api/events", "/api/stats", "/api/audit/verify", "/api/reports/events.csv"):
        assert c.get(path, headers=h).status_code == 401  # журнал ключом расширения не читается
    assert c.get("/api/stats", headers={"X-API-Key": "main"}).status_code == 200


def test_extension_key_disabled_when_empty(store, clf):
    c = TestClient(create_app(store=store, classifier=clf, behavior=None, notifier=Notifier(senders=[]),
                              api_key="main", extension_key=""))
    assert c.post("/api/risk", json={"text": "x"}, headers={"X-API-Key": ""}).status_code == 401


def test_cors_only_for_extensions(store, clf):
    c = TestClient(create_app(store=store, classifier=clf, behavior=None, notifier=Notifier(senders=[]),
                              api_key="main", extension_key="ext"))
    pre = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type,x-api-key"}
    ok = c.options("/api/risk", headers={"Origin": "chrome-extension://" + "a" * 32, **pre})
    assert ok.headers.get("access-control-allow-origin") == "chrome-extension://" + "a" * 32
    bad = c.options("/api/risk", headers={"Origin": "https://evil.example", **pre})
    assert "access-control-allow-origin" not in bad.headers
