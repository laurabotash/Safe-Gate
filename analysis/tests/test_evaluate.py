"""Тесты программы испытаний (быстрые варианты)."""

from __future__ import annotations

from safegate_analysis.config import BASE
from safegate_analysis.evaluate import runner


def test_h4_integrity_detects_all_local_tampering():
    r = runner.eval_h4_integrity(n=80, trials=10, log=lambda *_: None)
    by = {x["attack"]: x for x in r["rows"]}
    assert by["изменение поля записи"]["detected"] == 10
    assert by["удаление записи"]["detected"] == 10
    assert by["вставка записи с корректным собственным хэшем"]["detected"] == 10
    assert by["изменение с пересчётом всей последующей цепочки"]["detected"] == 0   # известное ограничение
    assert r["summary"]["confirmed"]


def test_h2_monitor_synthetic_traffic():
    r = runner.eval_h2_monitor(BASE / "config" / "ai_catalog.txt", log=lambda *_: None)
    s = r["summary"]
    assert s["new_ai_recall"] == 1.0 and s["fpr"] == 0.0
    assert s["controlled_recognized"] == "4/4"


def test_h3_small():
    r = runner.eval_h3(seeds=(2,), log=lambda *_: None)
    assert r["rows"][0]["recall"] >= 0.9


def test_migrate_preserves_chain(tmp_path):
    from safegate_analysis.audit.migrate import migrate
    from safegate_analysis.audit.store import AuditStore
    from safegate_analysis.panel.auth import UserStore
    import pytest
    src = f"sqlite:///{tmp_path / 'a.db'}"
    s = AuditStore(src)
    UserStore(src, secret=b"x").add("admin", "admin-pass-1", "admin")
    for i in range(25):
        s.append({"point": "proxy", "user": f"u{i}", "service": "chatgpt.com", "action": "block",
                  "categories": ["SECRET"], "risk": 0.5 if i % 2 else None})
    dst = f"sqlite:///{tmp_path / 'b.db'}"
    r = migrate(src, dst)
    assert r["audit_events"] == 25 and r["panel_users"] == 1 and r["verify"]["ok"]
    assert [e["hash"] for e in AuditStore(dst).all()] == [e["hash"] for e in s.all()]
    with pytest.raises(RuntimeError):                    # повторный перенос в непустую базу запрещён
        migrate(src, dst)
