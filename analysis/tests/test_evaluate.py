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
