"""Командная строка модуля UEBA.

    python -m safegate_analysis.ueba train      # обучение на нормальной синтетической истории
    python -m safegate_analysis.ueba evaluate   # проверка на истории с внедрёнными аномалиями (H3)
"""

from __future__ import annotations

import argparse
import json

from safegate_analysis.config import BASE
from safegate_analysis.ueba.model import BehaviorModel, synthetic_history, user_days

MODEL = BASE / "models" / "ueba.joblib"


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.ueba")
    ap.add_argument("cmd", choices=["train", "evaluate"])
    a = ap.parse_args()
    if a.cmd == "train":
        rows = user_days(synthetic_history(n_users=30, days=30, n_anomalies=0, seed=1))
        MODEL.parent.mkdir(parents=True, exist_ok=True)
        BehaviorModel.train(rows).save(MODEL)
        print(f"Модель поведения обучена на {len(rows)} пользователе-сутках: {MODEL}")
    else:
        model = BehaviorModel.load(MODEL)
        rows = user_days(synthetic_history(n_users=30, days=30, n_anomalies=40, seed=2))
        res = model.evaluate(rows)
        (BASE / "data").mkdir(exist_ok=True)
        (BASE / "data" / "eval_ueba.json").write_text(json.dumps(res, ensure_ascii=False, indent=2),
                                                      encoding="utf-8")
        print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
