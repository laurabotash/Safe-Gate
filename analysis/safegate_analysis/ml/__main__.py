"""Командная строка модуля ML-классификации.

    python -m safegate_analysis.ml generate --n 2400     # датасет -> data/dataset.csv
    python -m safegate_analysis.ml train                 # обучение -> models/leak_clf.joblib
    python -m safegate_analysis.ml evaluate              # метрики на отложенной выборке (H1)
    python -m safegate_analysis.ml check "текст запроса" # проверить один текст
"""

from __future__ import annotations

import argparse
import json

from safegate_analysis.config import BASE, model_path
from safegate_analysis.ml.dataset import generate, load_csv, save_csv
from safegate_analysis.ml.model import LeakClassifier, split_by_groups

DATA = BASE / "data"


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.ml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--n", type=int, default=2400)
    g.add_argument("--seed", type=int, default=42)
    sub.add_parser("train")
    sub.add_parser("evaluate")
    c = sub.add_parser("check")
    c.add_argument("text")
    a = ap.parse_args()

    if a.cmd == "generate":
        rows = generate(a.n, a.seed)
        train, test = split_by_groups(rows, test_size=0.25, seed=a.seed)
        save_csv(rows, DATA / "dataset.csv")
        save_csv(train, DATA / "train.csv")
        save_csv(test, DATA / "test.csv")
        print(f"Датасет: {len(rows)} примеров (обучение {len(train)}, отложенная выборка {len(test)})")
        print(f"Утечек: {sum(r['label'] for r in rows)}, на кыргызском: {sum(r['lang'] == 'ky' for r in rows)}")
    elif a.cmd == "train":
        clf = LeakClassifier.train(load_csv(DATA / "train.csv"))
        clf.save(model_path())
        print(f"Модель сохранена: {model_path()}, порог {clf.threshold}")
    elif a.cmd == "evaluate":
        clf = LeakClassifier.load(model_path())
        res = clf.evaluate(load_csv(DATA / "test.csv"))
        (DATA / "eval_ml.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif a.cmd == "check":
        print(json.dumps(LeakClassifier.load(model_path()).predict(a.text), ensure_ascii=False))


if __name__ == "__main__":
    main()
