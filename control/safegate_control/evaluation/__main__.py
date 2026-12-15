"""python -m safegate_control.evaluation run|dataset|bench|faults"""

import argparse
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="safegate_control.evaluation", description="Испытания подсистемы контроля")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="точность, обход, ложные срабатывания, восстановление (H1–H3)")
    r.add_argument("--dataset", help="свой набор JSON Lines; без него — синтетический")
    r.add_argument("--policy", default=str(BASE / "config" / "policy.json"))
    r.add_argument("--out", default=str(BASE / "results"))
    d = sub.add_parser("dataset", help="сохранить синтетический набор")
    d.add_argument("--out", default=str(BASE / "results" / "dataset.jsonl"))
    b = sub.add_parser("bench", help="задержка и нагрузка API-шлюза (H4)")
    b.add_argument("--gateway", default="http://127.0.0.1:8000")
    b.add_argument("--direct", default="http://127.0.0.1:9000")
    b.add_argument("--requests", type=int, default=200)
    b.add_argument("--concurrency", default="1,5,10,20")
    b.add_argument("--out", default=str(BASE / "results"))
    a = ap.parse_args(argv)

    if a.cmd == "run":
        from .evaluate import run
        res = run(a.dataset, Path(a.out), Path(a.policy))
        print(json.dumps(res["summary"], ensure_ascii=False, indent=2))
        print("Отчёт:", *res["files"], sep="\n  ")
    elif a.cmd == "dataset":
        from . import dataset as ds
        rows = ds.generate()
        ds.save(rows, Path(a.out))
        print(f"Сохранено {len(rows)} запросов: {a.out}")
    elif a.cmd == "bench":
        from .bench import run_bench
        res = run_bench(a.gateway, a.direct, a.requests, [int(x) for x in a.concurrency.split(",")], Path(a.out))
        for row in res["levels"]:
            print(f"параллельно {row['concurrency']:>3}: шлюз p50 {row['gateway_p50_ms']} мс, p95 "
                  f"{row['gateway_p95_ms']} мс, {row['gateway_rps']} запр/с; добавлено шлюзом p50 "
                  f"{row['added_p50_ms']} мс; ошибок {row['errors']}")
        print("Отчёт:", res["file"])
    return 0


sys.exit(main())
