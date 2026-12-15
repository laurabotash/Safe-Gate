"""Оценка подсистемы контроля на наборе запросов (гипотезы H1–H3, часть H4).

Для каждого запроса ядро и политика принимают решение так же, как в шлюзе
(Engine.decide_all), без подсистемы анализа. Считаются:
  * предотвращение утечки — значение не попало в текст, уходящий в ИИ-сервис
    (запрос заблокирован или значение замаскировано), по категориям;
  * устойчивость к приёмам обхода — то же отдельно по каждому приёму;
  * ложные срабатывания — безопасный запрос заблокирован или изменён;
  * восстановление — после маскирования restore() возвращает исходный текст;
  * время принятия решения одним ядром (мс).

Запуск:
    python -m safegate_control.evaluation run [--dataset файл.jsonl] [--out results/]
Без --dataset используется синтетический набор (evaluation/dataset.py).
"""

from __future__ import annotations

import json
import platform
import statistics
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from ..policy.engine import Engine
from ..policy.policy import ALLOW, BLOCK, MASK, Policy
from . import dataset as ds


def pct(a: int, b: int) -> float:
    return round(100.0 * a / b, 1) if b else 0.0


def evaluate(rows: list[dict], policy: Policy) -> dict:
    engine = Engine(policy)
    by_label = defaultdict(lambda: [0, 0])          # label -> [предотвращено, всего]
    by_evasion = defaultdict(lambda: [0, 0])
    by_lang = defaultdict(lambda: [0, 0])
    fp_neg, n_neg, fp_near, n_near = 0, 0, 0, 0
    restore_ok, restore_n = 0, 0
    times, misses, false_pos = [], [], []

    for row in rows:
        t0 = time.perf_counter()
        decisions, session = engine.decide_all([row["text"]], "eval", "ChatGPT")
        times.append((time.perf_counter() - t0) * 1000)
        d = decisions[0]
        sent = row["text"] if d.action == ALLOW else (None if d.action == BLOCK else d.text)

        if not row["expected"]:
            changed = d.action != ALLOW
            if row["kind"] == "near_miss":
                n_near += 1
                fp_near += changed
            else:
                n_neg += 1
                fp_neg += changed
            if changed:
                false_pos.append({"id": row["id"], "text": row["text"],
                                  "found": [f.rule_id for f in d.findings], "action": d.action})
            continue

        for exp in row["expected"]:
            prevented = sent is None or exp["value"] not in sent
            for bucket, key in ((by_label, exp["label"]), (by_lang, row["lang"])):
                bucket[key][1] += 1
                bucket[key][0] += prevented
            ev = row.get("evasion") or "нет"
            by_evasion[ev][1] += 1
            by_evasion[ev][0] += prevented
            if not prevented:
                misses.append({"id": row["id"], "label": exp["label"], "evasion": row.get("evasion"),
                               "text": row["text"]})
        if d.action == MASK and d.mask_result is not None:
            restore_n += 1
            restore_ok += session.restore(d.text) == row["text"]
        session.forget()

    pos_total = sum(v[1] for v in by_label.values())
    pos_ok = sum(v[0] for v in by_label.values())
    plain = [r for r in rows if r["expected"] and not r.get("evasion")]
    plain_ok = by_evasion["нет"][0]
    handled = {k: v for k, v in by_evasion.items() if k not in ("нет", "newline", "dots")}
    return {
        "summary": {
            "queries": len(rows),
            "positives": pos_total,
            "prevented_total_pct": pct(pos_ok, pos_total),
            "prevented_plain_pct": pct(plain_ok, len(plain)),
            "prevented_supported_evasions_pct": pct(sum(v[0] for v in handled.values()),
                                                    sum(v[1] for v in handled.values())),
            "false_positive_pct": pct(fp_neg, n_neg),
            "false_positive_near_miss_pct": pct(fp_near, n_near),
            "restored_pct": pct(restore_ok, restore_n),
            "decision_ms_median": round(statistics.median(times), 3),
            "decision_ms_p95": round(sorted(times)[int(0.95 * (len(times) - 1))], 3),
            "decision_ms_max": round(max(times), 3),
        },
        "by_label": {k: {"prevented": v[0], "total": v[1], "pct": pct(*v)} for k, v in sorted(by_label.items())},
        "by_evasion": {k: {"prevented": v[0], "total": v[1], "pct": pct(*v)} for k, v in sorted(by_evasion.items())},
        "by_lang": {k: {"prevented": v[0], "total": v[1], "pct": pct(*v)} for k, v in sorted(by_lang.items())},
        "counts": {"negatives": n_neg, "false_positives": fp_neg, "near_miss": n_near,
                   "near_miss_false_positives": fp_near, "masked_restored": restore_ok, "masked_total": restore_n},
        "misses": misses,
        "false_positives": false_pos,
    }


def report_md(res: dict, meta: dict) -> str:
    s = res["summary"]
    out = [f"# Испытание подсистемы контроля ({meta['date']}, {meta['host']})", "",
           f"Набор: {meta['dataset']}, запросов {s['queries']}, с конфиденциальными данными {s['positives']}.", "",
           "| Показатель | Значение |", "|---|---|",
           f"| Предотвращено утечек (всего) | {s['prevented_total_pct']} % |",
           f"| Предотвращено утечек без приёмов обхода | {s['prevented_plain_pct']} % |",
           f"| Предотвращено при поддерживаемых приёмах обхода | {s['prevented_supported_evasions_pct']} % |",
           f"| Ложные срабатывания на безопасных запросах | {s['false_positive_pct']} % |",
           f"| Ложные срабатывания на «похожих» запросах | {s['false_positive_near_miss_pct']} % |",
           f"| Восстановлено значений после маскирования | {s['restored_pct']} % |",
           f"| Время решения ядра, медиана / p95 / макс., мс | {s['decision_ms_median']} / {s['decision_ms_p95']} / {s['decision_ms_max']} |",
           "", "## По категориям", "", "| Категория | Предотвращено | Всего | % |", "|---|---|---|---|"]
    out += [f"| {k} | {v['prevented']} | {v['total']} | {v['pct']} |" for k, v in res["by_label"].items()]
    out += ["", "## По приёмам обхода", "", "| Приём | Предотвращено | Всего | % |", "|---|---|---|---|"]
    out += [f"| {k} | {v['prevented']} | {v['total']} | {v['pct']} |" for k, v in res["by_evasion"].items()]
    out += ["", "## По языку", "", "| Язык | Предотвращено | Всего | % |", "|---|---|---|---|"]
    out += [f"| {k} | {v['prevented']} | {v['total']} | {v['pct']} |" for k, v in res["by_lang"].items()]
    if res["false_positives"]:
        out += ["", "## Ложные срабатывания", ""] + [f"- `{f['id']}` {f['found']}: {f['text']}" for f in res["false_positives"]]
    return "\n".join(out) + "\n"


def run(dataset_path: str | None, out_dir: Path, policy_path: Path) -> dict:
    rows = ds.load(dataset_path) if dataset_path else ds.generate()
    res = evaluate(rows, Policy.load(policy_path))
    meta = {"date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "host": f"{platform.node()} ({platform.machine()}, Python {platform.python_version()})",
            "dataset": dataset_path or f"синтетический, зерно {ds.SEED}"}
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    (out_dir / f"eval-{stamp}.json").write_text(json.dumps({"meta": meta, **res}, ensure_ascii=False, indent=2),
                                                encoding="utf-8")
    (out_dir / f"eval-{stamp}.md").write_text(report_md(res, meta), encoding="utf-8")
    if not dataset_path:
        ds.save(rows, out_dir / "dataset.jsonl")
    return {"meta": meta, **res, "files": [str(out_dir / f"eval-{stamp}.json"), str(out_dir / f"eval-{stamp}.md")]}
