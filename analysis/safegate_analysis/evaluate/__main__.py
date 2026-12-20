"""Запуск испытаний и формирование таблиц для главы 3.2.

    python -m safegate_analysis.evaluate                 # все гипотезы, без реальных оповещений
    python -m safegate_analysis.evaluate --telegram 5    # плюс 5 реальных оповещений в Telegram (H4)
    python -m safegate_analysis.evaluate --only h1,h3    # выборочно

Результат: data/evaluation.xlsx (лист на гипотезу и сводка) и data/evaluation.json.
Платформа (процессор, ОС, Python) записывается в сводку: время ответа
нужно измерять на Raspberry Pi 5, а не на ноутбуке.
"""

from __future__ import annotations

import argparse
import json
import platform
from datetime import datetime
from pathlib import Path

from safegate_analysis.config import BASE, db_url
from safegate_analysis.evaluate import runner

HEAD = {
    "seed": "Разбиение / seed", "train": "Обучение", "test": "Тест", "threshold": "Порог", "recall": "Полнота",
    "fpr": "Доля ложных", "precision": "Точность", "f1": "F1", "accuracy": "Accuracy", "ms_median": "Время, мс (медиана)",
    "ms_p95": "Время, мс (95%)", "train_s": "Обучение, с", "recall_ru": "Полнота ru", "fpr_ru": "Ложные ru",
    "recall_ky": "Полнота ky", "fpr_ky": "Ложные ky", "host": "Имя сервера", "kind": "Разметка", "detected": "Обнаружено",
    "user": "Рабочая станция", "service": "ИИ-сервис", "allow": "Пропущено", "warn": "Предупреждение",
    "allow_after_warn": "Отправлено после предупреждения", "error": "Проверка недоступна", "anomalies": "Аномалий",
    "normal_days": "Нормальных суток", "false_alarms": "Ложных", "scen_burst": "Всплеск", "scen_night": "Ночь",
    "scen_blocks": "Серия блокировок", "scen_new_svc": "Новые сервисы", "attack": "Атака на журнал",
    "trials": "Попыток", "rate": "Доля", "n": "№", "latency_s": "Задержка, с",
    "operation": "Операция", "denied": "Результат",
}
KIND = {"controlled": "в списке контроля", "new_ai": "ИИ-сервис вне списка", "not_ai": "не ИИ-сервис"}


def write_xlsx(path: Path, results: dict, meta: dict) -> None:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Сводка"
    bold, fill = Font(bold=True), PatternFill("solid", fgColor="E8ECF2")
    ws.append(["Испытания подсистемы интеллектуального анализа и аудита SafeGate"])
    ws["A1"].font = Font(bold=True, size=13)
    for k, v in meta.items():
        ws.append([k, v])
    ws.append([])
    ws.append(["Гипотеза", "Показатель", "Цель", "Результат", "Подтверждена"])
    for c in ws[ws.max_row]:
        c.font, c.fill = bold, fill

    def add(h, name, target, value, ok):
        ws.append([h, name, target, value, "да" if ok else ("нет" if ok is not None else "—")])

    if "h1" in results:
        s = results["h1"]["summary"]
        add("H1", "Полнота (среднее по 5 разбиениям ± СКО)", "≥ 0,80",
            f"{s['recall']['mean']:.3f} ± {s['recall']['std']:.3f}", s["recall"]["mean"] >= 0.8)
        add("H1", "Доля ложных срабатываний", "≤ 0,05", f"{s['fpr']['mean']:.3f} ± {s['fpr']['std']:.3f}",
            s["fpr"]["mean"] <= 0.05)
        add("H1", "Время ответа, мс (95-й перцентиль, максимум)", "≤ 50", s["ms_p95"]["max"], s["ms_p95"]["max"] <= 50)
    if "h2m" in results:
        s = results["h2m"]["summary"]
        add("H2", "Обнаружение ИИ-сервисов вне списка контроля", "обнаруживаются", s["new_ai_detected"],
            s["new_ai_recall"] >= 0.9)
        add("H2", "Ложные срабатывания мониторинга (обычные сайты)", "—", s["false_positives"], None)
    if "h2e" in results:
        s = results["h2e"]["summary"]
        add("H2", "Расширение: события в журнале (сервисы)", "ChatGPT, Gemini, DeepSeek",
            f"{s['events']} ({', '.join(s['services'])})", None)
    if "h3" in results:
        s = results["h3"]["summary"]
        add("H3", "Полнота выявления аномалий (5 историй)", "≥ 0,90",
            f"{s['recall']['mean']:.3f} ± {s['recall']['std']:.3f}", s["recall"]["mean"] >= 0.9)
        add("H3", "Доля ложных срабатываний", "≤ 0,05", f"{s['fpr']['mean']:.3f} ± {s['fpr']['std']:.3f}",
            s["fpr"]["mean"] <= 0.05)
    if "h4i" in results:
        s, r = results["h4i"]["summary"], results["h4i"]["rows"]
        add("H4", "Обнаружение изменения, удаления, вставки записи", "любое изменение",
            ", ".join(f"{x['detected']}/{x['trials']}" for x in r[:3]), s["confirmed"])
        add("H4", f"Время проверки цепочки из {s['records']} записей, с", "—", s["verify_s"], None)
    if "h4d" in results and "skipped" not in results["h4d"]["summary"]:
        add("H4", "Изменение, удаление, очистка журнала учётной записью службы (PostgreSQL)", "запрещены",
            ", ".join(("запрещено" if r["denied"] else "разрешено") for r in results["h4d"]["rows"]),
            results["h4d"]["summary"]["all_denied"])
    if "h4a" in results:
        s = results["h4a"]["summary"]
        if "skipped" in s:
            add("H4", "Задержка оповещения", "≤ 10 с", s["skipped"], None)
        else:
            add("H4", "Задержка оповещения (медиана / максимум), с", "≤ 10", f"{s['median_s']} / {s['max_s']}",
                s["confirmed"])

    def sheet(title, rows, fmt=None):
        if not rows:
            return
        w = wb.create_sheet(title)
        keys = [k for k in rows[0] if not isinstance(rows[0][k], (list, dict))]
        w.append([HEAD.get(k, k) for k in keys])
        for c in w[1]:
            c.font, c.fill = bold, fill
            c.alignment = Alignment(wrap_text=True, vertical="top")
        for r in rows:
            w.append([(fmt(k, r[k]) if fmt else r[k]) for k in keys])
        for i, k in enumerate(keys, 1):
            w.column_dimensions[get_column_letter(i)].width = max(10, min(46, len(HEAD.get(k, k)) + 2,
                                                                          max(len(str(r[k])) for r in rows) + 2))

    if "h1" in results:
        sheet("H1 классификатор", results["h1"]["rows"])
    if "h2m" in results:
        sheet("H2 мониторинг", results["h2m"]["rows"],
              lambda k, v: KIND.get(v, v) if k == "kind" else ("да" if v is True else "нет" if v is False else v))
    if "h2e" in results:
        sheet("H2 расширение", results["h2e"]["rows"])
    if "h3" in results:
        sheet("H3 UEBA", results["h3"]["rows"])
    if "h4i" in results:
        sheet("H4 целостность", results["h4i"]["rows"])
    if "h4d" in results:
        sheet("H4 права СУБД", results["h4d"]["rows"], lambda k, v: ("запрещено" if v else "разрешено") if k == "denied" else v)
    if "h4a" in results:
        sheet("H4 оповещения", results["h4a"]["rows"])
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 10, 52
    ws.column_dimensions["C"].width, ws.column_dimensions["D"].width, ws.column_dimensions["E"].width = 22, 30, 13
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.evaluate")
    ap.add_argument("--only", default="h1,h2,h3,h4", help="перечень: h1,h2,h3,h4")
    ap.add_argument("--telegram", type=int, default=0, help="число реальных оповещений для H4 (0 — не отправлять)")
    ap.add_argument("--out", default=str(BASE / "data" / "evaluation.xlsx"))
    a = ap.parse_args()
    only = {x.strip() for x in a.only.split(",")}
    meta = {"Дата": datetime.now().astimezone().strftime("%d.%m.%Y %H:%M"),
            "Платформа": f"{platform.machine()}, {platform.system()} {platform.release()}",
            "Процессор": platform.processor() or platform.machine(), "Python": platform.python_version()}
    try:
        meta["Модель"] = Path("/proc/device-tree/model").read_text().strip("\x00\n")
    except OSError:
        pass
    print("Испытания SafeGate:", ", ".join(f"{k}: {v}" for k, v in meta.items()))
    results = {}
    if "h1" in only:
        print("H1: классификатор смысловых утечек")
        results["h1"] = runner.eval_h1()
    if "h2" in only:
        print("H2: мониторинг и расширение")
        results["h2m"] = runner.eval_h2_monitor(BASE / "config" / "ai_catalog.txt")
        try:
            from safegate_analysis.audit.store import AuditStore
            results["h2e"] = runner.eval_h2_extension(AuditStore(db_url()))
            print(f"  H2 расширение: событий в журнале {results['h2e']['summary']['events']}")
        except Exception as e:
            print(f"  H2 расширение: журнал недоступен ({e})")
    if "h3" in only:
        print("H3: модель поведения (UEBA)")
        results["h3"] = runner.eval_h3()
    if "h4" in only:
        print("H4: целостность журнала и оповещения")
        results["h4i"] = runner.eval_h4_integrity()
        results["h4d"] = runner.eval_h4_db_rights(db_url())
        results["h4a"] = runner.eval_h4_alerts(a.telegram) if a.telegram else \
            {"rows": [], "summary": {"skipped": "не запускалось (параметр --telegram N)"}}
    out = Path(a.out)
    write_xlsx(out, results, meta)
    out.with_suffix(".json").write_text(json.dumps({"meta": meta, **{k: v for k, v in results.items()}},
                                                   ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(f"\nГотово: {out} и {out.with_suffix('.json')}")


if __name__ == "__main__":
    main()
