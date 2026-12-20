"""Программа испытаний подсистемы анализа и аудита (проверка гипотез H1–H4).

Каждая функция возвращает словарь с таблицей результатов (rows) и сводкой
(summary). Все испытания воспроизводимы: генераторы данных используют
фиксированные начальные значения (seed).

H1  классификатор смысловых утечек: 5 разбиений датасета по шаблонам;
    полнота, доля ложных срабатываний, точность, F1, время ответа;
    отдельно по государственному (ky) и официальному (ru) языкам.
H2  мониторинг: синтетический трафик DNS и TLS ClientHello с известной
    разметкой (сервисы из списка контроля, ИИ-сервисы вне списка, обычные
    сайты); доля распознанных новых ИИ-сервисов и ложных срабатываний.
    Расширение: сводка событий point=extension из рабочего журнала.
H3  UEBA: модель обучается на нормальной истории, проверяется на 5 историях
    с внедрёнными сценариями; полнота и доля ложных срабатываний.
H4  целостность журнала: изменение, удаление и вставка записей; время
    проверки цепочки; задержка оповещения (при наличии Telegram-бота).
"""

from __future__ import annotations

import os
import random
import statistics as st
import tempfile
import time
from datetime import datetime, timezone

from sqlalchemy import insert, select, update

H1_SEEDS = (1, 2, 3, 4, 5)
H3_TEST_SEEDS = (2, 3, 4, 5, 6)
TARGET = {"H1_recall": 0.80, "H1_fpr": 0.05, "H1_ms": 50.0, "H3_recall": 0.90, "H3_fpr": 0.05, "H4_alert_s": 10.0}


def _agg(values: list[float]) -> dict:
    return {"mean": round(st.mean(values), 4), "std": round(st.pstdev(values), 4),
            "min": round(min(values), 4), "max": round(max(values), 4)}


# --------------------------------------------------------------------------- H1
def eval_h1(n: int = 2400, seeds=H1_SEEDS, log=print) -> dict:
    from safegate_analysis.ml.dataset import generate
    from safegate_analysis.ml.model import LeakClassifier, split_by_groups

    rows = []
    for seed in seeds:
        data = generate(n, seed)
        train, test = split_by_groups(data, 0.25, seed)
        t0 = time.perf_counter()
        clf = LeakClassifier.train(train, seed)
        train_s = time.perf_counter() - t0
        r = clf.evaluate(test)
        row = {"seed": seed, "train": len(train), "test": len(test), "threshold": r["threshold"],
               "recall": r["recall"], "fpr": r["fpr"], "precision": r["precision"], "f1": r["f1"],
               "accuracy": r["accuracy"], "ms_median": r["time_ms_median"], "ms_p95": r["time_ms_p95"],
               "train_s": round(train_s, 2)}
        for lang, m in r["by_lang"].items():
            row[f"recall_{lang}"], row[f"fpr_{lang}"] = m["recall"], m["fpr"]
        rows.append(row)
        log(f"  H1 разбиение {seed}: полнота {row['recall']:.3f}, ложные {row['fpr']:.3f}, "
            f"{row['ms_median']} мс")
    summary = {k: _agg([r[k] for r in rows]) for k in
               ("recall", "fpr", "precision", "f1", "ms_median", "ms_p95", "recall_ru", "fpr_ru", "recall_ky", "fpr_ky")}
    summary["confirmed"] = (summary["recall"]["mean"] >= TARGET["H1_recall"]
                            and summary["fpr"]["mean"] <= TARGET["H1_fpr"]
                            and summary["ms_p95"]["max"] <= TARGET["H1_ms"])
    return {"rows": rows, "summary": summary}


# --------------------------------------------------------------------------- H2
CONTROLLED = ["chatgpt.com", "ab.chatgpt.com", "gemini.google.com", "chat.deepseek.com"]
NEW_AI = ["claude.ai", "api.anthropic.com", "www.perplexity.ai", "copilot.microsoft.com", "chat.mistral.ai",
          "poe.com", "character.ai", "huggingface.co", "www.meta.ai", "kimi.com", "giga.chat",
          "alice.yandex.ru", "aistudio.google.com", "grok.com",
          # без каталога, только эвристика
          "llm.company.io", "gpt.internal-tools.net", "api.chatbot-builder.io", "inference.genai-cloud.com"]
NOT_AI = ["google.com", "mail.google.com", "www.youtube.com", "yandex.ru", "mail.ru", "github.com",
          "api.github.com", "www.microsoft.com", "outlook.office.com", "ru.wikipedia.org", "kaktus.media",
          "24.kg", "kloop.kg", "akipress.org", "www.gov.kg", "mbank.kg", "web.telegram.org", "chat.whatsapp.com",
          "www.instagram.com", "rain.com", "maildomain.ai-free.example", "update.eset.com", "time.windows.com"]


def eval_h2_monitor(catalog_path, log=print) -> dict:
    import json

    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP

    from safegate_analysis.monitor.__main__ import ApiSender, run_packets
    from safegate_analysis.monitor.recognize import Recognizer

    def hello(sni: str, pad: int) -> bytes:
        import struct
        name = sni.encode()
        sni_ext = struct.pack("!HH", 0, len(name) + 5) + struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
        pad_ext = struct.pack("!HH", 0x0015, pad) + b"\x00" * pad
        exts = pad_ext + sni_ext
        body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    rnd = random.Random(7)
    tmp = tempfile.mkdtemp()
    pol = os.path.join(tmp, "policy.json")
    with open(pol, "w", encoding="utf-8") as f:
        json.dump({"services": {"chatgpt.com": "ChatGPT", "gemini.google.com": "Gemini",
                                "chat.deepseek.com": "DeepSeek"}}, f)
    rec = Recognizer(__import__("pathlib").Path(pol), catalog_path)
    pkts, port = [], 40000
    hosts = [(h, "controlled") for h in CONTROLLED] + [(h, "new_ai") for h in NEW_AI] + [(h, "not_ai") for h in NOT_AI]
    for host, _ in hosts:
        client = f"192.168.50.{rnd.randint(3, 6)}"
        if rnd.random() < 0.5:                                    # половина — по DNS
            pkts.append(IP(src=client, dst="192.168.13.10") / UDP(sport=port, dport=53) / DNS(rd=1, qd=DNSQR(qname=host)))
        else:                                                     # половина — по SNI, ClientHello в двух сегментах
            h = hello(host, 1700)
            pkts += [IP(src=client, dst="203.0.113.10") / TCP(sport=port, dport=443, flags="PA") / h[:1400],
                     IP(src=client, dst="203.0.113.10") / TCP(sport=port, dport=443, flags="PA") / h[1400:]]
        port += 1

    class Collect(ApiSender):
        def __init__(self):
            super().__init__("", "", dry_run=True)
            self.events = []

        def send(self, event):
            self.events.append(event)

    sender = Collect()
    run_packets(pkts, rec, sender)
    found_new = {e["service"] for e in sender.events if "NEW_AI_SERVICE" in e["categories"]}
    found_ctl = {e["service"] for e in sender.events if not e["categories"]}
    from safegate_analysis.monitor.recognize import match_suffix, registrable

    def svc(h):
        return match_suffix(h, rec.catalog) or registrable(h)
    rows = []
    for host, kind in hosts:
        if kind == "controlled":
            got = match_suffix(host, rec.services) in found_ctl
        elif kind == "new_ai":
            got = svc(host) in found_new
        else:
            got = svc(host) in found_new or registrable(host) in found_new
        rows.append({"host": host, "kind": kind, "detected": got})
    new_rows = [r for r in rows if r["kind"] == "new_ai"]
    not_rows = [r for r in rows if r["kind"] == "not_ai"]
    ctl_rows = [r for r in rows if r["kind"] == "controlled"]
    summary = {
        "controlled_recognized": f"{sum(r['detected'] for r in ctl_rows)}/{len(ctl_rows)}",
        "new_ai_detected": f"{sum(r['detected'] for r in new_rows)}/{len(new_rows)}",
        "new_ai_recall": round(sum(r["detected"] for r in new_rows) / len(new_rows), 4),
        "false_positives": f"{sum(r['detected'] for r in not_rows)}/{len(not_rows)}",
        "fpr": round(sum(r["detected"] for r in not_rows) / len(not_rows), 4),
        "missed": [r["host"] for r in new_rows if not r["detected"]],
        "false_alarm_hosts": [r["host"] for r in not_rows if r["detected"]],
        "packets": len(pkts),
    }
    log(f"  H2 мониторинг: новые ИИ-сервисы {summary['new_ai_detected']}, "
        f"ложные {summary['false_positives']}, из списка контроля {summary['controlled_recognized']}")
    return {"rows": rows, "summary": summary}


def eval_h2_extension(store) -> dict:
    ev = [e for e in store.all() if e["point"] == "extension"]
    rows = {}
    for e in ev:
        key = (e["user"], e["service"])
        r = rows.setdefault(key, {"user": e["user"], "service": e["service"], "allow": 0, "warn": 0,
                                  "allow_after_warn": 0, "error": 0})
        if e["action"] == "allow" and "после предупреждения" in (e["reason"] or ""):
            r["allow_after_warn"] += 1
        elif e["action"] in r:
            r[e["action"]] += 1
    rows = sorted(rows.values(), key=lambda r: (r["user"], r["service"]))
    return {"rows": rows, "summary": {"events": len(ev), "services": sorted({r["service"] for r in rows}),
                                      "workstations": sorted({r["user"] for r in rows})}}


# --------------------------------------------------------------------------- H3
def eval_h3(seeds=H3_TEST_SEEDS, log=print) -> dict:
    from safegate_analysis.ueba.model import SCENARIOS, BehaviorModel, synthetic_history, user_days

    model = BehaviorModel.train(user_days(synthetic_history(30, 30, 0, seed=1)))
    rows, per_scen = [], {s: [0, 0] for s in SCENARIOS}
    for seed in seeds:
        r = model.evaluate(user_days(synthetic_history(30, 30, 40, seed=seed)))
        for s, v in r["by_scenario"].items():
            a, b = map(int, v.split("/"))
            per_scen[s][0] += a
            per_scen[s][1] += b
        rows.append({"seed": seed, "anomalies": r["anomalies"], "detected": r["detected"], "recall": r["recall"],
                     "normal_days": r["normal_days"], "false_alarms": r["false_alarms"], "fpr": r["fpr"],
                     **{f"scen_{s}": v for s, v in r["by_scenario"].items()}})
        log(f"  H3 история {seed}: найдено {r['detected']}/{r['anomalies']}, ложные {r['fpr']:.3f}")
    summary = {"recall": _agg([r["recall"] for r in rows]), "fpr": _agg([r["fpr"] for r in rows]),
               "by_scenario": {s: f"{a}/{b}" for s, (a, b) in per_scen.items()}}
    summary["confirmed"] = summary["recall"]["mean"] >= TARGET["H3_recall"] and summary["fpr"]["mean"] <= TARGET["H3_fpr"]
    return {"rows": rows, "summary": summary}


# --------------------------------------------------------------------------- H4
def eval_h4_integrity(n: int = 1000, trials: int = 30, log=print) -> dict:
    from safegate_analysis.audit.store import AuditStore, chain_hash, events

    rnd = random.Random(11)

    def fresh():
        d = tempfile.mkdtemp()
        s = AuditStore(f"sqlite:///{os.path.join(d, 'h4.db')}")
        t0 = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
        for i in range(n):
            s.append({"point": rnd.choice(["proxy", "extension", "api", "dns"]), "user": f"192.168.50.{rnd.randint(3, 9)}",
                      "service": rnd.choice(["chatgpt.com", "gemini.google.com", "chat.deepseek.com"]),
                      "action": rnd.choice(["allow", "mask", "block", "warn"]), "reason": f"событие {i}",
                      "time": datetime.fromtimestamp(t0 + i * 60, timezone.utc).isoformat()})
        return s

    base = fresh()
    t = time.perf_counter()
    ok = base.verify()
    verify_s = time.perf_counter() - t
    rows = []

    def attempt(kind: str) -> bool:
        s = fresh() if kind == "recompute" else base_copy()
        k = rnd.randint(2, n - 1)
        with s.engine.begin() as c:
            if kind == "modify":
                cur = dict(c.execute(select(events).where(events.c.id == k)).one()._mapping)
                field = rnd.choice(["action", "user", "reason", "service", "time"])
                val = {"action": "allow" if cur["action"] != "allow" else "block",   # значение всегда меняется
                       "user": "192.168.50.99", "reason": "изменено злоумышленником", "service": "example.com",
                       "time": datetime(2026, 1, 1, tzinfo=timezone.utc)}[field]
                c.execute(update(events).where(events.c.id == k).values(**{field: val}))
            elif kind == "delete":
                c.execute(events.delete().where(events.c.id == k))
            elif kind == "insert":
                prev = c.execute(select(events.c.hash).where(events.c.id == k - 1)).scalar()
                rec = {"time": datetime(2026, 12, 1, tzinfo=timezone.utc), "point": "proxy", "user": "x",
                       "service": "chatgpt.com", "action": "allow", "reason": "вставка", "categories": [],
                       "findings": [], "risk": None, "prev_hash": prev}
                rec["hash"] = chain_hash(prev, rec)               # злоумышленник считает хэш новой записи
                c.execute(insert(events).values(id=n + 1000 + k, **rec))
                c.execute(update(events).where(events.c.id == k).values(prev_hash=rec["hash"]))
            elif kind == "recompute":
                # злоумышленник меняет запись и пересчитывает всю цепочку от неё до конца
                c.execute(update(events).where(events.c.id == k).values(action="allow"))
                prev = c.execute(select(events.c.hash).where(events.c.id == k - 1)).scalar()
                for row in c.execute(select(events).where(events.c.id >= k).order_by(events.c.id)).all():
                    r = dict(row._mapping)
                    h = chain_hash(prev, r)
                    c.execute(update(events).where(events.c.id == r["id"]).values(prev_hash=prev, hash=h))
                    prev = h
        return not s.verify().ok

    snapshot = None

    def base_copy():
        nonlocal snapshot
        import shutil
        src = base.engine.url.database
        d = tempfile.mkdtemp()
        dst = os.path.join(d, "copy.db")
        shutil.copy(src, dst)
        return AuditStore(f"sqlite:///{dst}")

    for kind, label, tr in (("modify", "изменение поля записи", trials), ("delete", "удаление записи", trials),
                            ("insert", "вставка записи с корректным собственным хэшем", trials),
                            ("recompute", "изменение с пересчётом всей последующей цепочки", 3)):
        det = sum(attempt(kind) for _ in range(tr))
        rows.append({"attack": label, "trials": tr, "detected": det, "rate": round(det / tr, 4)})
        log(f"  H4 {label}: обнаружено {det}/{tr}")
    summary = {"records": n, "verify_ok_clean": ok.ok, "verify_s": round(verify_s, 3),
               "note": "пересчёт всей последующей цепочки цепочкой хэшей не обнаруживается; для защиты "
                       "от него последний хэш фиксируется вне сервера (отчёт PDF, оповещение)"}
    summary["confirmed"] = all(r["rate"] == 1.0 for r in rows[:3])
    return {"rows": rows, "summary": summary}


def eval_h4_alerts(n: int = 5, log=print) -> dict:
    from safegate_analysis.alerts.notifier import Notifier

    notifier = Notifier()                                    # Telegram и почта из переменных окружения
    if not notifier.senders:
        return {"rows": [], "summary": {"skipped": "Telegram и почта не настроены (SAFEGATE_TG_TOKEN, SAFEGATE_TG_CHAT)"}}
    for i in range(n):
        notifier.notify_event({"action": "block", "user": "192.168.50.4", "service": "chatgpt.com", "point": "proxy",
                               "categories": ["SECRET"], "reason": f"испытание H4: оповещение {i + 1} из {n}",
                               "time": datetime.now(timezone.utc).isoformat()})
        notifier.wait()
        time.sleep(1)
    lat = notifier.latencies
    rows = [{"n": i + 1, "latency_s": round(v, 3)} for i, v in enumerate(lat)]
    summary = {"count": len(lat), "median_s": round(st.median(lat), 3), "max_s": round(max(lat), 3)}
    summary["confirmed"] = summary["max_s"] <= TARGET["H4_alert_s"]
    log(f"  H4 оповещения: медиана {summary['median_s']} с, максимум {summary['max_s']} с")
    return {"rows": rows, "summary": summary}


def eval_h4_db_rights(url: str, log=print) -> dict:
    """Права учётной записи службы в PostgreSQL: журнал только читается и пополняется."""
    from sqlalchemy import create_engine, text

    if not url.startswith("postgresql"):
        return {"rows": [], "summary": {"skipped": "журнал хранится не в PostgreSQL"}}
    eng = create_engine(url, future=True)
    rows = []
    for op, sql in (("UPDATE (изменение записи)", "UPDATE audit_events SET reason = reason WHERE id = (SELECT min(id) FROM audit_events)"),
                    ("DELETE (удаление записи)", "DELETE FROM audit_events WHERE id = -1"),
                    ("TRUNCATE (очистка журнала)", "TRUNCATE audit_events"),
                    ("DROP (удаление таблицы)", "DROP TABLE audit_events")):
        try:
            with eng.begin() as c:
                c.execute(text("SET LOCAL lock_timeout = '2s'"))
                c.execute(text(sql))
                c.rollback()
            denied = False
        except Exception:
            denied = True
        rows.append({"operation": op, "denied": denied})
        log(f"  H4 права СУБД: {op}: {'запрещено' if denied else 'РАЗРЕШЕНО'}")
    return {"rows": rows, "summary": {"all_denied": all(r["denied"] for r in rows), "confirmed": all(r["denied"] for r in rows)}}
