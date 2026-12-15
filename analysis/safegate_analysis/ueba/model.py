"""Анализ поведения пользователей ИИ-сервисов (UEBA) моделью Isolation Forest.

Единица анализа — «пользователь-сутки». Признаки:
  n_requests     — число обращений к ИИ-сервисам;
  n_blocks       — число заблокированных запросов;
  block_ratio    — доля блокировок;
  night_share    — доля обращений вне рабочего времени (до 8:00 и после 20:00);
  n_services     — число различных ИИ-сервисов;
  n_new_services — число сервисов, к которым пользователь раньше не обращался;
  z_requests     — отклонение числа обращений от личной нормы пользователя.

Модель обучается на синтетической истории нормальной активности
(требование ТЗ), а проверяется на истории с внедрёнными сценариями:
  burst    — резкий всплеск числа запросов;
  night    — работа с ИИ-сервисами ночью;
  blocks   — серия заблокированных запросов (подбор формулировок);
  new_svc  — обращения к нескольким новым ИИ-сервисам.
"""

from __future__ import annotations

import random
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from statistics import mean, pstdev

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = ["n_requests", "n_blocks", "block_ratio", "night_share",
            "n_services", "n_new_services", "z_requests"]
KNOWN = ["chatgpt.com", "gemini.google.com", "chat.deepseek.com"]
UNKNOWN = ["claude.ai", "perplexity.ai", "poe.com", "character.ai", "you.com", "huggingface.co"]
SCENARIOS = ["burst", "night", "blocks", "new_svc"]


def _parse(t) -> datetime:
    if isinstance(t, datetime):
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(str(t).replace("Z", "+00:00"))


def user_days(events: list[dict], tz_hours: int = 6) -> list[dict]:
    """События журнала -> признаки по паре (пользователь, сутки).

    tz_hours — смещение местного времени (Бишкек, UTC+6) для признака night_share.
    """
    local = timedelta(hours=tz_hours)
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in events:
        t = _parse(e["time"]) + local
        groups[(e["user"], t.date().isoformat())].append({**e, "_t": t})

    seen: dict[str, set] = defaultdict(set)
    history: dict[str, list[int]] = defaultdict(list)
    rows = []
    for (user, day) in sorted(groups, key=lambda k: (k[1], k[0])):
        ev = groups[(user, day)]
        services = {e["service"] for e in ev}
        n = len(ev)
        blocks = sum(e["action"] == "block" for e in ev)
        night = sum(e["_t"].hour < 8 or e["_t"].hour >= 20 for e in ev)
        hist = history[user]
        mu = mean(hist) if hist else n
        sd = pstdev(hist) if len(hist) > 1 else max(1.0, mu * 0.3)
        rows.append({
            "user": user, "day": day,
            "n_requests": n, "n_blocks": blocks, "block_ratio": blocks / n,
            "night_share": night / n, "n_services": len(services),
            "n_new_services": len(services - seen[user]) if seen[user] else 0,
            "z_requests": (n - mu) / max(sd, 1.0),
            "scenario": next((e.get("scenario") for e in ev if e.get("scenario")), None),
        })
        seen[user] |= services
        hist.append(n)
    return rows


def synthetic_history(n_users: int = 30, days: int = 30, n_anomalies: int = 0,
                      seed: int = 42) -> list[dict]:
    """Синтетическая история событий; внедрённые аномалии помечены полем scenario."""
    rnd = random.Random(seed)
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)
    profiles = []
    for i in range(n_users):
        profiles.append({
            "user": f"user{i:02d}",
            "rate": rnd.choice([3, 5, 8, 12, 20]),          # средний объём в день
            "services": rnd.sample(KNOWN, rnd.choice([1, 1, 2])),
            "p_block": rnd.choice([0.0, 0.02, 0.05]),
        })
    targets = set()
    while len(targets) < n_anomalies:
        targets.add((rnd.randrange(n_users), rnd.randrange(min(10, days // 3), days)))
    targets = sorted(targets)
    scen_of = {t: SCENARIOS[k % len(SCENARIOS)] for k, t in enumerate(targets)}

    events = []
    for d in range(days):
        day0 = start + timedelta(days=d)
        if day0.weekday() >= 5 and not any(dd == d for (_, dd) in scen_of):
            continue
        for u, p in enumerate(profiles):
            scen = scen_of.get((u, d))
            n = max(1, int(rnd.gauss(p["rate"], p["rate"] * 0.25)))
            if scen == "burst":
                n = int(p["rate"] * rnd.uniform(5, 8)) + 15
            for _ in range(n):
                hour = rnd.uniform(9, 18)                    # местное время
                if rnd.random() < 0.04:                      # изредка работают допоздна/рано
                    hour = rnd.choice([rnd.uniform(7, 9), rnd.uniform(18, 22)])
                if scen == "night":
                    hour = rnd.choice([rnd.uniform(0, 6), rnd.uniform(21, 24)])
                service = rnd.choice(p["services"])
                if rnd.random() < 0.01:                      # изредка пробуют другой разрешённый сервис
                    service = rnd.choice(KNOWN)
                if scen == "new_svc" and rnd.random() < 0.7:
                    service = rnd.choice(UNKNOWN)
                block = rnd.random() < p["p_block"]
                if scen == "blocks" and rnd.random() < 0.6:
                    block = True
                t = day0 + timedelta(hours=hour - 6)         # в UTC
                events.append({"time": t.isoformat(), "user": p["user"], "service": service,
                               "action": "block" if block else "allow", "scenario": scen})
    return events


# Группы признаков (подпространства). Отдельный лес на каждой группе:
# аномалия по одному признаку (например, только ночная активность) в общем
# лесу изолируется редко, потому что этот признак редко выбирается для разбиения.
SUBSPACES = [["n_requests", "z_requests"], ["n_blocks", "block_ratio"],
             ["night_share"], ["n_services", "n_new_services"]]


@dataclass
class BehaviorModel:
    """Ансамбль Isolation Forest по подпространствам признаков.

    Для каждого подпространства оценка аномальности переводится в ранг
    относительно обучающей (нормальной) истории; итоговая оценка — максимум
    рангов. Порог — квантиль 0,99 итоговой оценки на обучающей истории.

    Isolation Forest строит разбиения только внутри диапазона обучающих
    данных и не различает точки за его пределами (6 новых сервисов получают
    ту же оценку, что и крайняя нормальная точка с одним). Поэтому значение
    признака выше максимума нормальной истории дополнительно повышает ранг
    сверх 1,0 пропорционально относительному превышению.
    """
    forests: list
    train_scores: list
    train_max: list = field(default_factory=list)
    threshold: float = 0.99
    info: dict = field(default_factory=dict)

    @staticmethod
    def _x(rows: list[dict], feats: list[str]) -> np.ndarray:
        return np.array([[r[f] for f in feats] for r in rows], dtype=float)

    @classmethod
    def train(cls, rows: list[dict], quantile: float = 0.99, seed: int = 42) -> "BehaviorModel":
        forests, train_scores, train_max = [], [], []
        for feats in SUBSPACES:
            x = cls._x(rows, feats)
            train_max.append(x.max(axis=0))
            f = IsolationForest(n_estimators=200, contamination="auto", random_state=seed).fit(x)
            forests.append(f)
            train_scores.append(np.sort(-f.score_samples(x)))
        m = cls(forests, train_scores, train_max, 1.0, {"n_train": len(rows), "quantile": quantile})
        m.threshold = float(np.quantile(m._combined(rows)[0], quantile))
        return m

    def _combined(self, rows: list[dict]):
        ranks = []
        for feats, f, ts, mx in zip(SUBSPACES, self.forests, self.train_scores, self.train_max):
            x = self._x(rows, feats)
            r = np.searchsorted(ts, -f.score_samples(x), side="right") / len(ts)
            excess = np.clip((x - mx) / np.maximum(np.abs(mx), 1.0), 0, None).max(axis=1)
            ranks.append(np.where(excess > 0, 1.0 + excess, r))
        ranks = np.array(ranks)
        return ranks.max(axis=0), ranks.argmax(axis=0)

    def score(self, rows: list[dict]) -> list[dict]:
        if not rows:
            return []
        s, which = self._combined(rows)
        return [{"user": r["user"], "day": r["day"], "score": round(float(v), 4),
                 "anomaly": bool(v >= self.threshold),
                 "reason": "+".join(SUBSPACES[k]),
                 **{f: round(float(r[f]), 3) for f in FEATURES}}
                for r, v, k in zip(rows, s, which)]

    def evaluate(self, rows: list[dict]) -> dict:
        res = self.score(rows)
        truth = [r["scenario"] is not None for r in rows]
        tp = sum(a["anomaly"] and t for a, t in zip(res, truth))
        fp = sum(a["anomaly"] and not t for a, t in zip(res, truth))
        pos, neg = sum(truth), len(truth) - sum(truth)
        by = {}
        for sc in SCENARIOS:
            idx = [i for i, r in enumerate(rows) if r["scenario"] == sc]
            by[sc] = f"{sum(res[i]['anomaly'] for i in idx)}/{len(idx)}"
        return {"detected": tp, "anomalies": pos, "recall": round(tp / pos, 4) if pos else 0.0,
                "false_alarms": fp, "normal_days": neg, "fpr": round(fp / neg, 4) if neg else 0.0,
                "by_scenario": by, "threshold": round(self.threshold, 4)}

    def save(self, path) -> None:
        joblib.dump(self, path)

    @staticmethod
    def load(path) -> "BehaviorModel":
        return joblib.load(path)
