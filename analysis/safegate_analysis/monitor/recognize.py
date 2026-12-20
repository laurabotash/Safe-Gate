"""Распознавание ИИ-сервисов по сетевым метаданным (алгоритм рис. 2.10 главы 2).

1. Имя (QNAME или SNI) приводится к регистрируемому домену по списку
   публичных суффиксов (chat.mistral.ai -> mistral.ai). Записи каталога и
   списка контроля сравниваются как домен с поддоменами без укрупнения:
   gemini.google.com не превращается в google.com, иначе весь Google
   считался бы ИИ-сервисом.
2. Домен из списка контроля (services в policy.json подсистемы контроля):
   фиксируется обращение пользователя к сервису (событие не чаще одного
   раза за окно CONTROLLED_WINDOW для пары «пользователь – домен»).
3. Иначе вычисляется эвристическая оценка — сумма весов признаков:
     каталог известных ИИ-сервисов (ведёт администратор)   1,0
     сильная лексема в имени (gpt, llm, copilot, openai…)    0,5
     слабая лексема (chat, ai) или зона .ai                   0,3
     поддомен программного интерфейса (api, inference)       0,2
   При оценке не ниже порога THRESHOLD формируется событие «новый ИИ-сервис»,
   не чаще одного раза в сутки для домена. Решение о включении домена
   в список контроля принимает администратор в веб-панели.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    from publicsuffixlist import PublicSuffixList
    _PSL = PublicSuffixList()
except ImportError:                                     # запасной вариант без библиотеки
    _PSL = None

THRESHOLD = 0.5
CONTROLLED_WINDOW = 600            # с
W_CATALOG, W_STRONG, W_WEAK, W_API = 1.0, 0.5, 0.3, 0.2
STRONG = ("gpt", "llm", "copilot", "openai", "chatbot", "genai", "gemini", "claude", "mistral")
WEAK = {"chat", "ai"}
API_LABELS = {"api", "inference"}
IGNORE_SUFFIXES = (".local", ".lan", ".arpa", ".internal", ".home")


def registrable(host: str) -> str:
    host = host.lower().rstrip(".")
    if _PSL is not None:
        return _PSL.privatesuffix(host) or host
    parts = host.split(".")
    return ".".join(parts[-3:] if len(parts) > 2 and len(parts[-2]) <= 3 else parts[-2:])


def load_catalog(path: Path | None) -> set[str]:
    if not path or not path.exists():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower().rstrip(".")
        if line:
            out.add(line)
    return out


def match_suffix(host: str, domains) -> str | None:
    """Самая длинная запись, совпадающая с host или его родительским доменом."""
    best = None
    for d in domains:
        if (host == d or host.endswith("." + d)) and (best is None or len(d) > len(best)):
            best = d
    return best


def heuristic(host: str, entry: str | None) -> tuple[float, list[str]]:
    score, why = 0.0, []
    if entry:
        score += W_CATALOG
        why.append("каталог ИИ-сервисов")
    labels = host.split(".")
    tokens = [t for lab in labels for t in re.split(r"[-_\d]+", lab) if t]
    strong = sorted({s for s in STRONG for lab in labels if s in lab})
    if strong:
        score += W_STRONG
        why.append("лексема " + ", ".join(strong))
    weak = sorted({t for t in tokens if t in WEAK} | ({"зона .ai"} if labels[-1] == "ai" else set()))
    if weak:
        score += W_WEAK
        why.append("лексема " + ", ".join(weak))
    if any(lab in API_LABELS for lab in labels[:-2]):
        score += W_API
        why.append("поддомен API")
    return round(score, 2), why


@dataclass
class Recognizer:
    policy_path: Path
    catalog_path: Path | None = None
    clock: callable = time.time
    _policy_mtime: float = -1.0
    services: dict = field(default_factory=dict)
    catalog: set = field(default_factory=set)
    _seen_controlled: dict = field(default_factory=dict)
    _seen_new: dict = field(default_factory=dict)

    def reload(self) -> None:
        try:
            m = self.policy_path.stat().st_mtime
        except FileNotFoundError:
            return
        if m != self._policy_mtime:
            self.services = json.loads(self.policy_path.read_text(encoding="utf-8")).get("services", {})
            self._policy_mtime = m
            self.catalog = load_catalog(self.catalog_path)

    def _controlled(self, host: str) -> str | None:
        return match_suffix(host, self.services)

    def observe(self, client: str, host: str, source: str) -> dict | None:
        """Событие журнала или None (повтор, служебный домен, не ИИ-сервис)."""
        host = host.lower().rstrip(".")
        if not host or "." not in host or host.endswith(IGNORE_SUFFIXES):
            return None
        self.reload()
        now = self.clock()
        controlled = self._controlled(host)
        if controlled:
            key = (client, controlled)
            if now - self._seen_controlled.get(key, -1e18) < CONTROLLED_WINDOW:
                return None
            self._seen_controlled[key] = now
            return {"point": "monitor", "user": client, "service": controlled, "action": "detect",
                    "reason": f"обращение к ИИ-сервису из списка контроля ({source.upper()})",
                    "categories": [], "findings": [{"rule": source}]}
        entry = match_suffix(host, self.catalog)
        domain = entry or registrable(host)
        score, why = heuristic(host, entry)
        if score < THRESHOLD:
            return None
        day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        if self._seen_new.get(domain) == day:
            return None
        self._seen_new[domain] = day
        return {"point": "monitor", "user": client, "service": domain, "action": "detect",
                "reason": f"новый ИИ-сервис вне списка контроля: {host} (оценка {score:.1f}: {'; '.join(why)})",
                "categories": ["NEW_AI_SERVICE"], "findings": [{"rule": source, "score": score}]}
