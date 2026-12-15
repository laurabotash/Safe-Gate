"""Чтение, проверка и сохранение файла политики подсистемы контроля.

Файл control/config/policy.json принадлежит подсистеме контроля (часть 2 ВКР).
Веб-панель изменяет его атомарно (запись во временный файл и замена), а
подсистема контроля перечитывает политику при изменении времени модификации
файла, без перезапуска. Перед заменой сохраняется резервная копия
policy.json.bak.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from safegate_analysis.config import BASE, env

ACTIONS = ("allow", "mask", "block")
CATEGORIES = ("*", "SECRET", "PERSONAL", "FINANCIAL", "CORPORATE", "INFRA", "SEMANTIC")


def policy_path() -> Path:
    return Path(env("SAFEGATE_POLICY_FILE", str(BASE.parent / "control" / "config" / "policy.json")))


def validate(p: dict) -> dict:
    """Проверяет структуру политики и возвращает нормализованную копию."""
    if not isinstance(p, dict):
        raise ValueError("политика должна быть объектом JSON")
    default = p.get("default_action", "mask")
    if default not in ACTIONS:
        raise ValueError(f"действие по умолчанию должно быть одним из: {', '.join(ACTIONS)}")
    rules = []
    for i, r in enumerate(p.get("rules", []), 1):
        rule = {k: str(r.get(k, "*")).strip() or "*" for k in ("user", "service", "category")}
        rule["action"] = str(r.get("action", "")).strip()
        if rule["action"] not in ACTIONS:
            raise ValueError(f"правило {i}: неизвестное действие {rule['action']!r}")
        if rule["category"] not in CATEGORIES:
            raise ValueError(f"правило {i}: неизвестная категория {rule['category']!r}")
        rules.append({k: v for k, v in rule.items() if v != "*" or k == "action"})
    services = {}
    for domain, name in (p.get("services") or {}).items():
        domain = str(domain).strip().lower().rstrip(".")
        if not domain or " " in domain or "." not in domain:
            raise ValueError(f"некорректный домен ИИ-сервиса: {domain!r}")
        services[domain] = str(name).strip() or domain
    names = set(services.values())
    blocked = sorted({str(b).strip() for b in p.get("blocked_services", []) if str(b).strip()})
    unknown = [b for b in blocked if b not in names]
    if unknown:
        raise ValueError(f"запрещённые сервисы отсутствуют в списке: {', '.join(unknown)}")
    dictionary = []
    for t in p.get("dictionary", []):
        t = str(t).strip()
        if t and t not in dictionary:
            dictionary.append(t)
    return {"default_action": default, "rules": rules, "services": services,
            "blocked_services": blocked, "dictionary": dictionary}


def load(path: Path | None = None) -> dict:
    path = path or policy_path()
    return json.loads(path.read_text(encoding="utf-8"))


def save(policy: dict, path: Path | None = None) -> dict:
    path = path or policy_path()
    clean = validate(policy)
    if path.exists():
        shutil.copy2(path, path.with_suffix(".json.bak"))
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return clean


def diff_summary(old: dict, new: dict) -> str:
    """Краткое описание изменений для журнала аудита (без лишних деталей)."""
    parts = []
    if old.get("default_action") != new.get("default_action"):
        parts.append(f"действие по умолчанию: {old.get('default_action')} → {new.get('default_action')}")
    if old.get("rules") != new.get("rules"):
        parts.append(f"правил: {len(old.get('rules', []))} → {len(new.get('rules', []))}")
    so, sn = set(old.get("services", {})), set(new.get("services", {}))
    if so != sn:
        if sn - so:
            parts.append("добавлены сервисы: " + ", ".join(sorted(sn - so)))
        if so - sn:
            parts.append("удалены сервисы: " + ", ".join(sorted(so - sn)))
    bo, bn = set(old.get("blocked_services", [])), set(new.get("blocked_services", []))
    if bo != bn:
        parts.append("запрещены: " + (", ".join(sorted(bn)) or "нет"))
    if old.get("dictionary") != new.get("dictionary"):
        parts.append(f"терминов в словаре: {len(old.get('dictionary', []))} → {len(new.get('dictionary', []))}")
    return "; ".join(parts) or "без изменений"
