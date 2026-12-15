"""Нагрузочное испытание API-шлюза (гипотеза H4: задержка и ресурсы на Raspberry Pi 5).

Одни и те же запросы отправляются:
  * через шлюз SafeGate (по умолчанию http://127.0.0.1:8000);
  * напрямую в тестовый ИИ-сервис (http://127.0.0.1:9000).
Разница — задержка, которую добавляет шлюз (проверка, маскирование, восстановление,
журналирование). Смесь запросов: безопасные, с персональными данными (маскирование)
и с паролем (блокировка). Измеряется при разной параллельности.

Дополнительно снимается потребление памяти служб SafeGate (VmRSS из /proc)
и средняя загрузка процессора (/proc/loadavg).
"""

from __future__ import annotations

import asyncio
import json
import platform
import statistics
import subprocess
import time
from datetime import datetime
from pathlib import Path

import httpx

MIX = [
    "Напиши короткий стих про Иссык-Куль",
    "Позвони Айбеку: +996 700 123 456, его ПИН 21505199012345",
    "Номер карты 4111 1111 1111 1111, составь ответ клиенту",
    "Пароль от сервера: Qwerty123",
    "Объясни разницу между TCP и UDP",
]


def _q(vals: list[float], p: float) -> float:
    vals = sorted(vals)
    return round(vals[min(len(vals) - 1, int(p * (len(vals) - 1)))], 1) if vals else 0.0


async def _load(base: str, n: int, conc: int) -> tuple[list[float], int, float]:
    sem = asyncio.Semaphore(conc)
    lat: list[float] = []
    errors = 0
    async with httpx.AsyncClient(timeout=30) as c:
        async def one(i):
            nonlocal errors
            body = {"model": "echo-1", "messages": [{"role": "user", "content": MIX[i % len(MIX)]}]}
            async with sem:
                t0 = time.perf_counter()
                try:
                    r = await c.post(base + "/v1/chat/completions", json=body)
                    if r.status_code not in (200, 403):
                        errors += 1
                except httpx.HTTPError:
                    errors += 1
                lat.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        await asyncio.gather(*(one(i) for i in range(n)))
        wall = time.perf_counter() - t0
    return lat, errors, wall


def _rss_mb(unit: str) -> float | None:
    try:
        pid = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit],
                             capture_output=True, text=True, timeout=5).stdout.strip()
        if not pid or pid == "0":
            return None
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return None


def run_bench(gateway: str, direct: str, n: int, levels: list[int], out_dir: Path) -> dict:
    rows = []
    load_before = Path("/proc/loadavg").read_text().split()[:3] if Path("/proc/loadavg").exists() else None
    for conc in levels:
        asyncio.run(_load(gateway, min(20, n), conc))           # прогрев
        g_lat, g_err, g_wall = asyncio.run(_load(gateway, n, conc))
        d_lat, d_err, d_wall = asyncio.run(_load(direct, n, conc))
        rows.append({
            "concurrency": conc, "requests": n,
            "gateway_p50_ms": _q(g_lat, 0.5), "gateway_p95_ms": _q(g_lat, 0.95), "gateway_p99_ms": _q(g_lat, 0.99),
            "direct_p50_ms": _q(d_lat, 0.5), "direct_p95_ms": _q(d_lat, 0.95),
            "added_p50_ms": round(_q(g_lat, 0.5) - _q(d_lat, 0.5), 1),
            "added_p95_ms": round(_q(g_lat, 0.95) - _q(d_lat, 0.95), 1),
            "gateway_rps": round(n / g_wall, 1), "direct_rps": round(n / d_wall, 1),
            "errors": g_err,
        })
    res = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "host": f"{platform.node()} ({platform.machine()}, Python {platform.python_version()})",
        "levels": rows,
        "memory_mb": {u: _rss_mb(u) for u in ("safegate-proxy", "safegate-api", "safegate-icap", "safegate-dns",
                                              "safegate-analysis")},
        "loadavg_before": load_before,
        "loadavg_after": Path("/proc/loadavg").read_text().split()[:3] if Path("/proc/loadavg").exists() else None,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    f = out_dir / f"bench-{datetime.now():%Y%m%d-%H%M%S}.json"
    f.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    res["file"] = str(f)
    return res
