"""Модуль DNS-контроля.

SafeGate запускает DNS-сервер dnsmasq как дочерний процесс и управляет им:
  * конфигурация dnsmasq строится из политики: домены запрещённых ИИ-сервисов
    разрешаются в 0.0.0.0 / :: (рабочая станция не может к ним подключиться),
    остальные запросы передаются вышестоящему DNS-серверу;
  * журнал запросов dnsmasq читается построчно; обращения к доменам ИИ-сервисов
    из списка политики регистрируются как события point=dns (allow или block)
    и передаются в подсистему анализа;
  * при изменении политики (например, из веб-панели) конфигурация пересобирается
    и dnsmasq перезапускается, если изменился список запрещённых доменов.

Запуск (как служба safegate-dns):
    python -m safegate_control.dns run
Показать конфигурацию dnsmasq для текущей политики:
    python -m safegate_control.dns render

Настройки (переменные окружения):
    SAFEGATE_DNS_UPSTREAM  — вышестоящие DNS-серверы через запятую (по умолчанию 192.168.13.10)
    SAFEGATE_DNS_LISTEN    — адреса, на которых слушать, через запятую (по умолчанию все)
    SAFEGATE_DNS_PORT      — порт (по умолчанию 53)
    SAFEGATE_DNSMASQ       — путь к dnsmasq (по умолчанию /usr/sbin/dnsmasq)
    SAFEGATE_POLICY, SAFEGATE_JOURNAL, SAFEGATE_ANALYSIS_URL, SAFEGATE_ANALYSIS_KEY — как у прокси
"""

from __future__ import annotations

import logging
import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from ..policy.policy import Policy

log = logging.getLogger("safegate.dns")

QUERY_RE = re.compile(r"query\[(?P<qtype>[A-Z0-9]+)\]\s+(?P<name>\S+)\s+from\s+(?P<client>\S+)")


def blocked_domains(policy: Policy) -> list[str]:
    """Домены ИИ-сервисов, запрещённых политикой целиком."""
    return sorted(d for d, name in policy.services.items() if name in policy.blocked_services)


def render_config(policy: Policy, upstream: list[str], listen: list[str], port: int = 53) -> str:
    lines = [
        "# Сгенерировано SafeGate (модуль DNS-контроля). Не редактировать вручную.",
        "no-resolv",
        "no-hosts",
        "keep-in-foreground",
        "pid-file=",
        "log-queries",
        "log-facility=-",
        "cache-size=1000",
        f"port={port}",
    ]
    if listen:
        lines.append("bind-interfaces")
        lines += [f"listen-address={a}" for a in listen]
    lines += [f"server={s}" for s in upstream]
    for d in blocked_domains(policy):
        lines.append(f"address=/{d}/#")      # 0.0.0.0 и :: для домена и всех поддоменов
    return "\n".join(lines) + "\n"


@dataclass
class DnsQuery:
    client: str
    qtype: str
    name: str


def parse_line(line: str) -> Optional[DnsQuery]:
    m = QUERY_RE.search(line)
    if not m:
        return None
    return DnsQuery(m["client"], m["qtype"], m["name"].lower().rstrip("."))


class QueryClassifier:
    """Превращает DNS-запросы в события журнала; повторы подавляются на время window."""

    def __init__(self, policy_getter: Callable[[], Policy], window: float = 300.0,
                 block_window: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.policy_getter = policy_getter
        self.window = window
        self.block_window = block_window
        self.clock = clock
        self._seen: dict[tuple[str, str, str], float] = {}

    def event(self, q: DnsQuery) -> Optional[dict]:
        if q.qtype not in ("A", "AAAA", "HTTPS"):
            return None
        policy = self.policy_getter()
        domain = policy.domain_for_host(q.name)
        if domain is None:
            return None
        service = policy.services[domain]
        action = "block" if service in policy.blocked_services else "allow"
        key = (q.client, domain, action)
        now = self.clock()
        last = self._seen.get(key)
        if last is not None and now - last < (self.block_window if action == "block" else self.window):
            return None
        self._seen[key] = now
        reason = "сервис запрещён политикой (DNS)" if action == "block" else "обращение к ИИ-сервису"
        return {"point": "dns", "user": q.client, "service": domain, "action": action,
                "reason": reason, "categories": [], "findings": []}


class DnsController:
    def __init__(self, policy_path: Path, conf_path: Path, journal, upstream: list[str],
                 listen: list[str], port: int = 53, dnsmasq: str = "/usr/sbin/dnsmasq",
                 check_every: float = 2.0):
        self.policy_path = Path(policy_path)
        self.conf_path = Path(conf_path)
        self.journal = journal
        self.upstream, self.listen, self.port = upstream, listen, port
        self.dnsmasq = dnsmasq
        self.check_every = check_every
        self.policy = Policy.load(self.policy_path)
        self._mtime = self.policy_path.stat().st_mtime
        self.classifier = QueryClassifier(lambda: self.policy)
        self.proc: Optional[subprocess.Popen] = None
        self._stop = threading.Event()
        self.restarts = 0

    # ---------- dnsmasq ----------
    def write_config(self) -> None:
        self.conf_path.parent.mkdir(parents=True, exist_ok=True)
        self.conf_path.write_text(render_config(self.policy, self.upstream, self.listen, self.port),
                                  encoding="utf-8")

    def start(self) -> None:
        self.write_config()
        test = subprocess.run([self.dnsmasq, "--test", f"--conf-file={self.conf_path}"],
                              capture_output=True, text=True)
        if test.returncode != 0:
            raise RuntimeError("ошибка конфигурации dnsmasq: " + (test.stderr or test.stdout).strip())
        self.proc = subprocess.Popen([self.dnsmasq, f"--conf-file={self.conf_path}"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read_log, args=(self.proc,), daemon=True).start()
        log.info("dnsmasq запущен (pid %s), запрещено доменов: %d", self.proc.pid,
                 len(blocked_domains(self.policy)))

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def restart(self) -> None:
        self.stop()
        self.start()
        self.restarts += 1

    def _read_log(self, proc: subprocess.Popen) -> None:
        for line in proc.stdout:
            q = parse_line(line)
            if q is None:
                if "error" in line.lower() or "failed" in line.lower():
                    log.warning("dnsmasq: %s", line.strip())
                continue
            ev = self.classifier.event(q)
            if ev:
                self.journal.write(ev)

    # ---------- политика ----------
    def check_policy(self) -> bool:
        """Перечитывает политику; перезапускает dnsmasq, если изменился список запрещённых доменов."""
        try:
            mtime = self.policy_path.stat().st_mtime
            if mtime == self._mtime:
                return False
            new = Policy.load(self.policy_path)
        except (OSError, ValueError) as e:
            log.warning("политика не перечитана, используется прежняя: %s", e)
            return False
        self._mtime = mtime
        changed = blocked_domains(new) != blocked_domains(self.policy)
        self.policy = new
        if changed:
            log.info("список запрещённых доменов изменился, dnsmasq перезапускается")
            self.restart()
        return changed

    def run(self) -> None:
        self.start()
        signal.signal(signal.SIGTERM, lambda *_: self._stop.set())
        try:
            while not self._stop.wait(self.check_every):
                self.check_policy()
                if self.proc is None or self.proc.poll() is not None:
                    log.error("dnsmasq завершился (код %s), перезапуск", self.proc.returncode if self.proc else None)
                    time.sleep(1)
                    self.restart()
        finally:
            self.stop()


def _list(env: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(env, default).split(",") if x.strip()]


def from_env(base: Path):
    from ..journal.analysis_client import from_env as analysis_from_env
    from ..journal.journal import Journal
    policy = Path(os.environ.get("SAFEGATE_POLICY", str(base / "config" / "policy.json")))
    journal = Journal(os.environ.get("SAFEGATE_JOURNAL", str(base / "logs" / "events.jsonl")),
                      client=analysis_from_env(base))
    return DnsController(
        policy_path=policy,
        conf_path=base / "logs" / "dnsmasq-safegate.conf",
        journal=journal,
        upstream=_list("SAFEGATE_DNS_UPSTREAM", "192.168.13.10"),
        listen=_list("SAFEGATE_DNS_LISTEN", ""),
        port=int(os.environ.get("SAFEGATE_DNS_PORT", "53")),
        dnsmasq=os.environ.get("SAFEGATE_DNSMASQ", "/usr/sbin/dnsmasq"),
    )
