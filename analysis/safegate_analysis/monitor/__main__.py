"""Модуль пассивного мониторинга сети SafeGate.

Источники данных:
  live     — копия трафика с порта зеркалирования (SPAN) коммутатора на
             отдельном сетевом интерфейсе Raspberry Pi (нужны права CAP_NET_RAW);
  pcap     — файл захвата (испытания, разбор записанного трафика) или «-»:
             поток pcap со стандартного ввода при программном зеркалировании
             трафика виртуальных машин на гипервизоре (Proxmox);
  dnslog   — резервный источник: журнал DNS-контроля подсистемы контроля
             (строки dnsmasq «query[A] имя from клиент» со стандартного ввода),
             например: journalctl -u safegate-dns -f -o cat | python -m safegate_analysis.monitor dnslog

События отправляются в журнал аудита через REST API (POST /api/events) с
основным ключом. При недоступности API события буферизуются в памяти
(до 1000) и отправляются после восстановления связи.

    python -m safegate_analysis.monitor live --iface eth1
    python -m safegate_analysis.monitor pcap capture.pcap
    python -m safegate_analysis.monitor pcap capture.pcap --dry-run      # только вывести события
"""

from __future__ import annotations

import argparse
import collections
import json
import logging
import re
import sys
import threading
import time
import urllib.request
from pathlib import Path

from safegate_analysis.config import BASE, env
from safegate_analysis.monitor.extract import ClientHelloAssembler, names_from_packet
from safegate_analysis.monitor.recognize import Recognizer

log = logging.getLogger("safegate.monitor")
DNSLOG_RE = re.compile(r"query\[(?P<qtype>[A-Z0-9]+)\]\s+(?P<name>\S+)\s+from\s+(?P<client>\S+)")


class ApiSender:
    """Отправка событий в журнал аудита с буферизацией при отказе API."""

    def __init__(self, url: str, key: str, dry_run: bool = False):
        self.url, self.key, self.dry_run = url.rstrip("/"), key, dry_run
        self.buffer: collections.deque = collections.deque(maxlen=1000)
        self.sent = 0
        self._lock = threading.Lock()

    def send(self, event: dict) -> None:
        if self.dry_run:
            print(json.dumps(event, ensure_ascii=False))
            self.sent += 1
            return
        with self._lock:
            self.buffer.append(event)
            self.flush()

    def flush(self) -> None:
        while self.buffer:
            ev = self.buffer[0]
            req = urllib.request.Request(self.url + "/api/events", json.dumps(ev).encode("utf-8"),
                                         {"Content-Type": "application/json", "X-API-Key": self.key})
            try:
                urllib.request.urlopen(req, timeout=3).read()
            except Exception as e:                       # API недоступен: повторим позже
                log.warning("журнал недоступен (%s), в буфере %d событий", e, len(self.buffer))
                return
            self.buffer.popleft()
            self.sent += 1


def is_dns_or_tls(pkt) -> bool:
    from scapy.layers.inet import TCP, UDP
    return (pkt.haslayer(UDP) and 53 in (pkt[UDP].sport, pkt[UDP].dport)) or \
           (pkt.haslayer(TCP) and pkt[TCP].dport == 443)


def run_packets(packets, recognizer: Recognizer, sender: ApiSender) -> int:
    asm = ClientHelloAssembler()
    n = 0
    for pkt in packets:
        for client, name, source in names_from_packet(pkt, asm):
            ev = recognizer.observe(client, name, source)
            if ev:
                sender.send(ev)
                n += 1
    return n


def main() -> None:
    ap = argparse.ArgumentParser(prog="safegate_analysis.monitor")
    ap.add_argument("source", choices=["live", "pcap", "dnslog"])
    ap.add_argument("path", nargs="?", help="файл pcap для источника pcap")
    ap.add_argument("--iface", default=env("SAFEGATE_MONITOR_IFACE", "eth1"))
    ap.add_argument("--policy", default=env("SAFEGATE_POLICY_FILE",
                                            str(BASE.parent / "control" / "config" / "policy.json")))
    ap.add_argument("--catalog", default=env("SAFEGATE_AI_CATALOG", str(BASE / "config" / "ai_catalog.txt")))
    ap.add_argument("--api", default=env("SAFEGATE_ANALYSIS_URL", "http://127.0.0.1:8090"))
    ap.add_argument("--dry-run", action="store_true", help="не отправлять, а печатать события")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    rec = Recognizer(Path(a.policy), Path(a.catalog))
    rec.reload()
    sender = ApiSender(a.api, env("SAFEGATE_API_KEY"), dry_run=a.dry_run)
    if not a.dry_run and not sender.key:
        sys.exit("SAFEGATE_API_KEY не задан (config/analysis.env)")
    log.info("список контроля: %d доменов, каталог ИИ-сервисов: %d доменов", len(rec.services), len(rec.catalog))

    if a.source == "pcap":
        from scapy.utils import PcapReader
        if not a.path:
            sys.exit("укажите файл pcap")
        # «-» — поток pcap со стандартного ввода: программное зеркалирование трафика
        # виртуальных машин гипервизором (tcpdump -w - на сервере Proxmox | ssh)
        src = sys.stdin.buffer if a.path == "-" else a.path
        if a.path == "-":
            log.info("приём потока копии трафика со стандартного ввода")
        try:
            with PcapReader(src) as reader:
                n = run_packets(reader, rec, sender)
        except EOFError:                                  # поток закрыт до заголовка pcap
            n = 0
        log.info("обработан %s: событий %d", "поток" if a.path == "-" else a.path, n)
    elif a.source == "dnslog":
        n = 0
        for line in sys.stdin:
            m = DNSLOG_RE.search(line)
            if m and m["qtype"] in ("A", "AAAA", "HTTPS"):
                ev = rec.observe(m["client"], m["name"], "dns")
                if ev:
                    sender.send(ev)
                    n += 1
    else:
        from scapy.sendrecv import AsyncSniffer
        asm = ClientHelloAssembler()

        def handle(pkt):
            for client, name, source in names_from_packet(pkt, asm):
                ev = rec.observe(client, name, source)
                if ev:
                    sender.send(ev)
                    log.info("%s %s: %s", ev["user"], ev["service"], ev["reason"])

        sniffer = AsyncSniffer(iface=a.iface, filter="udp port 53 or tcp port 443", prn=handle, store=False)
        try:
            sniffer.start()
            sniffer.thread.join(1.0)                     # ошибка фильтра проявляется при запуске потока
            if not sniffer.thread.is_alive():
                raise RuntimeError(getattr(sniffer, "exception", None) or "захват не запустился")
        except Exception as e:
            # без libpcap фильтр BPF не компилируется: отбираем DNS и HTTPS на Python
            log.warning("фильтр BPF недоступен (%s), отбор пакетов выполняется программно", e)
            sniffer = AsyncSniffer(iface=a.iface, lfilter=is_dns_or_tls, prn=handle, store=False)
            sniffer.start()
            sniffer.thread.join(1.0)
            if not sniffer.thread.is_alive():
                sys.exit(f"захват с интерфейса {a.iface} невозможен: {getattr(sniffer, 'exception', '')}")
        log.info("мониторинг интерфейса %s запущен", a.iface)
        try:
            while sniffer.thread.is_alive():
                time.sleep(2)
                if sender.buffer:
                    with sender._lock:
                        sender.flush()
        except KeyboardInterrupt:
            sniffer.stop()


if __name__ == "__main__":
    main()
