"""Тесты модуля пассивного мониторинга: разбор DNS и TLS SNI, распознавание ИИ-сервисов."""

from __future__ import annotations

import json
import struct

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import wrpcap

from safegate_analysis.monitor.__main__ import ApiSender, run_packets
from safegate_analysis.monitor.extract import ClientHelloAssembler, parse_sni
from safegate_analysis.monitor.recognize import Recognizer, registrable

POLICY = {"services": {"chatgpt.com": "ChatGPT", "gemini.google.com": "Gemini", "chat.deepseek.com": "DeepSeek"}}


def client_hello(sni: str, padding: int = 0, sni_last: bool = True) -> bytes:
    """Запись TLS ClientHello; padding — расширение-заполнитель (как ключи ML-KEM в Chrome)."""
    name = sni.encode()
    sni_ext = struct.pack("!HH", 0, len(name) + 5) + struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    pad_ext = struct.pack("!HH", 0x0015, padding) + b"\x00" * padding if padding else b""
    exts = (pad_ext + sni_ext) if sni_last else (sni_ext + pad_ext)
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


@pytest.fixture
def rec(tmp_path):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps(POLICY), encoding="utf-8")
    cat = tmp_path / "cat.txt"
    cat.write_text("claude.ai\nperplexity.ai\naistudio.google.com  # Google AI Studio\nalice.yandex.ru\n", encoding="utf-8")
    t = [1_800_000_000.0]
    r = Recognizer(pol, cat, clock=lambda: t[0])
    r._t = t
    return r


def test_parse_sni():
    assert parse_sni(client_hello("chat.deepseek.com")) == "chat.deepseek.com"
    assert parse_sni(client_hello("claude.ai", padding=1200, sni_last=False)) == "claude.ai"
    assert parse_sni(b"\x17\x03\x03\x00\x10" + b"\x00" * 16) is None      # не рукопожатие
    assert parse_sni(client_hello("x.ai")[:40]) is None                  # обрезанная запись


def test_client_hello_split_across_segments():
    """ClientHello 1,9 КБ с SNI во втором сегменте (как у Chrome с ML-KEM)."""
    rec = client_hello("claude.ai", padding=1800, sni_last=True)
    asm = ClientHelloAssembler()
    flow = ("192.168.50.4", 51000, "1.2.3.4", 443)
    assert asm.feed(flow, rec[:1400]) is None
    assert asm.feed(flow, rec[1400:]) == "claude.ai"
    assert not asm.flows                                                 # буфер освобождён


def test_registrable():
    assert registrable("chat.mistral.ai") == "mistral.ai"
    assert registrable("a.b.example.co.uk") == "example.co.uk"


def test_controlled_service_dedup(rec):
    ev = rec.observe("192.168.50.4", "chatgpt.com", "sni")
    assert ev["service"] == "chatgpt.com" and ev["categories"] == []
    assert rec.observe("192.168.50.4", "ab.chatgpt.com", "dns") is None   # повтор в окне 10 мин
    rec._t[0] += 601
    assert rec.observe("192.168.50.4", "chatgpt.com", "dns") is not None


def test_new_ai_service_once_per_day(rec):
    ev = rec.observe("192.168.50.3", "claude.ai", "sni")
    assert ev["service"] == "claude.ai" and ev["categories"] == ["NEW_AI_SERVICE"]
    assert rec.observe("192.168.50.4", "api.claude.ai", "dns") is None    # тот же домен в те же сутки
    rec._t[0] += 86400
    assert rec.observe("192.168.50.4", "claude.ai", "dns") is not None


def test_heuristic_without_catalog(rec):
    assert rec.observe("10.0.0.5", "llm.company.io", "dns")["service"] == "company.io"
    assert rec.observe("10.0.0.5", "api.chat.example.com", "dns") is not None  # chat + API = 0,5
    assert rec.observe("10.0.0.5", "chat.example.org", "dns") is None           # одна слабая лексема


def test_not_ai_services(rec):
    for host in ("mail.google.com", "www.google.com", "yandex.ru", "mail.ru", "rain.com",
                 "api.github.com", "printer.local", "1.168.192.in-addr.arpa"):
        assert rec.observe("192.168.50.4", host, "dns") is None, host


def test_catalog_entry_does_not_widen(rec):
    ev = rec.observe("192.168.50.4", "aistudio.google.com", "sni")
    assert ev["service"] == "aistudio.google.com"                         # не google.com
    assert rec.observe("192.168.50.4", "alice.yandex.ru", "dns")["service"] == "alice.yandex.ru"


def test_policy_reload_moves_service_to_controlled(rec, tmp_path):
    assert "NEW_AI_SERVICE" in rec.observe("192.168.50.4", "perplexity.ai", "dns")["categories"]
    pol = rec.policy_path
    data = json.loads(pol.read_text())
    data["services"]["perplexity.ai"] = "Perplexity"
    pol.write_text(json.dumps(data))
    import os
    os.utime(pol, (rec._policy_mtime + 5, rec._policy_mtime + 5))
    ev = rec.observe("192.168.50.3", "www.perplexity.ai", "sni")
    assert ev["categories"] == [] and ev["service"] == "perplexity.ai"   # администратор добавил в список


def test_pcap_end_to_end(rec, tmp_path, capsys):
    hello = client_hello("claude.ai", padding=1800)
    pkts = [
        IP(src="192.168.50.4", dst="192.168.13.10") / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname="chatgpt.com")),
        IP(src="192.168.50.4", dst="192.168.13.10") / UDP(sport=5354, dport=53) / DNS(rd=1, qd=DNSQR(qname="mail.google.com")),
        IP(src="192.168.50.3", dst="160.79.104.10") / TCP(sport=50123, dport=443, flags="PA") / hello[:1400],
        IP(src="192.168.50.3", dst="160.79.104.10") / TCP(sport=50123, dport=443, flags="PA") / hello[1400:],
        IP(src="192.168.13.10", dst="192.168.50.4") / UDP(sport=53, dport=5353) / DNS(qr=1, qd=DNSQR(qname="perplexity.ai")),  # ответ, не запрос
    ]
    f = tmp_path / "cap.pcap"
    wrpcap(str(f), pkts)
    from scapy.utils import rdpcap
    sender = ApiSender("http://unused", "k", dry_run=True)
    n = run_packets(rdpcap(str(f)), rec, sender)
    out = [json.loads(l) for l in capsys.readouterr().out.splitlines()]
    assert n == 2 and [e["service"] for e in out] == ["chatgpt.com", "claude.ai"]
    assert out[1]["categories"] == ["NEW_AI_SERVICE"] and out[1]["user"] == "192.168.50.3"


def test_sender_buffers_when_api_down():
    s = ApiSender("http://127.0.0.1:9", "k")              # порт 9: соединение отклоняется
    s.send({"point": "monitor", "action": "detect"})
    assert len(s.buffer) == 1 and s.sent == 0


def test_new_service_triggers_alert():
    from safegate_analysis.alerts.notifier import Notifier
    sent = []
    n = Notifier(senders=[sent.append])
    n.notify_event({"action": "detect", "user": "u", "service": "claude.ai", "point": "monitor",
                    "categories": ["NEW_AI_SERVICE"], "reason": "новый ИИ-сервис", "time": "t"})
    n.notify_event({"action": "detect", "user": "u", "service": "chatgpt.com", "point": "monitor",
                    "categories": [], "reason": "обращение", "time": "t"})
    n.wait()
    assert len(sent) == 1 and "claude.ai" in sent[0]


def test_layers_registered_in_fresh_process(tmp_path):
    """Без явной загрузки слоёв Scapy не разбирает Ethernet при живом захвате."""
    import subprocess, sys
    f = tmp_path / "eth.pcap"
    from scapy.layers.l2 import Ether
    wrpcap(str(f), [Ether() / IP(src="192.168.50.4", dst="8.8.8.8") / UDP(sport=5000, dport=53)
                    / DNS(rd=1, qd=DNSQR(qname="claude.ai"))])
    code = ("import sys; from scapy.utils import RawPcapReader; from scapy.config import conf; "
            "import safegate_analysis.monitor.extract as e; "
            "raw = next(iter(RawPcapReader(sys.argv[1])))[0]; "
            "pkt = conf.l2types.num2layer[1](raw); "
            "print(e.names_from_packet(pkt, e.ClientHelloAssembler()))")
    out = subprocess.run([sys.executable, "-c", code, str(f)], capture_output=True, text=True, check=True).stdout
    assert "claude.ai" in out


def test_stream_from_stdin(tmp_path):
    """Поток pcap со стандартного ввода (зеркалирование на Proxmox): события появляются до конца потока."""
    import subprocess, sys, time
    from scapy.layers.l2 import Ether
    from scapy.utils import PcapWriter
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps(POLICY), encoding="utf-8")
    cat = tmp_path / "cat.txt"
    cat.write_text("claude.ai\n", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "safegate_analysis.monitor", "pcap", "-", "--dry-run",
                             "--policy", str(pol), "--catalog", str(cat)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    w = PcapWriter(proc.stdin, sync=True)
    w.write(Ether() / IP(src="192.168.50.4", dst="192.168.13.10") / UDP(sport=5000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="claude.ai")))
    proc.stdin.flush()
    line = proc.stdout.readline()                       # событие пришло, пока поток ещё открыт
    assert b"claude.ai" in line and b"NEW_AI_SERVICE" in line
    hello = client_hello("chatgpt.com", padding=1700)
    for part in (hello[:1400], hello[1400:]):
        w.write(Ether() / IP(src="192.168.50.4", dst="203.0.113.5") / TCP(sport=50001, dport=443, flags="PA") / part)
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert b"chatgpt.com" in line
    proc.stdin.close()
    assert proc.wait(timeout=10) == 0
