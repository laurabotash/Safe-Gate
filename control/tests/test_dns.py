import json
import os
import shutil
import socket
import struct
import time

import pytest

from safegate_control.dns.dnscontrol import (DnsController, DnsQuery, QueryClassifier, blocked_domains,
                                             parse_line, render_config)
from safegate_control.journal.journal import Journal
from safegate_control.policy.policy import Policy

POLICY = {
    "default_action": "mask",
    "rules": [],
    "services": {"chatgpt.com": "ChatGPT", "chat.deepseek.com": "DeepSeek", "gemini.google.com": "Gemini"},
    "blocked_services": ["DeepSeek"],
}


def test_render_config():
    conf = render_config(Policy.from_dict(POLICY), ["192.168.13.10"], ["127.0.0.1"], 5353)
    assert "address=/chat.deepseek.com/#" in conf
    assert "chatgpt.com" not in conf
    assert "server=192.168.13.10" in conf and "port=5353" in conf and "listen-address=127.0.0.1" in conf


def test_parse_line():
    q = parse_line("dnsmasq[812]: query[A] Chat.DeepSeek.com. from 192.168.50.3")
    assert q == DnsQuery("192.168.50.3", "A", "chat.deepseek.com")
    assert parse_line("dnsmasq[812]: config chat.deepseek.com is 0.0.0.0") is None


def test_classifier_actions_and_dedup():
    t = [0.0]
    c = QueryClassifier(lambda: Policy.from_dict(POLICY), window=300, block_window=60, clock=lambda: t[0])
    ev = c.event(DnsQuery("192.168.50.3", "A", "chat.deepseek.com"))
    assert ev["action"] == "block" and ev["point"] == "dns" and ev["service"] == "chat.deepseek.com"
    assert c.event(DnsQuery("192.168.50.3", "AAAA", "chat.deepseek.com")) is None    # повтор подавлен
    assert c.event(DnsQuery("192.168.50.3", "A", "ab.chatgpt.com"))["action"] == "allow"
    assert c.event(DnsQuery("192.168.50.3", "A", "example.com")) is None             # не ИИ-сервис
    t[0] = 61
    assert c.event(DnsQuery("192.168.50.3", "A", "chat.deepseek.com"))["action"] == "block"


# ---------- живая проверка с настоящим dnsmasq ----------

def dns_query(name: str, port: int, qtype: int = 1, timeout: float = 2.0) -> tuple[int, list[str]]:
    """Минимальный DNS-клиент: (rcode, список A-адресов)."""
    qid = 0x1234
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(q, ("127.0.0.1", port))
    data, _ = s.recvfrom(512)
    rcode = data[3] & 0x0F
    an = struct.unpack(">H", data[6:8])[0]
    pos = len(q)
    ips = []
    for _ in range(an):
        pos += 2                                   # указатель на имя
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        if rtype == 1:
            ips.append(socket.inet_ntoa(data[pos:pos + rdlen]))
        pos += rdlen
    return rcode, ips


def wait_ready(port: int, attempts: int = 20) -> None:
    for _ in range(attempts):
        try:
            dns_query("chat.deepseek.com", port, timeout=0.3)
            return
        except OSError:
            time.sleep(0.2)
    raise AssertionError("dnsmasq не ответил")


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.mark.skipif(not shutil.which("dnsmasq") and not os.path.exists("/usr/sbin/dnsmasq"),
                    reason="dnsmasq не установлен")
def test_live_dnsmasq_blocks_and_logs(tmp_path):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps(POLICY), encoding="utf-8")
    journal = Journal(tmp_path / "events.jsonl")
    port = free_port()
    ctl = DnsController(pol, tmp_path / "dnsmasq.conf", journal, upstream=["127.0.0.1#9"],
                        listen=["127.0.0.1"], port=port, dnsmasq=shutil.which("dnsmasq") or "/usr/sbin/dnsmasq")
    ctl.start()
    try:
        wait_ready(port)
        rcode, ips = dns_query("chat.deepseek.com", port)
        assert ips == ["0.0.0.0"]                                   # запрещённый сервис
        try:                                                        # разрешённый: уходит наверх
            dns_query("chatgpt.com", port, timeout=1)               # (вышестоящего DNS в тесте нет)
        except TimeoutError:
            pass
        time.sleep(0.5)
        events = [json.loads(l) for l in journal.path.read_text(encoding="utf-8").splitlines()]
        assert {(e["service"], e["action"]) for e in events} >= {("chat.deepseek.com", "block"),
                                                                  ("chatgpt.com", "allow")}
        # панель запретила ChatGPT: dnsmasq перезапускается с новым списком
        new = dict(POLICY, blocked_services=["DeepSeek", "ChatGPT"])
        pol.write_text(json.dumps(new), encoding="utf-8")
        os.utime(pol, (time.time() + 5, time.time() + 5))
        assert ctl.check_policy() is True
        wait_ready(port)
        assert dns_query("chatgpt.com", port)[1] == ["0.0.0.0"]
        assert blocked_domains(ctl.policy) == ["chat.deepseek.com", "chatgpt.com"]
    finally:
        ctl.stop()
