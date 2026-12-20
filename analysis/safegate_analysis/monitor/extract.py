"""Извлечение имён серверов из сетевых пакетов: QNAME из DNS и SNI из TLS ClientHello.

ClientHello современных браузеров (с постквантовым обменом ключами
X25519MLKEM768) занимает 1,5–2 КБ и не помещается в один TCP-сегмент,
а порядок расширений в Chrome случаен, поэтому SNI может оказаться во
втором сегменте. Класс ClientHelloAssembler собирает сообщение по длине
записи TLS из нескольких сегментов одного соединения.
"""

from __future__ import annotations

import time

# Описания протоколов загружаются при импорте модуля, до начала захвата:
# Scapy разбирает кадр по зарегистрированным слоям, и без этих импортов
# кадры Ethernet остаются «сырыми» байтами (предупреждение «Unable to guess type»).
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether  # noqa: F401  (регистрация разбора кадров Ethernet)

MAX_HELLO = 16 * 1024          # предельная длина собираемой записи
FLOW_TTL = 5.0                 # секунд ожидания недостающих сегментов


def parse_sni(data: bytes) -> str | None:
    """SNI из полной записи TLS Handshake/ClientHello; None, если его нет."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9                                   # заголовок записи (5) + тип и длина рукопожатия (4)
        p += 2 + 32                             # версия и случайное число
        p += 1 + data[p]                        # идентификатор сессии
        p += 2 + int.from_bytes(data[p:p + 2], "big")   # наборы шифров
        p += 1 + data[p]                        # методы сжатия
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(data)):
            ext_type = int.from_bytes(data[p:p + 2], "big")
            ext_len = int.from_bytes(data[p + 2:p + 4], "big")
            body = data[p + 4:p + 4 + ext_len]
            if ext_type == 0x0000 and len(body) >= 5:          # server_name
                name_len = int.from_bytes(body[3:5], "big")
                if body[2] == 0x00:                            # host_name
                    name = body[5:5 + name_len].decode("ascii", "strict").lower().rstrip(".")
                    return name or None
            p += 4 + ext_len
    except (IndexError, UnicodeDecodeError):
        return None
    return None


class ClientHelloAssembler:
    """Сборка ClientHello из TCP-сегментов по ключу соединения."""

    def __init__(self, clock=time.monotonic):
        self.flows: dict[tuple, tuple[float, bytearray, int]] = {}
        self.clock = clock

    def feed(self, flow: tuple, payload: bytes) -> str | None:
        now = self.clock()
        self._expire(now)
        if flow in self.flows:
            _, buf, need = self.flows[flow]
            buf += payload
        elif len(payload) >= 6 and payload[0] == 0x16 and payload[5] == 0x01:
            need = 5 + int.from_bytes(payload[3:5], "big")
            if need > MAX_HELLO:
                return None
            buf = bytearray(payload)
        else:
            return None
        if len(buf) >= need:
            self.flows.pop(flow, None)
            return parse_sni(bytes(buf[:need]))
        self.flows[flow] = (now, buf, need)
        return None

    def _expire(self, now: float) -> None:
        for k in [k for k, (t, _, _) in self.flows.items() if now - t > FLOW_TTL]:
            del self.flows[k]


def names_from_packet(pkt, assembler: ClientHelloAssembler) -> list[tuple[str, str, str]]:
    """(клиент, имя, источник) из пакета Scapy: источник dns или sni."""
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return []
    out = []
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if dns.qr == 0 and dns.qd is not None:
            for q in (dns.qd if isinstance(dns.qd, list) else [dns.qd]):
                try:
                    name = q.qname.decode("ascii").lower().rstrip(".")
                except (AttributeError, UnicodeDecodeError):
                    continue
                if name and q.qtype in (1, 28, 65):            # A, AAAA, HTTPS
                    out.append((ip.src, name, "dns"))
    elif pkt.haslayer(TCP) and pkt[TCP].dport == 443:
        payload = bytes(pkt[TCP].payload)
        if payload:
            flow = (ip.src, pkt[TCP].sport, ip.dst, pkt[TCP].dport)
            sni = assembler.feed(flow, payload)
            if sni:
                out.append((ip.src, sni, "sni"))
    return out
