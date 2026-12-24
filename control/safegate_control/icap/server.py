"""ICAP-интерфейс SafeGate (RFC 3507).

Делает ядро обнаружения и политики доступными промышленным прокси-серверам
(Squid и др.) по протоколу ICAP. Прокси передаёт шлюзу HTTP-запрос
сотрудника (REQMOD), шлюз проверяет его той же логикой, что и собственный
прокси SafeGate (модуль inspect.py), и отвечает:
  * 204 No Content — запрос можно пропустить без изменений;
  * 200 OK с изменённым запросом — значения замаскированы;
  * 200 OK с HTTP-ответом 403 — запрос заблокирован.

Запуск:
    python -m safegate_control.icap            (порт 1344)

Squid (squid.conf), пример — deploy/squid/squid-safegate.conf:
    icap_enable on
    icap_service safegate reqmod_precache bypass=0 icap://127.0.0.1:1344/reqmod
    adaptation_access safegate allow all
    adaptation_send_client_ip on

Настройки: SAFEGATE_ICAP_HOST (0.0.0.0), SAFEGATE_ICAP_PORT (1344),
SAFEGATE_POLICY, SAFEGATE_JOURNAL, SAFEGATE_ANALYSIS_URL, SAFEGATE_ANALYSIS_KEY, SAFEGATE_FAIL.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from ..inspect import HttpInspector
from ..policy.policy import BLOCK, MASK

log = logging.getLogger("safegate.icap")

ISTAG = '"SafeGate-0.1"'
MAX_ICAP_BODY = 25 * 1024 * 1024


class IcapError(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code, self.text = code, text


@dataclass
class HttpRequest:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str, default: str = "") -> str:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), default)

    @property
    def host(self) -> str:
        h = self.header("host")
        if not h:
            h = urlsplit(self.target).hostname or ""
        return h.split(":")[0].lower()

    @property
    def path(self) -> str:
        if self.target.startswith(("http://", "https://")):
            p = urlsplit(self.target)
            return p.path + (("?" + p.query) if p.query else "")
        return self.target

    @property
    def url(self) -> str:
        return self.target if self.target.startswith(("http://", "https://")) else f"https://{self.host}{self.target}"

    def serialize_headers(self, body_len: Optional[int]) -> bytes:
        lines = [f"{self.method} {self.target} {self.version}"]
        for k, v in self.headers:
            if body_len is not None and k.lower() in ("content-length", "transfer-encoding"):
                continue
            lines.append(f"{k}: {v}")
        if body_len is not None:
            lines.append(f"Content-Length: {body_len}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")


def parse_http_request(raw: bytes, body: bytes) -> HttpRequest:
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        raise IcapError(400, "Bad Request")
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        k, _, v = line.partition(":")
        headers.append((k.strip(), v.strip()))
    return HttpRequest(method, target, version, headers, body)


def parse_encapsulated(value: str) -> dict[str, int]:
    out = {}
    for item in value.split(","):
        k, _, v = item.strip().partition("=")
        if k:
            out[k.strip()] = int(v)
    return out


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    data = bytearray()
    while True:
        line = await reader.readline()
        if not line:
            raise IcapError(400, "Bad Request")
        size = int(line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            await reader.readline()          # пустая строка после последнего блока
            return bytes(data)
        data += await reader.readexactly(size)
        await reader.readexactly(2)
        if len(data) > MAX_ICAP_BODY:
            raise IcapError(413, "Request Entity Too Large")


def chunked(body: bytes) -> bytes:
    if not body:
        return b"0\r\n\r\n"
    return f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"


def icap_head(code: int, text: str, extra: list[str]) -> bytes:
    lines = [f"ICAP/1.0 {code} {text}", f"ISTag: {ISTAG}", "Service: SafeGate ICAP", "Connection: keep-alive"]
    return ("\r\n".join(lines + extra) + "\r\n\r\n").encode()


def block_http_response(service: str, reason: str) -> tuple[bytes, bytes]:
    body = json.dumps({"detail": f"SafeGate: запрос к {service} заблокирован политикой безопасности компании. {reason}".strip(),
                       "safegate": {"action": BLOCK, "service": service}}, ensure_ascii=False).encode()
    hdr = (f"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\n"
           f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n\r\n").encode()
    return hdr, body


class IcapServer:
    def __init__(self, inspector: HttpInspector, fail_mode: str = "block", journal=None):
        self.inspector = inspector
        self.fail_mode = fail_mode
        self.journal = journal
        self.handled = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                await self._one(head, reader, writer)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except asyncio.LimitOverrunError:
            writer.write(icap_head(400, "Bad Request", ["Encapsulated: null-body=0"]))
        finally:
            writer.close()

    async def _one(self, head: bytes, reader, writer) -> None:
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, uri, _ = lines[0].split(" ", 2)
        except ValueError:
            writer.write(icap_head(400, "Bad Request", ["Encapsulated: null-body=0"]))
            return
        hdrs = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            if k:
                hdrs[k.strip().lower()] = v.strip()

        if method == "OPTIONS":
            writer.write(icap_head(200, "OK", ["Methods: REQMOD", "Allow: 204", "Max-Connections: 100",
                                               "Options-TTL: 3600", "Encapsulated: null-body=0"]))
            return
        if method != "REQMOD":
            writer.write(icap_head(405, "Method Not Allowed", ["Encapsulated: null-body=0"]))
            return

        enc = parse_encapsulated(hdrs.get("encapsulated", ""))
        if "req-hdr" not in enc:
            writer.write(icap_head(400, "Bad Request", ["Encapsulated: null-body=0"]))
            return
        hdr_end = enc.get("req-body", enc.get("null-body"))
        raw_req = await reader.readexactly(hdr_end - enc["req-hdr"])
        body = await read_chunked(reader) if "req-body" in enc else b""
        req = parse_http_request(raw_req, body)
        allow_204 = "204" in hdrs.get("allow", "")
        self.inspector.engine.maybe_reload()           # политика могла измениться в веб-панели
        user = hdrs.get("x-client-ip") or "unknown"
        self.handled += 1

        try:
            res = await asyncio.to_thread(
                self.inspector.inspect, req.host, req.method, req.path, req.url,
                req.header("content-type"), req.body, user, dict(req.headers))
        except Exception as e:
            log.exception("SafeGate ICAP: ошибка обработки запроса")
            if self.journal:
                self.journal.write({"point": "icap", "user": user, "service": req.host, "action": "error",
                                    "reason": type(e).__name__, "fail_mode": self.fail_mode})
            if self.fail_mode == "block":
                hdr, b = block_http_response(req.host, "Внутренняя ошибка шлюза.")
                writer.write(icap_head(200, "OK", [f"Encapsulated: res-hdr=0, res-body={len(hdr)}"]) + hdr + chunked(b))
            else:
                self._unchanged(writer, req, allow_204)
            return

        if res.action == BLOCK:
            hdr, b = block_http_response(res.service or req.host, res.reason)
            writer.write(icap_head(200, "OK", [f"Encapsulated: res-hdr=0, res-body={len(hdr)}"]) + hdr + chunked(b))
        elif res.action == MASK and res.body is not None:
            hdr = req.serialize_headers(len(res.body))
            writer.write(icap_head(200, "OK", [f"Encapsulated: req-hdr=0, req-body={len(hdr)}"]) + hdr + chunked(res.body))
        else:
            self._unchanged(writer, req, allow_204)

    @staticmethod
    def _unchanged(writer, req: HttpRequest, allow_204: bool) -> None:
        if allow_204:
            writer.write(icap_head(204, "No Content", ["Encapsulated: null-body=0"]))
            return
        hdr = req.serialize_headers(None)
        if req.body:
            writer.write(icap_head(200, "OK", [f"Encapsulated: req-hdr=0, req-body={len(hdr)}"]) + hdr + chunked(req.body))
        else:
            writer.write(icap_head(200, "OK", [f"Encapsulated: req-hdr=0, null-body={len(hdr)}"]) + hdr)


def build_from_env(base: Path) -> IcapServer:
    from ..journal.analysis_client import from_env as analysis_from_env
    from ..journal.journal import Journal
    from ..policy.engine import Engine
    analysis = analysis_from_env(base)
    engine = Engine.from_file(os.environ.get("SAFEGATE_POLICY", str(base / "config" / "policy.json")),
                              risk_client=analysis)
    journal = Journal(os.environ.get("SAFEGATE_JOURNAL", str(base / "logs" / "events.jsonl")), client=analysis)
    return IcapServer(HttpInspector(engine, journal, "icap"), os.environ.get("SAFEGATE_FAIL", "block"), journal)


async def serve(server: IcapServer, host: str, port: int) -> None:
    srv = await asyncio.start_server(server.handle, host, port, limit=256 * 1024)
    log.info("SafeGate ICAP слушает %s:%d", host, port)
    async with srv:
        await srv.serve_forever()
