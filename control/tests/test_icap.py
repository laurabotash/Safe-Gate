"""ICAP-интерфейс: протокол RFC 3507 на уровне байтов и (если установлен) живая проверка через Squid."""

import asyncio
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from safegate_control.icap.server import IcapServer, serve
from safegate_control.inspect import HttpInspector
from safegate_control.journal.journal import Journal
from safegate_control.policy.engine import Engine

POLICY = Path(__file__).resolve().parents[1] / "config" / "policy.json"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def icap(tmp_path):
    journal = Journal(tmp_path / "events.jsonl")
    server = IcapServer(HttpInspector(Engine.from_file(POLICY), journal, "icap"), journal=journal)
    port = free_port()
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    task = asyncio.run_coroutine_threadsafe(serve(server, "127.0.0.1", port), loop)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port, journal
    task.cancel()
    time.sleep(0.1)
    loop.call_soon_threadsafe(loop.stop)


def reqmod(port: int, http_head: bytes, body: bytes | None, allow204=True, client_ip="192.168.50.4") -> bytes:
    enc = f"req-hdr=0, req-body={len(http_head)}" if body is not None else f"req-hdr=0, null-body={len(http_head)}"
    head = (f"REQMOD icap://127.0.0.1:{port}/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n"
            + ("Allow: 204\r\n" if allow204 else "") + f"X-Client-IP: {client_ip}\r\n"
            f"Encapsulated: {enc}\r\n\r\n").encode()
    msg = head + http_head
    if body is not None:
        msg += f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(msg)
    data = b""
    s.settimeout(1.0)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            if data.startswith(b"ICAP/1.0 204") and b"\r\n\r\n" in data:
                break
            if data.endswith(b"0\r\n\r\n") or (b"null-body" in data.split(b"\r\n\r\n")[0] and data.count(b"\r\n\r\n") >= 2):
                break
    except socket.timeout:
        pass
    s.close()
    return data


def chat_req(text: str) -> tuple[bytes, bytes]:
    body = json.dumps({"messages": [{"content": {"content_type": "text", "parts": [text]}}]},
                      ensure_ascii=False).encode()
    head = (f"POST /backend-api/conversation HTTP/1.1\r\nHost: chatgpt.com\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode()
    return head, body


def test_options(icap):
    port, _ = icap
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(f"OPTIONS icap://127.0.0.1:{port}/reqmod ICAP/1.0\r\nHost: x\r\nEncapsulated: null-body=0\r\n\r\n".encode())
    data = s.recv(4096).decode()
    assert data.startswith("ICAP/1.0 200") and "Methods: REQMOD" in data and "Allow: 204" in data


def test_clean_request_204(icap):
    port, _ = icap
    assert reqmod(port, *chat_req("Напиши стих про горы")).startswith(b"ICAP/1.0 204")


def test_mask(icap):
    port, journal = icap
    data = reqmod(port, *chat_req("Позвони Айбеку: +996 700 123 456"))
    assert data.startswith(b"ICAP/1.0 200")
    icap_head, rest = data.split(b"\r\n\r\n", 1)
    assert b"req-hdr=0, req-body=" in icap_head
    http_head, chunked = rest.split(b"\r\n\r\n", 1)
    body = chunked.split(b"\r\n", 1)[1].rsplit(b"\r\n0\r\n\r\n", 1)[0]
    assert json.loads(body)["messages"][0]["content"]["parts"][0] == "Позвони Айбеку: [ТЕЛЕФОН_1]"
    assert f"Content-Length: {len(body)}".encode() in http_head
    ev = json.loads(journal.path.read_text(encoding="utf-8").splitlines()[-1])
    assert ev["point"] == "icap" and ev["user"] == "192.168.50.4" and ev["action"] == "mask"


def test_block(icap):
    port, _ = icap
    data = reqmod(port, *chat_req("пароль: Qwerty123!"))
    assert b"res-hdr=0" in data and b"HTTP/1.1 403 Forbidden" in data and "SafeGate".encode() in data


def test_not_ai_service_untouched(icap):
    port, _ = icap
    head = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert reqmod(port, head, None).startswith(b"ICAP/1.0 204")


def test_without_allow_204_echoes_request(icap):
    port, _ = icap
    head, body = chat_req("Напиши стих про горы")
    data = reqmod(port, head, body, allow204=False)
    assert data.startswith(b"ICAP/1.0 200") and "стих".encode() in data


# ---------- живая проверка: Squid -> ICAP SafeGate -> сервер «ИИ-сервиса» ----------

SQUID = shutil.which("squid") or ("/usr/sbin/squid" if os.path.exists("/usr/sbin/squid") else None)


class Echo(BaseHTTPRequestHandler):
    received: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Echo.received.append(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


@pytest.mark.skipif(SQUID is None, reason="squid не установлен")
def test_live_squid(icap, tmp_path):
    port, journal = icap
    if os.geteuid() == 0:                            # Squid не работает от root: каталог для пользователя proxy
        tmp_path = Path(f"/tmp/sg-squid-{os.getpid()}")
        tmp_path.mkdir(exist_ok=True)
        os.chmod(tmp_path, 0o777)
    Echo.received = []
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 chatgpt.com\n")
    sq_port = free_port()
    conf = tmp_path / "squid.conf"
    conf.write_text(f"""http_port 127.0.0.1:{sq_port}
http_access allow all
cache deny all
hosts_file {hosts}
dns_nameservers 127.0.0.1
pid_filename {tmp_path}/squid.pid
access_log none
cache_log {tmp_path}/cache.log
coredump_dir {tmp_path}
{"cache_effective_user proxy" if os.geteuid() == 0 else ""}
icap_enable on
icap_service safegate reqmod_precache bypass=0 icap://127.0.0.1:{port}/reqmod
adaptation_access safegate allow all
adaptation_send_client_ip on
shutdown_lifetime 1 seconds
""")
    proc = subprocess.Popen([SQUID, "-N", "-n", f"sgtest{os.getpid()}", "-f", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{sq_port}"}))
        url = f"http://chatgpt.com:{upstream.server_port}/backend-api/conversation"

        def post(text):
            body = json.dumps({"messages": [{"content": {"content_type": "text", "parts": [text]}}]},
                              ensure_ascii=False).encode()
            r = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
            try:
                return opener.open(r, timeout=5).status
            except urllib.error.HTTPError as e:
                return e.code

        for _ in range(40):                          # ждём запуска Squid
            try:
                socket.create_connection(("127.0.0.1", sq_port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.25)
        time.sleep(1.0)
        assert post("Позвони Айбеку: 0555123456") == 200
        assert json.loads(Echo.received[-1])["messages"][0]["content"]["parts"][0] == "Позвони Айбеку: [ТЕЛЕФОН_1]"
        n = len(Echo.received)
        assert post("пароль: Qwerty123!") == 403
        assert len(Echo.received) == n                # заблокированный запрос не дошёл до ИИ-сервиса
        assert post("Напиши стих") == 200
        assert json.loads(Echo.received[-1])["messages"][0]["content"]["parts"][0] == "Напиши стих"
        actions = [json.loads(l)["action"] for l in journal.path.read_text(encoding="utf-8").splitlines()]
        assert actions == ["mask", "block"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        upstream.shutdown()
