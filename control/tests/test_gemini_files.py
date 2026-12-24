import asyncio
import io
import json
import zipfile
from urllib.parse import parse_qs, urlencode

import pytest

from safegate_control.parsers.files import UploadedFile, extract_text, files_in_request
from safegate_control.parsers.parsers import parse


def gemini_body(prompt: str) -> bytes:
    inner = [[prompt, 0, None, None, None, None, 0], ["ru"], ["c_1", "r_1", "rc_1"]]
    outer = [None, json.dumps(inner, ensure_ascii=False)]
    return urlencode({"f.req": json.dumps(outer, ensure_ascii=False), "at": "TOKEN123"}).encode()


GEMINI_PATH = "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x&_reqid=1&rt=c"


def test_gemini_parse_and_rebuild():
    p = parse("Gemini", GEMINI_PATH, gemini_body("Мой ПИН 21505199012345"))
    assert p.texts == ["Мой ПИН 21505199012345"]
    new = p.rebuild(["Мой ПИН [ИНН_1]"])
    q = parse_qs(new.decode())
    assert q["at"] == ["TOKEN123"]
    inner = json.loads(json.loads(q["f.req"][0])[1])
    assert inner[0][0] == "Мой ПИН [ИНН_1]" and inner[2] == ["c_1", "r_1", "rc_1"]
    assert parse("Gemini", "/_/BardChatUi/data/batchexecute", gemini_body("x")) is None


def docx_bytes(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml",
                   f'<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
    return buf.getvalue()


def xlsx_bytes(cells: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", "<sst>" + "".join(f"<si><t>{c}</t></si>" for c in cells) + "</sst>")
        z.writestr("xl/worksheets/sheet1.xml", "<worksheet/>")
    return buf.getvalue()


def test_extract_text_formats():
    assert "0555123456" in extract_text(UploadedFile("a.txt", "text/plain", "тел 0555123456".encode()))
    assert "0555123456" in extract_text(UploadedFile("a.csv", "", "тел;0555123456".encode("cp1251")))
    assert "Сапфир" in extract_text(UploadedFile("d.docx", "", docx_bytes("Проект Сапфир")))
    assert "4111111111111111" in extract_text(UploadedFile("t.xlsx", "", xlsx_bytes(["Карта", "4111111111111111"])))
    assert extract_text(UploadedFile("p.png", "image/png", b"\x89PNG....")) is None


def multipart(fname: str, ctype: str, data: bytes, boundary="----sg") -> tuple[str, bytes]:
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{fname}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return f"multipart/form-data; boundary={boundary}", body


def test_files_in_request():
    ct, body = multipart("отчёт.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                         docx_bytes("x"))
    files = files_in_request("POST", "https://chat.deepseek.com/api/v0/file/upload_file", ct, body)
    assert len(files) == 1 and files[0].name == "отчёт.docx" and files[0].data.startswith(b"PK")
    raw = files_in_request("PUT", "https://files.oaiusercontent.com/file-abc/data.csv?sig=1", "text/csv", b"a,b")
    assert raw[0].name == "data.csv"
    assert files_in_request("POST", "https://x/api", "application/json", b"{}") == []


# ---------- через прокси ----------

mitm = pytest.importorskip("mitmproxy")
from mitmproxy.test import tflow, tutils  # noqa: E402

from safegate_control.proxy.addon import SafeGateAddon  # noqa: E402


@pytest.fixture
def addon(tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEGATE_JOURNAL", str(tmp_path / "events.jsonl"))
    monkeypatch.delenv("SAFEGATE_ANALYSIS_URL", raising=False)
    return SafeGateAddon()


def flow(host, path, body, method=b"POST", ctype="application/json"):
    req = tutils.treq(host=host, port=443, scheme=b"https", method=method, path=path.encode(), content=body)
    req.headers["content-type"] = ctype
    return tflow.tflow(req=req)


def test_gemini_masked_in_flight(addon):
    f = flow("gemini.google.com", GEMINI_PATH, gemini_body("Позвони Айбеку: 0555123456"),
             ctype="application/x-www-form-urlencoded;charset=UTF-8")
    asyncio.run(addon.request(f))
    assert f.response is None
    inner = json.loads(json.loads(parse_qs(f.request.content.decode())["f.req"][0])[1])
    assert inner[0][0] == "Позвони Айбеку: [ТЕЛЕФОН_1]"


def test_upload_docx_with_secret_blocked(addon):
    ct, body = multipart("contract.docx", "application/octet-stream", docx_bytes("ПИН директора 21505199012345"))
    f = flow("chat.deepseek.com", "/api/v0/file/upload_file", body, ctype=ct)
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403
    log = addon.journal.path.read_text(encoding="utf-8")
    assert "21505199012345" not in log and "contract" not in log and ".docx" in log


def test_upload_clean_file_passes(addon):
    f = flow("files.oaiusercontent.com", "/file-1/notes.txt", "Список покупок: хлеб, молоко".encode(),
             method=b"PUT", ctype="text/plain")
    asyncio.run(addon.request(f))
    assert f.response is None


def test_upload_image_not_inspected(addon):
    f = flow("files.oaiusercontent.com", "/file-1/photo.png", b"\x89PNG\r\n" + b"0555123456",
             method=b"PUT", ctype="image/png")
    asyncio.run(addon.request(f))
    assert f.response is None


def pdf_bytes(text: str) -> bytes:
    content = b"BT /F1 12 Tf 72 720 Td (" + text.encode("latin-1") + b") Tj ET"
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> >> >>",
            b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
    return out + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)


def test_pdf_text():
    pytest.importorskip("pypdf")
    assert "21505199012345" in extract_text(UploadedFile("scan.pdf", "application/pdf", pdf_bytes("PIN 21505199012345")))


# ---------- Gemini с декабря 2026: GraphQL на geminiweb-pa.clients6.google.com ----------

def gemini_graphql_body(text: str) -> bytes:
    """Структура как у перехваченного запроса браузера (24.12.2026)."""
    variables = {"input": {"request": {"interfaceLocale": {"languageCode": "ru"},
                                       "query": {"text": text}, "conversationId": "c_1"}}}
    data = {"start": {"subscriptionId": "1", "persistedQueryId": "2/abc=",
                      "operationName": "graphqlSubscriptionChatTransportSubscription",
                      "variablesJson": json.dumps(variables, ensure_ascii=False, separators=(",", ":"))}}
    return urlencode({"count": "1", "ofs": "1",
                      "req0___data__": json.dumps(data, ensure_ascii=False, separators=(",", ":"))}).encode()


GQL_PATH = "/v1/executeGraphqlStream?VER=8&%24httpHeaders=Authorization%3AX"


def test_gemini_graphql_parse_and_rebuild():
    p = parse("Gemini", GQL_PATH, gemini_graphql_body("проверка 0556900909"))
    assert p.texts == ["проверка 0556900909"]
    q = parse_qs(p.rebuild(["проверка [ТЕЛЕФОН_1]"]).decode())
    assert q["count"] == ["1"] and q["ofs"] == ["1"]
    data = json.loads(q["req0___data__"][0])
    assert data["start"]["operationName"] == "graphqlSubscriptionChatTransportSubscription"
    v = json.loads(data["start"]["variablesJson"])
    assert v["input"]["request"]["query"]["text"] == "проверка [ТЕЛЕФОН_1]"
    assert v["input"]["request"]["interfaceLocale"] == {"languageCode": "ru"}
    # служебное сообщение канала (отключение) не принимается за запрос
    disc = urlencode({"count": "1", "ofs": "2", "req0___data__": json.dumps(
        {"sessionRequest": {"disconnect": {"reason": "USER_INITIATED_DISCONNECT"}}})}).encode()
    assert parse("Gemini", GQL_PATH, disc) is None


def test_gemini_graphql_masked_in_flight(addon):
    f = flow("geminiweb-pa.clients6.google.com", GQL_PATH, gemini_graphql_body("Позвони Айбеку: 0555123456"),
             ctype="application/x-www-form-urlencoded")
    asyncio.run(addon.request(f))
    assert f.response is None
    data = json.loads(parse_qs(f.request.content.decode())["req0___data__"][0])
    text = json.loads(data["start"]["variablesJson"])["input"]["request"]["query"]["text"]
    assert text == "Позвони Айбеку: [ТЕЛЕФОН_1]"


def test_telemetry_post_is_not_a_file(addon):
    """Ложное срабатывание 24.12.2026: телеметрия ChatGPT (POST text/plain) с длинным числом,
    случайно проходящим проверку Луна, была заблокирована как «файл»."""
    beacon = json.dumps({"events": [{"ts": 4111111111111111, "name": "page_view"}]}).encode()
    f = flow("chatgpt.com", "/ces/v1/t", beacon, ctype="text/plain;charset=UTF-8")
    asyncio.run(addon.request(f))
    assert f.response is None


def test_google_resumable_upload_is_a_file(addon):
    f = flow("content-push.googleapis.com", "/upload/", docx_bytes("ПИН 21505199012345"),
             ctype="application/octet-stream")
    f.request.headers["x-goog-upload-command"] = "upload, finalize"
    asyncio.run(addon.request(f))
    assert f.response is not None and f.response.status_code == 403
