"""Извлечение текста из файлов, которые сотрудник загружает в ИИ-сервис.

Поддерживаемые форматы:
  * текстовые: txt, csv, tsv, md, json, xml, yaml, ini, log, sql, py и др.;
  * офисные (Office Open XML): docx, xlsx, pptx — текст берётся из XML внутри архива;
  * pdf — если установлен пакет pypdf (pip install pypdf), иначе файл не разбирается.

Тело запроса может быть:
  * multipart/form-data (DeepSeek, большинство сайтов) — разбираются части с именем файла;
  * «сырым» файлом в теле PUT/POST (загрузка ChatGPT и Gemini в облачное хранилище).
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as email_policy
from pathlib import PurePosixPath
from typing import Optional
from urllib.parse import unquote, urlparse

TEXT_EXT = {".txt", ".csv", ".tsv", ".md", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
            ".log", ".sql", ".py", ".js", ".ts", ".java", ".cs", ".go", ".html", ".htm", ".env", ".properties"}
OOXML_EXT = {".docx", ".xlsx", ".pptx"}
MAX_FILE = 20 * 1024 * 1024
MAX_TEXT = 2_000_000                     # ограничение объёма проверяемого текста

TAG_RE = re.compile(rb"<[^>]+>")
PARA_RE = re.compile(rb"</w:p>|</a:p>|</si>|<w:br/>|<w:tab/>")


@dataclass
class UploadedFile:
    name: str
    content_type: str
    data: bytes


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "cp1251"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _xml_text(xml: bytes) -> str:
    xml = PARA_RE.sub(b"\n", xml)
    text = TAG_RE.sub(b"", xml)
    return (text.decode("utf-8", errors="replace")
            .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
            .replace("&amp;", "&"))


def _ooxml_text(data: bytes) -> Optional[str]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return None
    names = z.namelist()
    parts = [n for n in names if n == "word/document.xml" or n.startswith("word/header")
             or n.startswith("word/footer") or n == "xl/sharedStrings.xml"
             or (n.startswith("xl/worksheets/") and n.endswith(".xml"))
             or (n.startswith("ppt/slides/slide") and n.endswith(".xml"))]
    if not parts:
        return None
    out, total = [], 0
    for n in sorted(parts):
        info = z.getinfo(n)
        if info.file_size > 50 * 1024 * 1024:     # защита от «zip-бомбы»
            continue
        t = _xml_text(z.read(n))
        out.append(t)
        total += len(t)
        if total > MAX_TEXT:
            break
    return "\n".join(out)


def _pdf_text(data: bytes) -> Optional[str]:
    try:
        from pypdf import PdfReader
    except ImportError:
        return None
    try:
        reader = PdfReader(io.BytesIO(data))
        return "\n".join((p.extract_text() or "") for p in reader.pages[:200])
    except Exception:
        return None


def kind_of(name: str, content_type: str) -> str:
    ext = PurePosixPath(name.lower()).suffix
    ct = (content_type or "").split(";")[0].strip().lower()
    if ext in OOXML_EXT or "officedocument" in ct:
        return "ooxml"
    if ext == ".pdf" or ct == "application/pdf":
        return "pdf"
    if ext in TEXT_EXT or ct.startswith("text/") or ct in ("application/json", "application/xml", "application/csv"):
        return "text"
    return "other"


def extract_text(f: UploadedFile) -> Optional[str]:
    """Текст файла или None, если формат не поддерживается."""
    if len(f.data) > MAX_FILE:
        return None
    kind = kind_of(f.name, f.content_type)
    if kind == "text":
        return _decode(f.data[:MAX_TEXT])
    if kind == "ooxml":
        return _ooxml_text(f.data)
    if kind == "pdf":
        return _pdf_text(f.data)
    return _sniff_text(f.data)


def _sniff_text(data: bytes) -> Optional[str]:
    """Имя и тип файла неизвестны (загрузка Google/Azure): формат определяется по содержимому."""
    if data[:4] == b"PK\x03\x04":
        return _ooxml_text(data)
    if data[:5] == b"%PDF-":
        return _pdf_text(data)
    head = data[:4096]
    if b"\x00" in head:
        return None                              # двоичные данные: изображение, архив и т. п.
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return _decode(data[:MAX_TEXT]) if text and printable / len(text) > 0.95 else None


UPLOAD_HEADERS = ("x-goog-upload-command", "x-goog-upload-protocol", "x-ms-blob-type", "content-disposition")


def is_raw_upload(method: str, headers: Optional[dict]) -> bool:
    """«Сырое» тело — файл, только если это явная загрузка: PUT (облачное хранилище ChatGPT)
    или POST с заголовками загрузки (Google resumable upload, Azure Blob, Content-Disposition).
    Иначе это служебный запрос сайта (телеметрия, sendBeacon), а не файл сотрудника."""
    if method == "PUT":
        return True
    h = {k.lower() for k in (headers or {})}
    return method == "POST" and any(x in h for x in UPLOAD_HEADERS)


def files_in_request(method: str, url: str, content_type: str, body: bytes,
                     headers: Optional[dict] = None) -> list[UploadedFile]:
    """Файлы, которые передаются в теле запроса."""
    ct = (content_type or "").lower()
    if ct.startswith("multipart/form-data"):
        msg = BytesParser(policy=email_policy).parsebytes(
            b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\n\r\n" + body)
        out = []
        for part in msg.iter_parts():
            fname = part.get_filename()
            if fname:
                out.append(UploadedFile(fname, part.get_content_type(), part.get_payload(decode=True) or b""))
        return out
    if body and is_raw_upload(method, headers) and not ct.startswith(("application/json", "application/x-www-form-urlencoded")):
        name = unquote(PurePosixPath(urlparse(url).path).name) or "upload.bin"
        return [UploadedFile(name, content_type, body)]
    return []
