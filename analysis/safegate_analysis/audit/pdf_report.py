"""Отчёт аудита в формате PDF (ReportLab).

Содержание: период и время формирования, результат проверки целостности
хэш-цепочки, сводка по действиям, ИИ-сервисам, категориям сведений и
пользователям, выявленные новые ИИ-сервисы, аномальная активность (UEBA),
последние блокировки. Исходные конфиденциальные значения в журнале не
хранятся и в отчёт не попадают.

Для кириллицы нужен шрифт DejaVu Sans (пакет fonts-dejavu-core в Debian).
"""

from __future__ import annotations

import io
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/local/share/fonts"]
ACTION_RU = {"block": "заблокировано", "mask": "замаскировано", "allow": "пропущено", "warn": "предупреждение",
             "detect": "обнаружено", "error": "ошибка проверки", "config": "изменение политики", "login": "вход в панель"}


def _local(t: str) -> str:
    """Время события в часовом поясе сервера (на Pi — Asia/Bishkek)."""
    try:
        return datetime.fromisoformat(t).astimezone().strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return t[:16].replace("T", " ")


def _register_fonts() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    if "SG" in pdfmetrics.getRegisteredFontNames():
        return "SG", "SG-Bold"
    for d in FONT_DIRS:
        reg, bold = Path(d) / "DejaVuSans.ttf", Path(d) / "DejaVuSans-Bold.ttf"
        if reg.exists():
            pdfmetrics.registerFont(TTFont("SG", str(reg)))
            pdfmetrics.registerFont(TTFont("SG-Bold", str(bold if bold.exists() else reg)))
            return "SG", "SG-Bold"
    raise RuntimeError("не найден шрифт DejaVu Sans: установите пакет fonts-dejavu-core")


def build_pdf(rows: list[dict], verify: dict, anomalies: list[dict] | None = None,
              since: datetime | None = None, until: datetime | None = None) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    reg, bold = _register_fonts()
    h1 = ParagraphStyle("h1", fontName=bold, fontSize=15, leading=19, spaceAfter=6)
    h2 = ParagraphStyle("h2", fontName=bold, fontSize=11.5, leading=15, spaceBefore=10, spaceAfter=4)
    p = ParagraphStyle("p", fontName=reg, fontSize=9.5, leading=13)
    cell = ParagraphStyle("c", fontName=reg, fontSize=8.5, leading=10.5)

    def table(data, widths):
        data = [[Paragraph(str(v), cell) for v in r] for r in data]
        t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, 0), bold), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8ecf2")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa4b2")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        return t

    def counts(title, counter, n=10, name="Значение"):
        items = counter.most_common(n)
        return [Paragraph(title, h2), table([[name, "Событий"]] + [[k, v] for k, v in items], [11, 3])] if items \
            else [Paragraph(title, h2), Paragraph("Нет данных", p)]

    ev = [r for r in rows if r["point"] != "panel"]
    period = f"{since:%d.%m.%Y %H:%M} – {until:%d.%m.%Y %H:%M}" if since and until else \
             (f"с {since:%d.%m.%Y %H:%M}" if since else (f"по {until:%d.%m.%Y %H:%M}" if until else "весь журнал"))
    now = datetime.now(timezone.utc).astimezone()
    story = [
        Paragraph("SafeGate: отчёт аудита использования ИИ-сервисов", h1),
        Paragraph(f"Период: {period}. Сформирован: {now:%d.%m.%Y %H:%M}. Событий: {len(ev)}.", p),
        Paragraph("Целостность журнала: " + ("цепочка целостна, проверено записей " + str(verify.get("checked"))
                  if verify.get("ok") else f"НАРУШЕНА, запись № {verify.get('broken_id')}: {verify.get('message')}"), p),
    ]
    acts = Counter(r["action"] for r in ev)
    story += [Paragraph("Сводка по действиям", h2),
              table([["Действие", "Событий"]] + [[ACTION_RU.get(k, k), v] for k, v in acts.most_common()], [11, 3])]
    story += counts("ИИ-сервисы", Counter(r["service"] for r in ev), name="Сервис")
    story += counts("Категории сведений", Counter(c for r in ev for c in r["categories"] if c != "NEW_AI_SERVICE"),
                    name="Категория")
    story += counts("Пользователи (рабочие станции)", Counter(r["user"] for r in ev), name="Пользователь")

    new = [r for r in ev if "NEW_AI_SERVICE" in r["categories"]]
    story.append(Paragraph("Новые ИИ-сервисы вне списка контроля", h2))
    story.append(table([["Время", "Пользователь", "Сервис", "Основание"]] +
                       [[_local(r["time"]), r["user"], r["service"], r["reason"]] for r in new[-20:]],
                       [2.8, 2.8, 3.4, 8.0]) if new else Paragraph("Не выявлены", p))
    if anomalies is not None:
        story.append(Paragraph("Аномальная активность пользователей (UEBA)", h2))
        story.append(table([["Пользователь", "Дата", "Оценка", "Запросов", "Блокировок", "Новых сервисов"]] +
                           [[a["user"], a["day"], f"{a['score']:.2f}", int(a["n_requests"]), int(a["n_blocks"]), int(a["n_new_services"])]
                            for a in anomalies[:20]], [3.2, 2.6, 2, 2.4, 2.6, 3.2])
                     if anomalies else Paragraph("Не выявлена", p))
    blocks = [r for r in ev if r["action"] == "block"][-25:]
    story.append(Paragraph("Последние блокировки", h2))
    story.append(table([["Время", "Точка", "Пользователь", "Сервис", "Категории", "Причина"]] +
                       [[_local(r["time"]), r["point"], r["user"], r["service"],
                         ", ".join(r["categories"]), r["reason"]] for r in blocks],
                       [2.7, 1.9, 2.7, 3.5, 2.2, 4.0]) if blocks else Paragraph("Блокировок нет", p))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=1.5 * cm, topMargin=1.5 * cm,
                            bottomMargin=1.5 * cm, title="SafeGate: отчёт аудита", author="SafeGate")

    def footer(canvas, d):
        canvas.setFont(reg, 8)
        canvas.drawRightString(A4[0] - 1.5 * cm, 1 * cm, f"SafeGate · стр. {d.page}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
