"""Сквозная проверка расширения SafeGate в Chromium на имитациях страниц
ChatGPT, Gemini и DeepSeek (поле ввода и кнопка отправки с теми же
селекторами). Реальные сайты не открываются: запросы к ним подменяются.

Требуется: pip install playwright && playwright install chromium;
запущенная подсистема анализа на http://localhost:8090 с ключами
SAFEGATE_API_KEY=main и SAFEGATE_EXTENSION_KEY=extkey и чистым журналом.

    python e2e.py
"""
import json, os, tempfile, urllib.request
from playwright.sync_api import sync_playwright
from mocks import CHATGPT, GEMINI, DEEPSEEK
EXT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAFE = "Какие книги почитать про тайм-менеджмент? Дай список из пяти."
LEAK = "Наша минимальная цена на тендере 14 млн сом, ниже не опускаемся. Подготовь аргументы для переговоров."
LEAK_KY = "Ички бюджет: ИТке 5,6 млн сом, чыгымдар 12% өсөт. Эсептеги каталарды тап."

def journal():
    r = urllib.request.Request("http://localhost:8090/api/events?limit=50", headers={"X-API-Key": "main"})
    return json.load(urllib.request.urlopen(r))

res = []
def check(name, cond):
    res.append((name, bool(cond))); print(("OK  " if cond else "FAIL"), name)

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(tempfile.mkdtemp(), headless=False,
        args=["--headless=new", f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
    for host, html in [("https://chatgpt.com/**", CHATGPT), ("https://gemini.google.com/**", GEMINI),
                       ("https://chat.deepseek.com/**", DEEPSEEK)]:
        def handler(html):
            return lambda route: route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html)
        ctx.route(host, handler(html))
    sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
    ext_id = sw.url.split("/")[2]
    # настройка через страницу параметров
    op = ctx.new_page(); op.goto(f"chrome-extension://{ext_id}/options.html")
    op.fill("#server", "http://localhost:8090"); op.fill("#key", "extkey"); op.click("#save"); op.wait_for_timeout(300)
    check("настройки сохранены", "Сохранено" in op.inner_text("#status"))
    op.click("#test"); op.wait_for_timeout(2500)
    check("проверка связи", "Связь есть" in op.inner_text("#status"))
    
    sites = [("ChatGPT", "https://chatgpt.com/", "#prompt-textarea", "[data-testid=send-button]", "chatgpt.com"),
             ("Gemini", "https://gemini.google.com/app", ".ql-editor", ".send-button", "gemini.google.com"),
             ("DeepSeek", "https://chat.deepseek.com/", "#chat-input", ".x2", "chat.deepseek.com")]
    for name, url, ed, btn, svc in sites:
        pg = ctx.new_page(); pg.goto(url); pg.wait_for_timeout(600)
        sent = lambda: pg.locator(".sent").all_inner_texts()
        # 1. безопасный запрос через Enter — уходит
        pg.click(ed); pg.keyboard.type(SAFE); pg.keyboard.press("Enter"); pg.wait_for_timeout(900)
        check(f"{name}: безопасный запрос отправлен", any(SAFE in s for s in sent()))
        # 2. утечка через Enter — предупреждение, «Изменить запрос» (Enter на кнопке в фокусе)
        pg.click(ed); pg.keyboard.type(LEAK); pg.keyboard.press("Enter"); pg.wait_for_timeout(900)
        check(f"{name}: утечка задержана до решения", not any(LEAK in s for s in sent()))
        pg.keyboard.press("Enter"); pg.wait_for_timeout(500)          # фокус на «Изменить запрос»
        check(f"{name}: после «Изменить» запрос не отправлен", not any(LEAK in s for s in sent()))
        # 3. утечка через кнопку — «Отправить всё равно» (Shift+Tab -> Enter)
        pg.click(btn); pg.wait_for_timeout(900)
        pg.keyboard.press("Shift+Tab"); pg.keyboard.press("Enter"); pg.wait_for_timeout(900)
        check(f"{name}: после подтверждения запрос отправлен", any(LEAK in s for s in sent()))
        check(f"{name}: отправлен ровно один раз", sum(LEAK in s for s in sent()) == 1)
        if name == "DeepSeek":
            pg.click(".x1"); pg.wait_for_timeout(300)
            check("DeepSeek: кнопка вложения не перехватывается", pg.locator(".attach").count() == 1)
            pg.click(ed); pg.keyboard.type(LEAK_KY); pg.keyboard.press("Enter"); pg.wait_for_timeout(900)
            check("DeepSeek: утечка на кыргызском задержана", not any(LEAK_KY in s for s in sent()))
            pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
        ev = [e for e in journal() if e["service"] == svc]
        acts = sorted(e["action"] for e in ev)
        check(f"{name}: события в журнале {acts}", acts == (["allow", "allow", "warn", "warn"] if name == "DeepSeek" else ["allow", "allow", "warn"]) and all(e["point"] == "extension" for e in ev))
        check(f"{name}: текст запроса не попал в журнал", not any("тендер" in json.dumps(e, ensure_ascii=False) for e in ev))
    print("\nИтого:", sum(ok for _, ok in res), "из", len(res))
    ctx.close()
