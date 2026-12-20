/*
 * SafeGate — общий модуль обработки страницы ИИ-сервиса.
 *
 * Перехватывает отправку запроса (Enter в поле ввода, нажатие кнопки
 * отправки, отправку формы) в фазе захвата, до обработчиков самой страницы,
 * передаёт текст фоновому сервису для проверки и по результату:
 *   * риска нет        -> отправляет запрос и регистрирует событие allow;
 *   * смысловая утечка -> показывает предупреждение; сотрудник изменяет
 *                         запрос (событие warn) или подтверждает отправку
 *                         (событие allow с пометкой о предупреждении);
 *   * сервер недоступен -> отправляет запрос без проверки (событие error),
 *                          чтобы отказ расширения не останавливал работу.
 *
 * Особенности каждого ИИ-сервиса (поле ввода, кнопка отправки) вынесены
 * в отдельные модули: chatgpt.js, gemini.js, deepseek.js.
 */
"use strict";

(() => {
  if (window.__safegate) return;
  const CAT_RU = { deal: "условия сделок", strategy: "планы развития", finance: "внутренние показатели",
                   hr: "кадровые сведения", tech: "внутренняя архитектура" };
  // Флаг действует только на время синхронной повторной отправки (click() и
  // dispatchEvent обрабатываются браузером синхронно), поэтому временного окна,
  // в которое мог бы «проскочить» следующий запрос без проверки, нет.
  let adapter = null, resending = false, busy = false;

  // Видимый элемент: сервисы держат в DOM скрытые копии поля ввода
  // (например, ChatGPT — несколько редакторов ProseMirror, видим только один).
  const visible = (el) => !!el && (el.offsetParent !== null || el.getClientRects().length > 0);

  /** Первый видимый элемент по списку селекторов (по убыванию приоритета). */
  const firstMatch = (sels, root = document) => {
    let fallback = null;
    for (const s of sels) {
      for (const el of root.querySelectorAll(s)) {
        if (visible(el)) return el;
        fallback ||= el;
      }
    }
    return fallback;
  };

  const EDITABLE = "[contenteditable='true'], textarea";

  function textOf(editor) {
    if (!editor) return "";
    return ("value" in editor && typeof editor.value === "string" ? editor.value : editor.innerText || "").trim();
  }

  function send(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => resolve(r || { ok: false, error: chrome.runtime.lastError?.message })); }
      catch (e) { resolve({ ok: false, error: String(e) }); }  // расширение перезагружено
    });
  }

  const log = (event) => send({ type: "log", event: { service: adapter.service, ...event } });

  /* ---------- интерфейс (Shadow DOM, чтобы стили сайта не влияли) ---------- */
  const host = document.createElement("div");
  host.id = "safegate-host";
  const shadow = host.attachShadow({ mode: "closed" });
  shadow.innerHTML = `
    <style>
      :host { color-scheme: light; }   /* тёмная тема сайта не должна менять цвета окна */
      .wrap { position: fixed; inset: 0; background: rgba(0,0,0,.45); display: none; align-items: center;
              justify-content: center; z-index: 2147483647; font: 15px/1.45 "Segoe UI", Roboto, Arial, sans-serif; }
      .wrap.show { display: flex; }
      .box { background: #fff; color: #1c2430; width: min(460px, 92vw); border-radius: 12px; padding: 22px 24px;
             box-shadow: 0 12px 40px rgba(0,0,0,.25); }
      .head { display: flex; gap: 10px; align-items: center; font-weight: 700; font-size: 17px; margin-bottom: 10px; }
      .shield { width: 26px; height: 26px; flex: none; }
      .muted { color: #66707e; font-size: 13px; }
      .bar { height: 8px; background: #eef2f7; border-radius: 4px; overflow: hidden; margin: 10px 0 4px; }
      .bar > div { height: 100%; background: #c62828; }
      .btns { display: flex; gap: 10px; justify-content: flex-end; margin-top: 18px; }
      button { font: inherit; border-radius: 8px; padding: 8px 14px; cursor: pointer; border: 1px solid #d0d6de;
               background: #fff; color: #1c2430; }
      button.primary { background: #2563eb; border-color: #2563eb; color: #fff; }
      .toast { position: fixed; right: 18px; bottom: 18px; background: #1c2430; color: #fff; padding: 9px 14px;
               border-radius: 8px; z-index: 2147483647; font: 13px "Segoe UI", Roboto, Arial, sans-serif;
               opacity: 0; transition: opacity .2s; pointer-events: none; max-width: 360px; }
      .toast.show { opacity: .95; }
    </style>
    <div class="wrap" role="dialog" aria-modal="true" aria-labelledby="sg-title">
      <div class="box">
        <div class="head">
          <svg class="shield" viewBox="0 0 24 24"><path fill="#2563eb" d="M12 1 3 5v6c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V5z"/>
            <path fill="#fff" d="M11 6h2v8h-2zm0 10h2v2h-2z"/></svg>
          <span id="sg-title">SafeGate: возможная утечка информации</span>
        </div>
        <div id="sg-text"></div>
        <div class="bar"><div id="sg-bar"></div></div>
        <div class="muted" id="sg-meta"></div>
        <p class="muted">Запрос будет передан во внешний ИИ-сервис. Удалите конфиденциальные сведения
          или подтвердите отправку; решение регистрируется в журнале аудита.</p>
        <div class="btns">
          <button id="sg-send">Отправить всё равно</button>
          <button id="sg-edit" class="primary">Изменить запрос</button>
        </div>
      </div>
    </div>
    <div class="toast" id="sg-toast"></div>`;
  (document.body || document.documentElement).appendChild(host);
  const $ = (id) => shadow.getElementById(id);

  function toast(msg) {
    const t = $("sg-toast");
    t.textContent = msg; t.classList.add("show");
    setTimeout(() => t.classList.remove("show"), 3000);
  }

  function warn(res) {
    return new Promise((resolve) => {
      $("sg-text").textContent =
        `Запрос может содержать конфиденциальную информацию: ${CAT_RU[res.category] || res.category}.`;
      $("sg-bar").style.width = Math.round(res.risk * 100) + "%";
      $("sg-meta").textContent = `Оценка риска ${res.risk.toFixed(2)} при пороге ${res.threshold}`;
      const wrap = shadow.querySelector(".wrap");
      wrap.classList.add("show");
      const done = (choice) => { wrap.classList.remove("show"); document.removeEventListener("keydown", esc, true); resolve(choice); };
      const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); done("edit"); } };
      document.addEventListener("keydown", esc, true);
      $("sg-edit").onclick = () => done("edit");
      $("sg-send").onclick = () => done("send");
      $("sg-edit").focus();
    });
  }

  /* ---------- повторная отправка после проверки ---------- */
  function resend() {
    resending = true;
    try {
      const btn = adapter.findSendButton();
      if (btn && !btn.disabled && btn.getAttribute("aria-disabled") !== "true") { btn.click(); return; }
      const ed = adapter.findEditor();
      if (ed) {
        ed.focus();
        ed.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true }));
      }
    } finally {
      resending = false;
    }
  }

  async function intercept(e) {
    if (resending) return;                            // наша же повторная отправка
    // текст берётся из поля, в котором набран запрос: при Enter — из поля под курсором
    const own = e.type === "keydown" ? e.target.closest?.(EDITABLE) : null;
    const text = textOf(own && visible(own) ? own : adapter.findEditor());
    if (!text) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (busy) return;
    busy = true;
    let res;
    try { res = await send({ type: "check", text }); } finally { busy = false; }

    if (!res || !res.ok) {
      log({ action: "error", reason: "проверка недоступна: " + (res?.error || "нет ответа") });
      toast("SafeGate недоступен: запрос отправлен без проверки");
      return resend();
    }
    if (!res.leak) {
      log({ action: "allow", reason: "смысловая утечка не выявлена", risk: res.risk });
      return resend();
    }
    const choice = await warn(res);
    const cat = CAT_RU[res.category] || res.category;
    if (choice === "send") {
      log({ action: "allow", categories: ["SEMANTIC"], risk: res.risk,
            reason: `отправлено сотрудником после предупреждения (${cat})` });
      resend();
    } else {
      log({ action: "warn", categories: ["SEMANTIC"], risk: res.risk,
            reason: `предупреждение; сотрудник изменяет запрос (${cat})` });
      adapter.findEditor()?.focus();
    }
  }

  /* ---------- обработчики в фазе захвата ---------- */
  function inEditor(target) {
    const ed = adapter.findEditor();
    if (ed && (ed === target || ed.contains(target))) return true;
    // любое видимое поле ввода внутри формы, где находится кнопка отправки
    const own = target?.closest?.(EDITABLE);
    const form = adapter.findSendButton()?.closest("form");
    return !!own && visible(own) && !!form && form.contains(own);
  }
  function isSend(target) {
    if (adapter.isSendButton) return adapter.isSendButton(target);
    const b = target.closest?.("button, [role='button']");
    return !!b && b === adapter.findSendButton();
  }

  window.__safegate = {
    register(a) {
      adapter = a;
      document.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey && !e.altKey && !e.isComposing && inEditor(e.target)) intercept(e);
      }, true);
      document.addEventListener("click", (e) => { if (isSend(e.target)) intercept(e); }, true);
      document.addEventListener("submit", (e) => { if (inEditor(document.activeElement)) intercept(e); }, true);
      console.info("SafeGate: проверка запросов включена для", a.service);
    },
    firstMatch,
  };
})();
