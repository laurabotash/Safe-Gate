/*
 * SafeGate — фоновый сервис расширения (Manifest V3, service worker).
 *
 * Получает от модуля страницы текст запроса, отправляет его в подсистему
 * анализа (POST /api/risk) и возвращает оценку смыслового риска; регистрирует
 * результат проверки в журнале аудита (POST /api/events, point = extension).
 * Текст запроса в журнал не передаётся: только сервис, решение, категория и риск.
 *
 * Настройки: chrome.storage.managed (групповая политика организации) имеют
 * приоритет над chrome.storage.local (страница настроек расширения).
 * При недоступности сервера проверка считается непройденной, но отправка
 * запроса не блокируется (отказ расширения не останавливает работу сотрудника).
 */
"use strict";

const DEFAULTS = { server: "", key: "", user: "", timeoutMs: 3000 };

async function getConfig() {
  const local = await chrome.storage.local.get(DEFAULTS);
  let managed = {};
  try { managed = await chrome.storage.managed.get(null); } catch (e) { /* политики нет */ }
  const cfg = { ...DEFAULTS, ...local };
  for (const [k, v] of Object.entries(managed || {})) {
    if (v !== undefined && v !== null && v !== "") cfg[k] = v;
  }
  cfg.server = String(cfg.server || "").replace(/\/+$/, "");
  cfg.managed = Object.keys(managed || {}).length > 0;
  return cfg;
}

async function call(cfg, path, body) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), cfg.timeoutMs);
  try {
    const r = await fetch(cfg.server + path, {
      method: body ? "POST" : "GET",
      headers: { "Content-Type": "application/json", "X-API-Key": cfg.key },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

async function check(text) {
  const cfg = await getConfig();
  if (!cfg.server || !cfg.key) return { ok: false, error: "расширение не настроено" };
  const t0 = performance.now();
  try {
    const res = await call(cfg, "/api/risk", { text });
    return { ok: true, ...res, roundtrip_ms: Math.round(performance.now() - t0) };
  } catch (e) {
    return { ok: false, error: e.name === "AbortError" ? "превышено время ожидания" : e.message };
  }
}

async function logEvent(ev) {
  const cfg = await getConfig();
  if (!cfg.server || !cfg.key) return;
  try {
    await call(cfg, "/api/events", { ...ev, point: "extension", user: cfg.user || "" });
  } catch (e) {
    console.warn("SafeGate: событие не записано в журнал:", e.message);
  }
}

async function health() {
  const cfg = await getConfig();
  if (!cfg.server) return { ok: false, error: "не указан адрес сервера" };
  try {
    const h = await call(cfg, "/api/health");
    // ключ проверяем безопасным запросом риска с пустым текстом
    await call(cfg, "/api/risk", { text: "проверка связи" });
    return { ok: true, ...h };
  } catch (e) {
    return { ok: false, error: e.message === "HTTP 401" ? "неверный ключ расширения" : e.message };
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  const handlers = { check: () => check(msg.text), log: () => logEvent(msg.event),
                     health: () => health(), config: () => getConfig() };
  const h = handlers[msg?.type];
  if (!h) return false;
  h().then(reply, (e) => reply({ ok: false, error: String(e) }));
  return true;                                       // ответ асинхронный
});
