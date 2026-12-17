/* SafeGate — страница настроек расширения. */
"use strict";
const $ = (id) => document.getElementById(id);
const status = (text, ok) => { $("status").textContent = text; $("status").className = ok ? "ok" : "bad"; };

async function load() {
  const cfg = await chrome.runtime.sendMessage({ type: "config" });
  $("server").value = cfg.server || "";
  $("key").value = cfg.key || "";
  $("user").value = cfg.user || "";
  if (cfg.managed) {
    $("managed").hidden = false;
    ["server", "key", "user", "save"].forEach((id) => $(id).disabled = true);
  }
}

$("save").onclick = async () => {
  const server = $("server").value.trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[^/]+$/.test(server)) return status("Адрес должен иметь вид http://адрес:порт", false);
  await chrome.storage.local.set({ server, key: $("key").value.trim(), user: $("user").value.trim() });
  status("Сохранено", true);
};

$("test").onclick = async () => {
  status("Проверка…", true);
  const r = await chrome.runtime.sendMessage({ type: "health" });
  if (r.ok) status(`Связь есть. Модель классификации: ${r.model ? "загружена" : "не загружена"}`, r.model);
  else status("Нет связи: " + r.error, false);
};

load();
