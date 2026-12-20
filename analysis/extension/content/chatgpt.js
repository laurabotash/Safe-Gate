/*
 * SafeGate — модуль страницы ChatGPT (chatgpt.com).
 * Поле ввода — редактор ProseMirror. В вёрстке на декабрь 2026 г. у него нет
 * идентификатора, а в DOM находятся несколько экземпляров, из которых видим
 * один; выбирается видимый (см. firstMatch в common.js). Кнопка отправки —
 * button[data-testid="send-button"] или кнопка с aria-label «Отправить»/«Send».
 * Селекторы перечислены по убыванию приоритета: при изменении интерфейса
 * сервиса достаточно обновить список.
 */
"use strict";
(() => {
  const { firstMatch, register } = window.__safegate;
  register({
    service: location.hostname === "chat.openai.com" ? "chat.openai.com" : "chatgpt.com",
    findEditor: () => firstMatch([
      "#prompt-textarea",
      "form div.ProseMirror[contenteditable='true']",
      "div.ProseMirror[contenteditable='true']",
      "form textarea",
    ]),
    findSendButton: () => firstMatch([
      "button[data-testid='send-button']",
      "#composer-submit-button",
      "form button[aria-label='Отправить']",
      "form button[aria-label='Send prompt']",
      "form button[aria-label^='Send' i]",
      "form button[aria-label^='Отправ' i]",
    ]),
  });
})();
