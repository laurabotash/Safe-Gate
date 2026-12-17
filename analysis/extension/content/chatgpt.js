/*
 * SafeGate — модуль страницы ChatGPT (chatgpt.com).
 * Поле ввода — редактор ProseMirror (#prompt-textarea), кнопка отправки —
 * button[data-testid="send-button"]. Селекторы перечислены по убыванию
 * приоритета: при изменении интерфейса сервиса достаточно обновить список.
 */
"use strict";
(() => {
  const { firstMatch, register } = window.__safegate;
  register({
    service: location.hostname === "chat.openai.com" ? "chat.openai.com" : "chatgpt.com",
    findEditor: () => firstMatch([
      "#prompt-textarea",
      "div.ProseMirror[contenteditable='true']",
      "form textarea",
    ]),
    findSendButton: () => firstMatch([
      "button[data-testid='send-button']",
      "#composer-submit-button",
      "form button[aria-label*='Send' i]",
      "form button[aria-label*='Отправ' i]",
    ]),
  });
})();
