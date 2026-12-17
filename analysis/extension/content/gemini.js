/*
 * SafeGate — модуль страницы Gemini (gemini.google.com).
 * Поле ввода — редактор Quill внутри компонента rich-textarea
 * (.ql-editor[contenteditable]), кнопка отправки — button.send-button.
 */
"use strict";
(() => {
  const { firstMatch, register } = window.__safegate;
  register({
    service: "gemini.google.com",
    findEditor: () => firstMatch([
      "rich-textarea .ql-editor[contenteditable='true']",
      "div.ql-editor[contenteditable='true']",
      "[contenteditable='true'][role='textbox']",
    ]),
    findSendButton: () => firstMatch([
      "button.send-button",
      "button[aria-label*='Send message' i]",
      "button[aria-label*='Отправить' i]",
      "button[aria-label*='Send' i]",
    ]),
  });
})();
