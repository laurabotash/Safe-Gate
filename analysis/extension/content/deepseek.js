/*
 * SafeGate — модуль страницы DeepSeek (chat.deepseek.com).
 * Поле ввода — textarea (#chat-input). Кнопка отправки не имеет устойчивого
 * идентификатора (элемент div[role="button"] с генерируемыми классами),
 * поэтому она определяется как последний элемент с ролью кнопки в блоке
 * ввода, содержащем textarea.
 */
"use strict";
(() => {
  const { firstMatch, register } = window.__safegate;
  const findEditor = () => firstMatch(["textarea#chat-input", "textarea[placeholder]", "textarea"]);

  function findSendButton() {
    const ed = findEditor();
    let box = ed;
    for (let i = 0; box && i < 5; i++) {                 // поднимаемся до блока ввода
      box = box.parentElement;
      const buttons = box ? [...box.querySelectorAll("button, [role='button']")] : [];
      if (buttons.length) return buttons[buttons.length - 1];
    }
    return null;
  }

  register({ service: "chat.deepseek.com", findEditor, findSendButton });
})();
