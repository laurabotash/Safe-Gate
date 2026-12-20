BASE = """<!doctype html><html><head><meta charset=utf-8><title>{t}</title>
<style>body{{font:15px sans-serif;margin:30px}} #log div{{padding:4px;border-bottom:1px solid #ddd}}
.ed{{border:1px solid #999;min-height:40px;padding:8px;width:600px}} button,[role=button]{{padding:6px 12px;border:1px solid #999;display:inline-block;cursor:pointer}}</style></head>
<body><h2>{t} (имитация)</h2><div id=log></div>{body}
<script>
const log=document.getElementById('log');
function sent(txt){{const d=document.createElement('div');d.className='sent';d.textContent='SENT: '+txt;log.appendChild(d);}}
{js}
</script></body></html>"""

# Вёрстка chatgpt.com на декабрь 2026 г.: три редактора ProseMirror без id
# (два скрытых), кнопка отправки с aria-label «Отправить» без data-testid.
CHATGPT = BASE.format(t="ChatGPT", body="""
<form>
<div class="ProseMirror ed" contenteditable="true" style="display:none"></div>
<div class="ProseMirror ed" contenteditable="true" style="display:none"></div>
<button type=button aria-label="Добавить файлы и другое">+</button>
<div class="ProseMirror ed" contenteditable="true" id="vis"></div>
<button type=button aria-label="Диктовать">🎤</button>
<button type=button aria-label="Отправить" id="send">Отправить</button></form>""", js="""
const ed=document.getElementById('vis'), b=document.getElementById('send');
function go(){ if(ed.innerText.trim()){ sent(ed.innerText.trim()); ed.innerText=''; } }
b.addEventListener('click', go);
ed.addEventListener('keydown', e=>{ if(e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); go(); } });""")

GEMINI = BASE.format(t="Gemini", body="""
<rich-textarea><div class="ql-editor ed" contenteditable="true" role="textbox"></div></rich-textarea>
<button class="send-button" aria-label="Send message">➤</button>""", js="""
const ed=document.querySelector('.ql-editor'), b=document.querySelector('.send-button');
function go(){ if(ed.innerText.trim()){ sent(ed.innerText.trim()); ed.innerText=''; } }
b.addEventListener('click', go);
ed.addEventListener('keydown', e=>{ if(e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); go(); } });""")

DEEPSEEK = BASE.format(t="DeepSeek", body="""
<div class=composer><textarea id="chat-input" class=ed placeholder="Message DeepSeek"></textarea>
<div class=tools><div role="button" class="x1">📎</div><div role="button" class="x2" aria-disabled="false">↑</div></div></div>""", js="""
const ed=document.getElementById('chat-input'), b=document.querySelector('.x2');
document.querySelector('.x1').addEventListener('click', ()=>{ const d=document.createElement('div'); d.className='attach'; d.textContent='ATTACH'; log.appendChild(d); });
function go(){ if(ed.value.trim()){ sent(ed.value.trim()); ed.value=''; } }
b.addEventListener('click', go);
ed.addEventListener('keydown', e=>{ if(e.key==='Enter'&&!e.shiftKey){ e.preventDefault(); go(); } });""")
