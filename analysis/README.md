# Подсистема интеллектуального анализа, аудита и веб-панели

Часть 1 ВКР — Ильясова Д. А.

| Модуль | Папка | Статус |
|---|---|---|
| Журналирование и аудит (хэш-цепочка, статистика, CSV) | `audit/` | готово, есть тесты |
| ML-классификация текста (TF-IDF + логистическая регрессия) | `ml/` | готово, есть тесты |
| Анализ поведения пользователей (UEBA, Isolation Forest) | `ueba/` | готово, есть тесты |
| Оповещения (Telegram, SMTP) | `alerts/` | готово, есть тесты |
| REST API (FastAPI) | `api/` | готово, есть тесты |
| Веб-панель администратора (роли admin/auditor, журнал, графики, UEBA, целостность, политики) | `panel/` | готово, есть тесты |
| Расширение браузера (ChatGPT, Gemini, DeepSeek; Chrome, Edge) | `extension/` | готово, сквозной тест в Chromium (см. `extension/README.md`) |
| Пассивный мониторинг сети (SPAN, DNS, TLS SNI; резерв — журнал DNS-контроля) | `monitor/` | готово, тесты на pcap; живой захват проверяется на Pi |
| Отчёт PDF (период, целостность, сводки, новые ИИ-сервисы, UEBA, блокировки) | `audit/pdf_report.py` | готово, есть тест |

Форматы обмена с подсистемой контроля — `contracts/events.md`.

## Установка на Raspberry Pi

```bash
cd ~/Safe-Gate/analysis
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## Обучение моделей и проверка гипотез

```bash
python -m safegate_analysis.ml generate --n 2400   # датасет: data/dataset.csv, train.csv, test.csv
python -m safegate_analysis.ml train               # models/leak_clf.joblib
python -m safegate_analysis.ml evaluate            # H1: метрики -> data/eval_ml.json
python -m safegate_analysis.ueba train             # models/ueba.joblib
python -m safegate_analysis.ueba evaluate          # H3: метрики -> data/eval_ueba.json
```

Разбиение на обучающую и отложенную выборки выполняется по шаблонам
(шаблоны в выборках не пересекаются), поэтому метрики не завышены
за счёт «узнавания» шаблона.

## Веб-панель

Пользователи панели (пароль спросит; не короче 8 символов):

```bash
python -m safegate_analysis.panel adduser admin --role admin
python -m safegate_analysis.panel adduser auditor --role auditor
```

Панель открывается по адресу `http://<IP Pi>:8090/panel`. Администратор
изменяет политики подсистемы контроля (`control/config/policy.json`, путь
задаётся `SAFEGATE_POLICY_FILE`); подсистема контроля перечитывает файл без
перезапуска. Вход, неудачные попытки входа и изменения политики пишутся
в журнал аудита (точка контроля `panel`).

## Служба systemd (автозапуск)

```bash
./deploy/install-service.sh        # создаст config/analysis.env с ключом API и запустит службу
systemctl status safegate-analysis
journalctl -u safegate-analysis -f
```

Ключ из `config/analysis.env` указывается у подсистемы контроля как
`SAFEGATE_ANALYSIS_KEY` (файл `control/config/analysis.env`).

## Испытания (гипотезы H1–H4)

```bash
python -m safegate_analysis.evaluate                  # H1–H4, результат: data/evaluation.xlsx и .json
python -m safegate_analysis.evaluate --telegram 5     # плюс 5 реальных оповещений для H4
```

H1 — 5 разбиений датасета по шаблонам; H2 — мониторинг на синтетическом
трафике с известной разметкой и сводка событий расширения из журнала;
H3 — 5 историй с внедрёнными сценариями; H4 — изменение, удаление и вставка
записей журнала, время проверки цепочки и задержка оповещения. Время ответа
нужно измерять на Raspberry Pi 5: платформа записывается в сводку.

Порог классификатора подбирается перекрёстной проверкой по группам шаблонов
(GroupKFold, 5 частей) с целью 2 % ложных срабатываний на обучении, что даёт
запас относительно требования H1 (5 %) на новых шаблонах.

Известное ограничение хэш-цепочки: злоумышленник с правом записи в базу,
пересчитавший всю цепочку после изменённой записи, не обнаруживается
проверкой. Для защиты последний хэш фиксируется вне сервера (отчёт PDF,
оповещения).

## Пассивный мониторинг сети

Копия трафика рабочих станций приходит с порта зеркалирования (SPAN)
коммутатора на отдельный сетевой адаптер Pi (USB-Ethernet). Модуль извлекает
имена из DNS-запросов и TLS ClientHello (SNI), распознаёт ИИ-сервисы и пишет
события `point: monitor` в журнал; о новом ИИ-сервисе вне списка контроля
(категория `NEW_AI_SERVICE`) приходит оповещение. Каталог известных ИИ-сервисов —
`config/ai_catalog.txt`.

```bash
./deploy/install-monitor.sh eth1                  # интерфейс копии трафика
journalctl -u safegate-monitor -f
python -m safegate_analysis.monitor pcap capture.pcap --dry-run   # разбор записанного трафика
# резервный источник при ECH/DoH — журнал DNS-контроля подсистемы контроля:
journalctl -u safegate-dns -f -o cat | python -m safegate_analysis.monitor dnslog
```

### Программное зеркалирование на Proxmox (без второго сетевого адаптера)

Если порт SPAN недоступен (у Raspberry Pi один сетевой порт), копию трафика
виртуальных машин снимает гипервизор: служба `deploy/proxmox/safegate-mirror@.service`
на сервере Proxmox запускает `tcpdump` на интерфейсе ВМ (`tap102i0`) и передаёт
поток pcap на Pi по SSH. Соединение одностороннее: его открывает только Proxmox,
учётных данных Proxmox на Pi нет.

1. На Proxmox — отдельный ключ (закрытая часть остаётся на Proxmox):
   `ssh-keygen -t ed25519 -f /root/.ssh/safegate_mirror -N "" -C safegate-mirror`
2. На Pi — открытая часть в `~/.ssh/authorized_keys` с ограничениями
   (`restrict`: без консоли, переадресации и агента; `from`: только адрес Proxmox;
   `command`: только приём трафика):

```
restrict,from="192.168.12.171",command="/home/aigateway/Safe-Gate/analysis/deploy/monitor-from-stdin.sh" ssh-ed25519 AAAA... safegate-mirror
```

3. На маршрутизаторе — разрешить только Proxmox → Pi, TCP 22; обратное направление не открывать.
4. Пробный запуск на Proxmox (заодно сохраняет ключ хоста Pi):

```bash
timeout 60 tcpdump -i tap102i0 -U -s 2048 -w - "udp dst port 53 or tcp dst port 443" 2>/dev/null \
  | ssh -i /root/.ssh/safegate_mirror -a -x -o ClearAllForwardings=yes -o ForwardAgent=no \
        -o BatchMode=yes -o StrictHostKeyChecking=accept-new aigateway@192.168.90.5
```

5. Постоянная служба: скопировать `deploy/proxmox/safegate-mirror@.service` в
   `/etc/systemd/system/` и `systemctl enable --now safegate-mirror@102`;
   отключение — `systemctl disable --now safegate-mirror@102`.

Журнал приёма: `data/monitor-mirror.log`.

Для PDF-отчёта нужен шрифт с кириллицей: `sudo apt install fonts-dejavu-core`.

## Запуск сервиса вручную

```bash
export SAFEGATE_API_KEY=придумайте-ключ
uvicorn safegate_analysis.api.app:app --host 0.0.0.0 --port 8090
```

Документация API: `http://<IP Pi>:8090/docs`.

Импорт событий из журнала подсистемы контроля (пока нет REST-клиента):

```bash
python -m safegate_analysis.audit import ../control/logs/events.jsonl --follow
python -m safegate_analysis.audit verify           # H4: проверка хэш-цепочки
```

Журнал хранится в PostgreSQL (требование ТЗ). Установка и перенос журнала
из SQLite с сохранением хэш-цепочки:

```bash
./deploy/setup-postgres.sh
```

Скрипт создаёт роль-владельца таблиц (вход отключается) и учётную запись
службы `safegate_app`, которой для журнала аудита разрешены только SELECT и
INSERT: изменить, удалить или очистить журнал средствами подсистемы нельзя.
SQLite (`data/safegate.db`) используется только при разработке и в тестах.

Оповещения: `SAFEGATE_TG_TOKEN`, `SAFEGATE_TG_CHAT` (Telegram);
`SAFEGATE_SMTP_HOST`, `SAFEGATE_SMTP_PORT`, `SAFEGATE_SMTP_USER`,
`SAFEGATE_SMTP_PASSWORD`, `SAFEGATE_MAIL_TO` (почта).
