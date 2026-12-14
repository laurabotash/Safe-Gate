# SafeGate — интеллектуальный шлюз безопасности

Система для предотвращения утечек конфиденциальной информации компании
через теневой ИИ. Разрабатывается в рамках тандемной ВКР (КГИПИ, 2027).

SafeGate состоит из двух подсистем:

| Папка | Подсистема | Автор |
|---|---|---|
| `control/` | Часть 2. Подсистема контроля и маскирования запросов | Боташева Л. А. |
| `analysis/` | Часть 1. Подсистема интеллектуального анализа, аудита и веб-панели | Ильясова Д. А. |
| `contracts/` | Общие форматы обмена между подсистемами (REST API, события) | совместно |
| `deploy/` | Развёртывание на Raspberry Pi 5 (Debian 13): systemd, nftables, сертификаты рабочих станций | Боташева Л. А. |

## Подсистема контроля и маскирования (`control/`)

| Модуль | Папка | Статус |
|---|---|---|
| Ядро обнаружения (правила, нормализация против обхода) | `core/` | готово, есть тесты |
| Обратимое маскирование | `masking/` | готово, есть тесты |
| Перехват трафика (mitmproxy, выборочная TLS-инспекция) | `proxy/` | явный и прозрачный режимы готовы |
| Управление сертификатами (PKI, SafeGate Root CA) | `pki/` | готово, есть тесты |
| Разбор протоколов ИИ-сервисов | `parsers/` | ChatGPT, DeepSeek, OpenAI API готовы; Gemini — в разработке |
| Политики (пользователь × сервис × категория → действие) | `policy/` | готово, есть тесты |
| DNS-контроль (dnsmasq) | `dns/` | в разработке |
| API-шлюз (OpenAI-совместимый, FastAPI, восстановление значений) | `api_gateway/` | готово, есть тесты |
| ICAP-интерфейс (RFC 3507) | `icap/` | в разработке |
| Журнал событий и REST API | `journal/` | журнал JSONL готов; REST API — в разработке |

## Запуск на Raspberry Pi

```bash
cd ~/safegate/control
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## Развёртывание на Raspberry Pi

```bash
cd ~/Safe-Gate/control && source .venv/bin/activate
pip install -e ".[proxy,api]"
python -m safegate_control.pki init        # корневой сертификат SafeGate Root CA
cd .. && ./deploy/install-service.sh       # службы safegate-proxy, safegate-api, safegate-mock-ai
```

Службы и порты:

| Порт | Режим | Как направить трафик |
|---|---|---|
| 8082 | явный | в браузере рабочей станции указать прокси `<IP Pi>:8082` |
| 8443 | прозрачный | `sudo ./deploy/transparent.sh up`; Pi должен быть шлюзом рабочих станций |
| 8000 | API-шлюз | приложение обращается к `http://<IP Pi>:8000/v1` вместо OpenAI API |
| 9000 | тестовый ИИ-сервис | только localhost; адрес ИИ-сервиса задаётся в `control/config/api.env` |

TLS расшифровывается только для доменов ИИ-сервисов из `config/policy.json`,
остальной HTTPS-трафик проходит без расшифровки.

На рабочие станции устанавливается сертификат из `control/pki/`:
`deploy/workstation/install-ca-ubuntu.sh` (Ubuntu) или
`deploy/workstation/install-ca-windows.ps1` (Windows).

Журнал событий — `control/logs/events.jsonl`, состояние службы —
`systemctl status safegate-proxy`, вывод — `journalctl -u safegate-proxy -f`.

## API-шлюз

Корпоративное приложение отправляет запросы в формате OpenAI Chat Completions
на `http://<IP Pi>:8000/v1/chat/completions`. Шлюз маскирует конфиденциальные
значения, передаёт запрос в ИИ-сервис и восстанавливает значения в ответе
(в том числе в потоковом режиме `stream: true`). Таблица замен хранится только
в памяти и удаляется после ответа.

Демонстрация на Pi: `./deploy/demo-api.sh`.
