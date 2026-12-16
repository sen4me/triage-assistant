# 🛡 Triage Assistant

**SOC L1 triage assistant**: alert → IOC extraction → OSINT enrichment → scoring → Markdown ticket.
CLI + Telegram-адаптер. Local-first: полный тикет живёт на машине, в чат — только вердикт.

## Как работает

```
alert (текст)
   │
   ▼
extract.py ── URL, домены, IP, MD5/SHA1/SHA256 (+ defang: hxxp, [.])
   │
   ▼
enrichers (каждый IOC → свой источник, всё кэшируется в SQLite)
   ├── DNS        A/MX/NS (dnspython)
   ├── RDAP       whois: возраст домена, реграр
   ├── GeoIP      страна/ISP/hosting (ip-api)
   ├── URLhaus    URL и хост против базы malicious (abuse.ch, API-key)
   └── VT         VirusTotal: детекты по хэшу/IP/домену (API v3)
   │
   ▼
verdict.py ── скоринг 0–100 → 🟢/🟡/🟠/🔴 + список сигналов
   │
   ▼
ticket.py ── tickets/T-0001.md: IOC, сигналы, сырые данные, действия
```

## Вердикты на живых данных

| Тикет | Алерт | Score | Verdict |
|---|---|---|---|
| T-0001 | поддельный домен, NXDOMAIN | 10 | 🟢 clean |
| T-0002 | EICAR + hosting IP | 50 | 🟠 suspicious |
| T-0003 | live URL из базы URLhaus (GitHub raw malware) + EICAR | 100 | 🔴 malicious |

## Быстрый старт

```bat
git clone https://github.com/sen4me/triage-assistant.git
cd triage-assistant
python -m venv .venv && .venv\Scripts\activate
pip install requests dnspython python-dotenv aiogram
copy .env.example .env
```

Ключи вписать в `.env` (все бесплатные — см. таблицу ниже).

### CLI

```bat
python cli.py samples\alerts\003_live_malware.txt
python cli.py - --no-ticket < alert.txt
```

### Telegram-бот (удалённый триаж)

```bat
python bot.py
```

Кидешь алерт в чат → вердикт приходит в чат, полный тикет пишется локально в `tickets/`.
Отвечает только `TG_OWNER_ID` (allowlist).

## Ключи (всё бесплатно)

| Сервис | Зачем | Где взять |
|---|---|---|
| VirusTotal | детекты по хэшам | virustotal.com → API key |
| URLhaus | база malicious URL | auth.abuse.ch → Auth-Key |
| ip-api / RDAP / DNS | — | без ключей |

## Стек

Python 3.10+ · requests · dnspython · aiogram 3 · SQLite (кэш)

## Roadmap

- [ ] CI: линт + smoke-тесты enrichers
- [ ] Web-дашборд (FastAPI) для истории тикетов
- [ ] MISP / Shodan интеграции
- [ ] SIEM-хук (webhook → тикет без человека)
