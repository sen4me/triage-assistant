"""bot.py — Telegram-адаптер Triage Assistant.

Архитектура (local-first):
  - алерт приходит текстом в чат
  - engine гоняется ЛОКАЛЬНО
  - в чат улетает ТОЛЬКО summary (verdict + score + сигналы)
  - полный тикет живёт в tickets/ на этой машине
  - отвечает только OWNER (allowlist)
"""
import asyncio
import os

from aiogram import Bot, Dispatcher
from aiogram.filters import CommandStart
from aiogram.types import Message
from dotenv import load_dotenv

from triage.engine import run_text
from triage.verdict import judge
from triage.ticket import render, next_id

load_dotenv()

BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
OWNER_ID = int(os.getenv("TG_OWNER_ID", "0"))

ICONS = {"malicious": "🔴", "suspicious": "🟠",
         "low_confidence": "🟡", "clean": "🟢"}

dp = Dispatcher()


def build_summary(result: dict, v: dict) -> tuple[str, str]:
    """Собирает (сообщение для TG, путь к тикету)."""
    icon = ICONS.get(v["verdict"], "⚪")
    tid = next_id()
    path = f"tickets/T-{tid:04d}.md"
    os.makedirs("tickets", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(result, v, tid))

    lines = [f"{icon}  T-{tid:04d}  |  {v['score']}/100  |  {v['verdict']}", ""]
    if v["signals"]:
        lines += [f"• [{s['source']} +{s['points']}] {s['text']}" for s in v["signals"]]
    else:
        lines.append("• сигналов нет — thin enrichment")
    lines.append("")
    lines.append(f"📊 {v['quality']}")
    lines.append(f"📄 tickets/T-{tid:04d}.md")
    return "\n".join(lines), path


@dp.message(CommandStart())
async def cmd_start(message: Message):
    if message.from_user.id != OWNER_ID:
        return
    await message.answer(
        "🛡 Triage Assistant\n\n"
        "Кинь текстом алерт — верну вердикт.\n"
        "Полный тикет останется на машине (tickets/).")


@dp.message()
async def handle_alert(message: Message):
    # ---- allowlist: чужие — тишина ----
    if message.from_user.id != OWNER_ID:
        return

    if not message.text or not message.text.strip():
        await message.answer("Пришли текст алерта 🙂")
        return

    await message.answer("⏳ Traging...")

    # engine блокирующий (сеть) — уводим в поток, чтобы бот не вис
    result = await asyncio.to_thread(run_text, message.text)
    v = judge(result, message.text)
    summary, path = build_summary(result, v)
    await message.answer(summary)


async def main():
    if not BOT_TOKEN:
        raise SystemExit("TG_BOT_TOKEN не задан в .env")
    if not OWNER_ID:
        raise SystemExit("TG_OWNER_ID не задан в .env")
    bot = Bot(BOT_TOKEN)
    await bot.delete_webhook(drop_pending_updates=True)
    print("🛡 Triage Assistant запущен. Ctrl+C — стоп.")
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())