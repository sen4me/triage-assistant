"""ticket.py — Markdown-тикет из результатов engine."""
import glob
import json
import os
import re
from datetime import datetime

ICONS = {"malicious": "🔴", "suspicious": "🟠",
         "low_confidence": "🟡", "clean": "🟢"}

ACTIONS = {
    "malicious": [
        "Изолировать хост от сети",
        "Заблокировать URL/домен на прокси/DNS",
        "Hunt: другие хосты с тем же хэшем",
        "Эскалация на L2/IR с этим тикетом",
    ],
    "suspicious": [
        "Заблокировать домен на прокси",
        "Проверить историю загрузок на хосте",
        "Re-check через 24ч",
    ],
    "low_confidence": [
        "Ручная проверка — enrichment тонкий",
        "Re-check через 24ч",
    ],
    "clean": [
        "Закрыть с info",
        "Если алерт повторяется — тюнинг правила",
    ],
}


def next_id(folder: str = "tickets") -> int:
    nums = [0]
    for p in glob.glob(os.path.join(folder, "T-*.md")):
        m = re.search(r"T-(\d+)", p)
        if m:
            nums.append(int(m.group(1)))
    return max(nums) + 1


def render(result: dict, verdict: dict, ticket_id: int) -> str:
    icon = ICONS.get(verdict["verdict"], "⚪")
    L = []
    L.append(f"# {icon} T-{ticket_id:04d} — Triage Report\n")
    L.append(f"- **Дата:** {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    L.append(f"- **Verdict:** `{verdict['verdict']}`")
    L.append(f"- **Score:** {verdict['score']}/100")
    L.append("- **Аналитик:** Triage Assistant (auto)\n")

    L.append("## IOC")
    ioc = result["ioc"]
    for name, vals in (("URL", ioc["urls"]), ("Domain", ioc["domains"]),
                       ("IP", ioc["ips"])):
        for v in vals:
            L.append(f"- **{name}:** `{v}`")
    for h, t in ioc["hashes"].items():
        L.append(f"- **{t}:** `{h}`")

    L.append("\n## Signals")
    if verdict["signals"]:
        L += [f"- {s}" for s in verdict["signals"]]
    else:
        L.append("- Сигналов нет — **thin enrichment**, ручная проверка")

    L.append("\n## Enrichment (сырые данные)")
    for key, blk in result["enrichment"].items():
        L.append(f"### `{key}`\n```json")
        L.append(json.dumps(blk, indent=2, ensure_ascii=False))
        L.append("```\n")

    L.append("## Recommended actions")
    L += [f"- [ ] {a}" for a in ACTIONS.get(verdict["verdict"], [])]
    L.append("")
    return "\n".join(L)