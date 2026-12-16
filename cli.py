"""cli.py — Triage Assistant: CLI-интерфейс поверх engine.

Использование:
    python cli.py samples/alerts/003_live_malware.txt
    type alert.txt | python cli.py -
"""
import argparse
import os
import sys

from triage.engine import run_text
from triage.verdict import judge
from triage.ticket import render, next_id

ICONS = {"malicious": "🔴", "suspicious": "🟠",
         "low_confidence": "🟡", "clean": "🟢"}


def main():
    p = argparse.ArgumentParser(
        prog="triage",
        description="SOC L1 triage assistant: alert -> enrichment -> ticket")
    p.add_argument("alert", help="путь к файлу алерта, или - для stdin")
    p.add_argument("--json", action="store_true",
                   help="полный JSON вместо сводки")
    p.add_argument("--no-ticket", action="store_true",
                   help="не писать тикет (только вывод)")
    args = p.parse_args()

    if args.alert == "-":
        text = sys.stdin.read()
    else:
        text = open(args.alert, encoding="utf-8").read()

    result = run_text(text)
    v = judge(result)

    ticket_path = None
    if not args.no_ticket:
        tid = next_id()
        os.makedirs("tickets", exist_ok=True)
        ticket_path = f"tickets/T-{tid:04d}.md"
        with open(ticket_path, "w", encoding="utf-8") as f:
            f.write(render(result, v, tid))

    if args.json:
        import json
        print(json.dumps({"ioc": result["ioc"], "verdict": v},
                         indent=2, ensure_ascii=False))
    else:
        icon = ICONS.get(v["verdict"], "⚪")
        tid = os.path.basename(ticket_path).replace(".md", "") if ticket_path else "—"
        print(f"\n  {icon}  {tid}  |  score {v['score']}/100  |  {v['verdict']}\n")
        for s in v["signals"]:
            print(f"     • {s}")
        if not v["signals"]:
            print("     • сигналов нет — thin enrichment")
        print()
        if ticket_path:
            print(f"  Ticket -> {ticket_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())