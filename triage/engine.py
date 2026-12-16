"""engine.py — IOC bundle → все enrichers → результаты.
Запуск: python -m triage.engine samples/alerts/001_suspicious_download.txt
"""
import sys
import json

from .cache import Cache, cached
from . import extract
from .enrich import dns, rdap, geoip, urlhaus, vt


def run_text(text: str, cache: Cache = None) -> dict:
    cache = cache or Cache()
    bundle = extract.extract(text)
    e = {}

    for d in bundle.domains:
        e[f"dns:{d}"]     = cached(cache, f"dns:{d}", dns.query, d)
        e[f"rdap:{d}"]    = cached(cache, f"rdap:{d}", rdap.query, d)
        e[f"urlhaus:{d}"] = cached(cache, f"uh_host:{d}", urlhaus.check_host, d)

    for ip in bundle.ips:
        e[f"geoip:{ip}"] = cached(cache, f"geoip:{ip}", geoip.query, ip)

    for u in bundle.urls:
        e[f"urlhaus_url:{u}"] = cached(cache, f"uh_url:{u}", urlhaus.check_url, u)

    for h in bundle.hashes:
        e[f"vt:{h[:16]}…"] = cached(cache, f"vt:{h}", vt.query, h)

    return {"ioc": bundle.to_dict(), "enrichment": e}


if __name__ == "__main__":
    import os
    from .verdict import judge
    from .ticket import render, next_id

    if len(sys.argv) < 2:
        print("usage: python -m triage.engine <alert_file>")
        sys.exit(1)

    text = open(sys.argv[1], encoding="utf-8").read()
    result = run_text(text)
    v = judge(result)

    tid = next_id()
    os.makedirs("tickets", exist_ok=True)
    path = f"tickets/T-{tid:04d}.md"
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(result, v, tid))

    print(json.dumps({"ioc": result["ioc"], "verdict": v},
                     indent=2, ensure_ascii=False))
    print(f"\nTicket -> {path}")