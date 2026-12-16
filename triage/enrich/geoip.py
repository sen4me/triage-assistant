"""Гео/ISP/ASN по IP. ip-api.com free: БЕЗ ключа, но только http."""
import requests


def query(ip: str) -> dict:
    out = {"ip": ip}
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}"
            "?fields=status,country,city,isp,org,as,hosting",
            timeout=10)
        d = r.json()
        if d.get("status") == "success":
            out.update(
                country=d.get("country"), city=d.get("city"),
                isp=d.get("isp"), asn=d.get("as"),
                hosting=bool(d.get("hosting")))
        else:
            out["error"] = d.get("message", "unknown")
    except Exception as e:
        out["error"] = str(e)
    return out