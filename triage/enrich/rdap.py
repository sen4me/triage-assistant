"""WHOIS через RDAP (rdap.org) — бесплатно, без ключей и библиотек."""
import requests
from datetime import datetime, timezone


def query(domain: str) -> dict:
    out = {"domain": domain, "registered": None, "age_days": None,
           "registrar": None, "status": []}
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=15)
        if r.status_code != 200:
            out["error"] = f"HTTP {r.status_code}"
            return out
        data = r.json()
        events = {e["eventAction"]: e["eventDate"]
                  for e in data.get("events", [])}
        reg = events.get("registration")
        out["registered"] = reg
        if reg:
            dt = datetime.fromisoformat(reg.replace("Z", "+00:00"))
            out["age_days"] = (datetime.now(timezone.utc) - dt).days
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                for item in ent.get("vcardArray", ["", []])[1]:
                    if item[0] == "fn":
                        out["registrar"] = item[3]
        out["status"] = data.get("status", [])
    except Exception as e:
        out["error"] = str(e)
    return out