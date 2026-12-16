"""VirusTotal v3. Бесплатный ключ: 4 запроса/мин, 500/день — хватит L1."""
import os
import requests
from dotenv import load_dotenv

load_dotenv()
BASE = "https://www.virustotal.com/api/v3"


def query(value: str) -> dict:
    key = os.getenv("VT_API_KEY")
    if not key:
        return {"value": value, "error": "VT_API_KEY not set in .env"}

    if value.count(".") == 3 and value.replace(".", "").isdigit():
        endpoint = "ip_addresses"
    elif ":" in value:
        endpoint = "files"          # не поддержано, но пусть будет
    elif "." in value:
        endpoint = "domains"
    else:
        endpoint = "files"          # md5/sha1/sha256

    try:
        r = requests.get(f"{BASE}/{endpoint}/{value}",
                         headers={"x-apikey": key}, timeout=20)
        if r.status_code != 200:
            return {"value": value, "error": f"HTTP {r.status_code}"}
        attrs = r.json()["data"]["attributes"]
        s = attrs.get("last_analysis_stats", {})
        return {
            "value": value,
            "malicious": s.get("malicious", 0),
            "suspicious": s.get("suspicious", 0),
            "harmless": s.get("harmless", 0),
            "undetected": s.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "total": sum(s.values()),
        }
    except Exception as e:
        return {"value": value, "error": str(e)}