"""abuse.ch URLhaus: URL/хост против базы malicious.
Auth: заголовок Auth-Key (провереноuh_test.py: form-field даёт 401)."""
import os
import requests
from dotenv import load_dotenv

load_dotenv()
BASE = "https://urlhaus-api.abuse.ch/v1"


def _post(endpoint: str, payload: dict) -> dict:
    key = os.getenv("URLHAUS_API_KEY", "")
    headers = {"Auth-Key": key} if key else {}
    try:
        r = requests.post(f"{BASE}/{endpoint}/", data=payload,
                          headers=headers, timeout=15)
        if r.status_code == 401:
            return {"query_status": "unauthorized",
                    "error": "URLhaus API key missing/invalid"}
        return r.json()
    except Exception as e:
        return {"query_status": "error", "error": str(e)}


def check_url(url: str) -> dict:
    d = _post("url", {"url": url})
    return {"url": url, "malicious": d.get("query_status") == "ok",
            "threat": d.get("threat"), "date_added": d.get("date_added"),
            "status": d.get("query_status")}


def check_host(host: str) -> dict:
    d = _post("host", {"host": host})
    return {"host": host, "malicious": d.get("query_status") == "ok",
            "threat": d.get("threat"), "urls_found": d.get("url_count"),
            "status": d.get("query_status")}