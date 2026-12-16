"""uh_test.py — диагностика URLhaus: какой способ передачи ключа принимает API."""
import os
import requests
from dotenv import load_dotenv

load_dotenv()
k = os.getenv("URLHAUS_API_KEY") or ""
print("KEY:", (k[:6] + "…" + k[-4:]) if k else "EMPTY")

url = "http://cdn-update.fastdl-test.xyz/install.exe"
variants = [
    ("form-поле Auth-Key",  {"data": {"url": url, "Auth-Key": k}}),
    ("header Auth-Key",     {"data": {"url": url}, "headers": {"Auth-Key": k}}),
    ("header Bearer",       {"data": {"url": url}, "headers": {"Authorization": f"Bearer {k}"}}),
    ("BEZ ключа (контроль)", {"data": {"url": url}}),
]

for name, kw in variants:
    r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", timeout=15, **kw)
    print(f"{name:24s} -> {r.status_code}  {r.text[:100]}")