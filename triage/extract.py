"""
triage/extract.py — IOC-экстрактор: текст алерта → набор IOC.
Запуск: python -m triage.extract samples/alerts/001_suspicious_download.txt
"""
import re
import sys
from dataclasses import dataclass, field

# ---------- regex ----------
RE_URL    = re.compile(r"\b(?:hxxps?|https?)://[^\s|,;\"'<>]+", re.I)
RE_IPV4   = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
RE_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
RE_SHA1   = re.compile(r"\b[a-f0-9]{40}\b", re.I)
RE_MD5    = re.compile(r"\b[a-f0-9]{32}\b", re.I)
RE_DOMAIN = re.compile(
    r"\b(?:domain|fqdn|hostname)\s*[:=]\s*([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})\b", re.I)

HASH_TYPE = {32: "md5", 40: "sha1", 64: "sha256"}


def defang(s: str) -> str:
    """Разминирование: hxxp://, [.], (.), ' dot ' → нормальный вид."""
    s = re.sub(r"hxxp(s?)", r"http\1", s, flags=re.I)
    s = s.replace("[.]", ".").replace("(.)", ".")
    s = re.sub(r"\s*\[?\bdot\b\]?\s*", ".", s, flags=re.I)
    return s.strip().rstrip(".,;:)]")


def is_valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def host_from_url(url: str) -> str:
    u = re.sub(r"^(?:https?|ftp)://", "", url, flags=re.I)
    return u.split("/")[0].split("@")[-1].split(":")[0].lower()


@dataclass
class IOCBundle:
    urls: set = field(default_factory=set)
    domains: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    hashes: dict = field(default_factory=dict)   # value -> type

    def add_url(self, url: str):
        url = defang(url)
        self.urls.add(url)
        host = host_from_url(url)
        if host:
            if is_valid_ip(host):
                self.ips.add(host)
            else:
                self.domains.add(host)

    def to_dict(self) -> dict:
        return {
            "urls": sorted(self.urls),
            "domains": sorted(self.domains),
            "ips": sorted(self.ips),
            "hashes": self.hashes,
        }


def extract(text: str) -> IOCBundle:
    b = IOCBundle()

    for m in RE_URL.finditer(text):
        b.add_url(m.group(0))

    for m in RE_IPV4.finditer(text):
        if is_valid_ip(m.group(0)):
            b.ips.add(m.group(0))

    for m in RE_DOMAIN.finditer(text):
        b.domains.add(m.group(1).lower())

    # хэши: сначала длинные, чтобы 64-символьный не.split'ился
    for rx, size in ((RE_SHA256, 64), (RE_SHA1, 40), (RE_MD5, 32)):
        for m in rx.finditer(text):
            v = m.group(0).lower()
            if len(v) == size and v not in b.hashes:
                b.hashes[v] = HASH_TYPE[size]

    return b


if __name__ == "__main__":
    import json
    if len(sys.argv) < 2:
        print("usage: python -m triage.extract <alert_file>")
        sys.exit(1)
    text = open(sys.argv[1], encoding="utf-8").read()
    print(json.dumps(extract(text).to_dict(), indent=2, ensure_ascii=False))