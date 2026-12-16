"""DNS: A/MX/NS записи домена (dnspython)."""
import dns.resolver


def query(domain: str) -> dict:
    out = {"domain": domain, "a": [], "mx": [], "ns": [], "resolved": False}
    for rtype in ("A", "MX", "NS"):
        try:
            answers = dns.resolver.resolve(domain, rtype)
            out[rtype.lower()] = [str(r) for r in answers][:5]
        except Exception:
            out[rtype.lower()] = []          # NXDOMAIN, timeout и т.п.
    out["resolved"] = bool(out["a"])
    return out