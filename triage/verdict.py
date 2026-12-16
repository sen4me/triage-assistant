"""verdict.py — enrichment → score (0-100), verdict, список сигналов."""


def judge(result: dict) -> dict:
    e = result["enrichment"]
    signals = []
    score = 0

    for key, blk in e.items():
        kind = key.split(":", 1)[0]

        # --- VirusTotal ---
        if kind == "vt" and "malicious" in blk:
            m = blk["malicious"]
            if m >= 10:
                score += 40
                signals.append(f"VT: {m} детектов — почти наверняка malware")
            elif m >= 5:
                score += 30
                signals.append(f"VT: {m} детектов")
            elif m >= 1:
                score += 20
                signals.append(f"VT: {m} детект(ов)")

        # --- URLhaus ---
        if kind.startswith("urlhaus") and blk.get("malicious"):
            score += 30
            threat = blk.get("threat")
            if threat:
                signals.append(f"URLhaus: в базе malicious ({threat})")
            else:
                signals.append("URLhaus: хост/URL в базе malicious")

        # --- возраст домена ---
        if kind == "rdap" and blk.get("age_days") is not None:
            age = blk["age_days"]
            if age < 7:
                score += 25
                signals.append(f"Домену всего {age} дн. — типичный burn-домен")
            elif age < 30:
                score += 15
                signals.append(f"Домену {age} дн.")

        # --- NXDOMAIN ---
        if kind == "dns" and blk.get("resolved") is False:
            score += 10
            signals.append("Домен не резолвится (NXDOMAIN) — мёртвый/fresh")

        # --- hosting/VPS ---
        if kind == "geoip" and blk.get("hosting"):
            score += 10
            signals.append("IP на hosting/VPS-инфраструктуре")

    score = min(100, score)
    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    elif score >= 15:
        verdict = "low_confidence"
    else:
        verdict = "clean"
    return {"score": score, "verdict": verdict, "signals": signals}