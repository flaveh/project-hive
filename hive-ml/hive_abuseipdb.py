"""
AbuseIPDB lookups for the IPs the model flags (based on Isreal's abuseIpCheck.py).

Only anomalous IPs are looked up, results are cached for 24 hours, and lookups
stop at ABUSEIPDB_DAILY_LIMIT so the free plan (1,000 checks/day) is never
exceeded. The API key comes from .env - never put it in the code.
"""

import json
import os
import time
from datetime import date

import requests

from hive_common import HERE

API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
DAILY_LIMIT = int(os.getenv("ABUSEIPDB_DAILY_LIMIT", "900"))
CACHE_FILE = HERE / "abuseipdb_cache.json"
CACHE_TTL = 24 * 3600


def _load():
    """Read the local cache: {"ips": {ip: {checked, data}}, "day": date, "used": count}."""
    try:
        return json.loads(CACHE_FILE.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {"ips": {}, "day": "", "used": 0}


def lookup_many(ips):
    """Return {ip: {abuse_confidence, abuse_total_reports, abuse_isp, abuse_usage_type}}."""
    ips = sorted({str(ip) for ip in ips})
    if not API_KEY or not ips:
        return {}

    cache = _load()
    today = date.today().isoformat()
    if cache.get("day") != today:
        cache["day"], cache["used"] = today, 0

    results, now = {}, time.time()
    for ip in ips:
        hit = cache["ips"].get(ip)
        if hit and now - hit["checked"] < CACHE_TTL:
            results[ip] = hit["data"]
            continue
        if cache["used"] >= DAILY_LIMIT:
            continue
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Accept": "application/json", "Key": API_KEY},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                timeout=10,
            )
            cache["used"] += 1
            if r.status_code == 429:          # rate limited - stop for today
                cache["used"] = DAILY_LIMIT
                break
            r.raise_for_status()
            d = r.json().get("data", {})
        except requests.RequestException as e:
            print(f"AbuseIPDB lookup failed for {ip}: {e}")
            continue
        data = {
            "abuse_confidence": d.get("abuseConfidenceScore"),
            "abuse_total_reports": d.get("totalReports"),
            "abuse_isp": d.get("isp"),
            "abuse_usage_type": d.get("usageType"),
        }
        cache["ips"][ip] = {"checked": now, "data": data}
        results[ip] = data

    # drop expired entries so the cache file doesn't grow forever
    cache["ips"] = {k: v for k, v in cache["ips"].items() if now - v["checked"] < CACHE_TTL}
    CACHE_FILE.write_text(json.dumps(cache))
    return results
