"""
SHIELD — IP Geolocation
Uses ip-api.com (free, no key needed) for public IPs.
Returns country, city, ISP for display in the dashboard.
"""

import requests
import ipaddress

_cache = {}

PRIVATE_RANGES = [
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "127.", "169.254.", "::1", "fc", "fd",
]

def is_private(ip: str) -> bool:
    return any(ip.startswith(r) for r in PRIVATE_RANGES) or ip in ("localhost", "browser-proxy", "unknown")

def get_location(ip: str) -> dict:
    """Return location info for an IP address."""
    if not ip or ip in ("unknown", "browser-proxy", "localhost"):
        return {"country": "Local", "city": "Localhost", "isp": "Internal", "flag": "🏠"}

    if is_private(ip):
        return {"country": "Private", "city": "LAN", "isp": "Internal Network", "flag": "🔒"}

    if ip in _cache:
        return _cache[ip]

    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,city,isp,countryCode",
                         timeout=3)
        data = r.json()
        if data.get("country"):
            result = {
                "country": data.get("country", "Unknown"),
                "city":    data.get("city", "Unknown"),
                "isp":     data.get("isp", "Unknown"),
                "flag":    country_flag(data.get("countryCode", "")),
            }
            _cache[ip] = result
            return result
    except Exception:
        pass

    return {"country": "Unknown", "city": "Unknown", "isp": "Unknown", "flag": "🌐"}

def country_flag(code: str) -> str:
    """Convert 2-letter country code to emoji flag."""
    if not code or len(code) != 2:
        return "🌐"
    return chr(ord(code[0]) + 127397) + chr(ord(code[1]) + 127397)
