from urllib.parse import urlsplit
import ipaddress
import re

SUSPICIOUS_WORDS = (
    "login", "verify", "password", "account", "secure", "update",
    "wallet", "banking", "confirm", "signin", "payment"
)

def analyze_url(url: str) -> dict:
    """
    Return a heuristic risk score, not a probability or a verdict.
    The function never makes a network request.
    """
    raw = (url or "").strip()
    reasons = []
    score = 0

    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        if scheme not in ("http", "https") or not host:
            return {
                "score": 0, "level": "Invalid", "reasons": ["Enter a complete http:// or https:// URL."],
                "scheme": scheme or "unknown"
            }
    except Exception:
        return {
            "score": 0, "level": "Invalid", "reasons": ["The URL could not be parsed."],
            "scheme": "unknown"
        }

    if scheme == "http":
        score += 15
        reasons.append("Uses HTTP instead of HTTPS; the connection is not encrypted in transit.")

    if len(raw) > 100:
        score += 10
        reasons.append("Unusually long URL.")
    if len(raw) > 200:
        score += 10
        reasons.append("Very long URL with extra complexity.")

    if "@" in parsed.netloc:
        score += 25
        reasons.append("Contains an @ symbol in the network location, which can obscure the actual host.")

    try:
        ipaddress.ip_address(host)
        score += 25
        reasons.append("Uses an IP address instead of a conventional domain name.")
    except ValueError:
        pass

    labels = host.split(".")
    if len(labels) >= 5:
        score += 15
        reasons.append("Contains many subdomain levels.")

    if host.startswith("xn--") or any(ord(ch) > 127 for ch in host):
        score += 15
        reasons.append("Contains internationalized or non-ASCII domain characters; check for lookalike characters.")

    lower = raw.lower()
    found_words = [word for word in SUSPICIOUS_WORDS if word in lower]
    if found_words:
        score += min(20, 5 * len(found_words))
        reasons.append("Contains potentially deceptive words: " + ", ".join(found_words) + ".")

    if parsed.port not in (None, 80, 443):
        score += 10
        reasons.append("Uses a non-standard web port.")

    score = min(score, 100)
    if score >= 70:
        level = "Critical"
    elif score >= 45:
        level = "High"
    elif score >= 20:
        level = "Moderate"
    else:
        level = "Low"

    return {"score": score, "level": level, "reasons": reasons, "scheme": scheme}
