"""
URL Features — Extract structural and reputation features from URLs.
"""

import re
from src.security.url_extractor import extract_urls, get_domain

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".gq",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".bid",
    ".men",
}
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
}

# Regex for IPv4 host literal
IP_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Regex for Cyrillic characters (basic range U+0400 to U+04FF)
CYRILLIC_PATTERN = re.compile(r"[\u0400-\u04FF]")


def get_url_security_features(text: str, urls: list[str] | None = None) -> dict:
    """Analyze text for URL-based security features."""
    urls = urls if urls is not None else extract_urls(text)
    domains = [get_domain(u) for u in urls]

    features = {
        "url_count": len(urls),
        "has_ip_url": any(
            bool(IP_PATTERN.match(d)) or (d.startswith("[") and ":" in d)
            for d in domains
        ),
        "has_shortener": any(
            d == s or d.endswith("." + s) for d in domains for s in SHORTENERS
        ),
        "suspicious_tld_count": sum(
            1 for d in domains if any(d.endswith(t) for t in SUSPICIOUS_TLDS)
        ),
        "max_subdomains": max([d.count(".") for d in domains]) if domains else 0,
        "max_hyphens_in_domain": max([d.count("-") for d in domains]) if domains else 0,
        "long_domain_detected": any(len(d) > 25 for d in domains),
        "has_cyrillic": any(CYRILLIC_PATTERN.search(d) for d in domains),
    }

    # Suspicious flag for rules engine
    features["is_url_suspicious"] = (
        features["has_ip_url"]
        or features["has_cyrillic"]
        or features["suspicious_tld_count"] > 0
        or features["url_count"] > 3
        or features["max_subdomains"] > 2
    )

    return features
