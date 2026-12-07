"""
URL Extractor — Detect URLs, domains, and suspicious link patterns in email text.
"""

import re
from typing import List

# Improved URL detection regex (case-insensitive, limited to protocol/www URLs to avoid ReDoS risk)
URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>'\"()]+", re.IGNORECASE)

_MAX_REGEX_INPUT_LENGTH = 50_000
_DOMAIN_TLDS = {
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "io",
    "biz",
    "info",
    "xyz",
    "top",
    "click",
    "gq",
    "tk",
    "ml",
    "ga",
    "cf",
    "bid",
    "men",
    "uk",
    "de",
    "ru",
    "co",
}


def _extract_domain_like_tokens(text: str) -> List[str]:
    domain_like: List[str] = []
    for token in text.split():
        clean = token.strip(".,;:!?()[]{}<>\"'")
        lower = clean.lower()
        if not lower or lower.startswith(("http://", "https://", "www.")):
            continue
        host_part = (
            lower.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
        )
        if "." not in host_part:
            continue
        parts = host_part.split(".")
        if len(parts) < 2 or any(not part for part in parts):
            continue
        if any(
            not all(ch.isalnum() or ch == "-" for ch in part) for part in parts[:-1]
        ):
            continue
        if parts[-1] in _DOMAIN_TLDS:
            domain_like.append(clean)
    return domain_like


def extract_urls(text: str) -> List[str]:
    """Extract all URLs and domain-like strings from text."""
    if not text:
        return []
    bounded_text = text[:_MAX_REGEX_INPUT_LENGTH]
    matches = [
        m.rstrip(".,;:!?)]}\"'")
        for m in URL_PATTERN.findall(bounded_text)
        if m.rstrip(".,;:!?)]}\"'")
    ]
    matches.extend(_extract_domain_like_tokens(bounded_text))
    return list(dict.fromkeys(matches))


def get_domain(url: str) -> str:
    """Extract domain part from a URL string."""
    domain = url.strip().lower()
    if "://" in domain:
        domain = domain.split("://", 1)[1]
    domain = domain.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in domain:
        domain = domain.rsplit("@", 1)[-1]
    if domain.startswith("["):
        return domain.split("]", 1)[0] + "]"
    if ":" in domain:
        domain = domain.split(":", 1)[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain
