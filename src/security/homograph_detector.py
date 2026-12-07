"""
Homograph Detector — Detect visually similar character substitutions in domains (IDN Phishing).
"""

import unicodedata
from src.security.url_extractor import extract_urls, get_domain

# Common confusable character mappings (Latin <-> Greek/Cyrillic/Etc)
# This is a reduced set of the most common substitutions
CONFUSABLES = {
    "a": ["α", "а"],
    "o": ["ο", "о"],
    "e": ["е", "ε"],
    "p": ["р"],
    "c": ["с"],
    "y": ["у"],
    "i": ["і", "ɩ"],
    "k": ["κ"],
    "x": ["х"],
}


def detect_homograph(text: str, urls: list[str] | None = None) -> dict:
    """
    Scan text for homograph attacks in domains.
    - Mixed script detection
    - Confusable character mapping
    - Punycode conversion check
    """
    urls = urls if urls is not None else extract_urls(text)
    domains = [get_domain(u) for u in urls]

    homograph_detected = False
    mixed_script_domains = False
    spoofed_parts = []

    for domain in domains:
        host = domain.split(":")[0]
        # Check for mixed alphabetic scripts in the domain (ignore ASCII digits/punctuation)
        scripts = set()
        for char in host:
            if not char.isalpha():
                continue
            try:
                script = unicodedata.name(char).split()[0]
                scripts.add(script)
            except Exception:
                continue

        if len(scripts) > 1:
            mixed_script_domains = True
            homograph_detected = True
            spoofed_parts.append(domain)

        # Confusable character check
        confusable_chars = {c for chars in CONFUSABLES.values() for c in chars}
        has_confusable = any(c in confusable_chars for c in host)
        if has_confusable:
            homograph_detected = True
            spoofed_parts.append(domain)

        # Punycode check: flag explicit xn-- labels in the input or IDNs containing confusables/mixed scripts
        raw_labels = host.split(".")
        if any(lbl.startswith("xn--") for lbl in raw_labels):
            homograph_detected = True
            spoofed_parts.append(f"{domain} (punycode)")
        elif has_confusable or len(scripts) > 1:
            try:
                punycode = host.encode("idna").decode("ascii")
                if any(lbl.startswith("xn--") for lbl in punycode.split(".")):
                    homograph_detected = True
                    spoofed_parts.append(f"{domain} (punycode: {punycode})")
            except Exception:
                pass

    spoofed_parts = list(dict.fromkeys(spoofed_parts))
    return {
        "homograph_detected": homograph_detected,
        "mixed_script_domain": mixed_script_domains,
        "spoofed_domains": spoofed_parts,
        "homograph_count": len(spoofed_parts),
    }
