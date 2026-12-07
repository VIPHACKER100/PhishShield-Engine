"""
Brand Spoof Detector — Detect domains mimicking popular brands using string similarity.
"""

from src.security.url_normalizer import get_normalized_domains

# Key brands to protect
PROTECTED_BRANDS = {
    "paypal": ["paypa1", "pypal", "pay-pal", "paypal-"],
    "google": ["g00gle", "goog1e", "googl-e", "google-"],
    "microsoft": ["mircosoft", "micros0ft", "ms-office", "microsoft-"],
    "amazon": ["amaz0n", "amzn-service", "amazon-support", "amazon-"],
    "apple": ["app1e", "apple-id", "support-apple", "apple-"],
    "netflix": ["netf1ix", "net-flix", "netflix-"],
    "binance": ["b1nance", "binance-support", "binance-"],
    "metamask": ["metamask-support", "mextamask", "metamask-"],
}

_MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "co.jp",
    "co.in",
    "com.br",
    "co.za",
}
_SUSPICIOUS_BRAND_TLDS = {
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
}


def levenshtein_distance(s1: str, s2: str) -> int:
    """Native implementation of Levenshtein distance."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def detect_brand_impersonation(text: str, urls: list[str]) -> dict:
    """
    Check if any URLs in the text are mimicking a protected brand.
    """
    domains = get_normalized_domains(urls)

    threats = []
    max_similarity = 0.0

    for domain in domains:
        host = domain.split(":")[0]
        parts = [p for p in host.split(".") if p]
        if len(parts) < 2:
            continue

        # Handle multi-part public suffixes like .co.uk / .com.au
        suffix_two = ".".join(parts[-2:])
        if len(parts) >= 3 and suffix_two in _MULTI_PART_TLDS:
            tld_label = suffix_two
            labels = parts[:-2]
        else:
            tld_label = parts[-1]
            labels = parts[:-1]

        if not labels:
            continue
        registrable_label = labels[-1]
        is_suspicious_tld = tld_label in _SUSPICIOUS_BRAND_TLDS

        for brand in PROTECTED_BRANDS:
            # Legitimate brand domain only when registrable label matches AND TLD is not suspicious
            if registrable_label == brand and not is_suspicious_tld:
                continue

            if registrable_label == brand and is_suspicious_tld:
                threats.append(
                    {
                        "brand": brand,
                        "spoofed_domain": domain,
                        "reason": "Brand domain on high-risk TLD",
                    }
                )
                max_similarity = max(max_similarity, 0.9)
                continue

            # Detect legitimate brand name abused in a subdomain (e.g. paypal.attacker.com)
            if brand in labels[:-1]:
                threats.append(
                    {
                        "brand": brand,
                        "spoofed_domain": domain,
                        "reason": "Brand name abused in subdomain",
                    }
                )
                max_similarity = max(max_similarity, 0.95)
                continue

            for label in labels:
                if brand in label and label != brand:
                    threats.append(
                        {
                            "brand": brand,
                            "spoofed_domain": domain,
                            "reason": "Brand keyword embedded in domain",
                        }
                    )
                    max_similarity = max(max_similarity, 0.9)
                    continue

                dist = levenshtein_distance(label, brand)
                similarity = 1 - (dist / max(len(label), len(brand)))

                if similarity > 0.75:
                    threats.append(
                        {
                            "brand": brand,
                            "spoofed_domain": domain,
                            "similarity": round(similarity, 2),
                        }
                    )
                    max_similarity = max(max_similarity, similarity)

                for variant in PROTECTED_BRANDS[brand]:
                    if variant in label:
                        threats.append(
                            {
                                "brand": brand,
                                "spoofed_domain": domain,
                                "reason": "Suspicious brand keyword",
                            }
                        )
                        max_similarity = max(max_similarity, 0.9)

    return {
        "brand_impersonation_detected": len(threats) > 0,
        "impersonated_brands": list(set([t["brand"] for t in threats])),
        "threat_details": threats,
        "max_brand_similarity": round(max_similarity, 2),
    }
