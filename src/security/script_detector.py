"""
Script Detector — Detect suspicious mixing of Latin, Greek, Cyrillic, and other scripts.
"""

import unicodedata
from collections import Counter


def detect_script_types(text: str) -> dict:
    """Analyze the distribution of scripts in text and detect intra-token mixing."""
    empty_result = {
        "latin_ratio": 1.0,
        "greek_ratio": 0.0,
        "cyrillic_ratio": 0.0,
        "mixed_script": False,
        "script_counts": {},
    }
    if not text:
        return empty_result

    scripts = []
    mixed_token_detected = False
    for token in text.split():
        token_scripts = set()
        for char in token:
            if not char.isalpha():
                continue
            try:
                script = unicodedata.name(char).split()[0]
                scripts.append(script)
                token_scripts.add(script)
            except Exception:
                continue
        if "LATIN" in token_scripts and len(token_scripts) > 1:
            mixed_token_detected = True

    if not scripts:
        return empty_result

    counts = Counter(scripts)
    total = sum(counts.values())

    latin_count = counts.get("LATIN", 0)
    greek_count = counts.get("GREEK", 0)
    cyrillic_count = counts.get("CYRILLIC", 0)

    ratios = {
        "latin_ratio": round(latin_count / total, 3),
        "greek_ratio": round(greek_count / total, 3),
        "cyrillic_ratio": round(cyrillic_count / total, 3),
    }

    return {
        **ratios,
        "mixed_script": mixed_token_detected,
        "script_counts": dict(counts),
    }
