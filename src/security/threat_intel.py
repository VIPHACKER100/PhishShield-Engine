"""
Threat Intelligence Knowledge Base — Local database for known malicious domains and patterns.
"""

import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from src.utils.sanitizer import validate_domain, sanitize_text

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "threat_intel.db")
_CACHE_LOCK = threading.Lock()
_DOMAINS_CACHE: dict[str, str] = {}
_DOMAINS_CACHE_KEY: tuple[str, float] | None = None
_PATTERNS_CACHE: list[tuple[re.Pattern, str, str]] = []
_PATTERNS_CACHE_KEY: tuple[str, float] | None = None


def _invalidate_cache() -> None:
    global _DOMAINS_CACHE_KEY, _PATTERNS_CACHE_KEY
    with _CACHE_LOCK:
        _DOMAINS_CACHE_KEY = None
        _PATTERNS_CACHE_KEY = None


def _load_domains_cached() -> dict[str, str]:
    global _DOMAINS_CACHE, _DOMAINS_CACHE_KEY
    if not os.path.exists(DB_PATH):
        init_threat_db()
    mtime = os.path.getmtime(DB_PATH)
    key = (DB_PATH, mtime)
    with _CACHE_LOCK:
        if _DOMAINS_CACHE_KEY == key:
            return _DOMAINS_CACHE
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute("SELECT domain, reason FROM bad_domains").fetchall()
        finally:
            conn.close()
        _DOMAINS_CACHE = {d: r for d, r in rows}
        _DOMAINS_CACHE_KEY = key
        return _DOMAINS_CACHE


def _load_patterns_cached() -> list[tuple[re.Pattern, str, str]]:
    global _PATTERNS_CACHE, _PATTERNS_CACHE_KEY
    if not os.path.exists(DB_PATH):
        init_threat_db()
    mtime = os.path.getmtime(DB_PATH)
    key = (DB_PATH, mtime)
    with _CACHE_LOCK:
        if _PATTERNS_CACHE_KEY == key:
            return _PATTERNS_CACHE
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute("SELECT pattern, type FROM bad_patterns").fetchall()
        finally:
            conn.close()
        compiled = []
        for pattern, p_type in rows:
            try:
                compiled.append((re.compile(pattern, re.IGNORECASE), pattern, p_type))
            except re.error:
                continue
        _PATTERNS_CACHE = compiled
        _PATTERNS_CACHE_KEY = key
        return _PATTERNS_CACHE


def init_threat_db():
    """Initialise the threat intelligence database."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        c = conn.cursor()
        c.execute("""CREATE TABLE IF NOT EXISTS bad_domains
                     (domain TEXT PRIMARY KEY, reason TEXT, added_at DATETIME)""")
        c.execute("""CREATE TABLE IF NOT EXISTS bad_patterns
                     (pattern TEXT PRIMARY KEY, type TEXT, added_at DATETIME)""")

        defaults = [
            ("earn-money.xyz", "Phishing TLD variation"),
            ("login-verification.top", "Credential harvesting"),
            ("gift-card-claim.click", "Reward bait domain"),
        ]
        c.executemany(
            "INSERT OR IGNORE INTO bad_domains VALUES (?, ?, ?)",
            [(d, r, datetime.now(timezone.utc).isoformat()) for d, r in defaults],
        )

        default_patterns = [
            (r"verify.{0,20}(?:account|identity).{0,20}suspend", "credential_harvest"),
            (r"wire\s+transfer.{0,20}urgent", "bec_fraud"),
            (r"seed\s+phrase|private\s+key", "crypto_theft"),
        ]
        c.executemany(
            "INSERT OR IGNORE INTO bad_patterns VALUES (?, ?, ?)",
            [
                (p, t, datetime.now(timezone.utc).isoformat())
                for p, t in default_patterns
            ],
        )
        conn.commit()
    finally:
        conn.close()
    _invalidate_cache()


def check_domain_reputation(domain: str) -> dict:
    """Check if a domain (or any parent domain) exists in our knowledge base."""
    host = domain.split(":", 1)[0].strip()
    try:
        clean_domain = validate_domain(host)
    except ValueError:
        return {"known_threat": False}

    parts = clean_domain.split(".")
    candidates = [
        ".".join(parts[i:]) for i in range(len(parts) - 1) if len(parts[i:]) >= 2
    ]

    bad_domains = _load_domains_cached()
    for candidate in candidates:
        if candidate in bad_domains:
            return {"known_threat": True, "reason": bad_domains[candidate]}
    return {"known_threat": False}


def report_malicious_domain(domain: str, reason: str):
    """Add a domain to the local blocklist after strict validation."""
    if not os.path.exists(DB_PATH):
        init_threat_db()

    clean_domain = validate_domain(domain)
    clean_reason = sanitize_text(reason, max_length=255)

    conn = sqlite3.connect(DB_PATH)
    try:
        c = conn.cursor()
        c.execute(
            "INSERT OR REPLACE INTO bad_domains VALUES (?, ?, ?)",
            (clean_domain, clean_reason, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    _invalidate_cache()


def add_bad_pattern(pattern: str, pattern_type: str = "phishing") -> None:
    """Validate and store a malicious regex/keyword pattern in bad_patterns."""
    if not os.path.exists(DB_PATH):
        init_threat_db()
    re.compile(pattern)  # validate regex syntax
    clean_type = sanitize_text(pattern_type, max_length=64) or "phishing"
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO bad_patterns VALUES (?, ?, ?)",
            (pattern, clean_type, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    _invalidate_cache()


def check_text_patterns(text: str) -> dict:
    """Match bounded text against known threat patterns in bad_patterns."""
    if not text:
        return {"matched": False, "matches": []}

    bounded = text[:50_000]
    compiled_patterns = _load_patterns_cached()

    matches = []
    for regex, pattern, p_type in compiled_patterns:
        if regex.search(bounded):
            matches.append({"pattern": pattern, "type": p_type})
    return {"matched": len(matches) > 0, "matches": matches}


if __name__ == "__main__":
    init_threat_db()
    print("Threat Intel DB initialised.")
