"""
Threat Intelligence Knowledge Base — Local database for known malicious domains and patterns.
"""

import os
import re
import sqlite3
from datetime import datetime, timezone
from src.utils.sanitizer import validate_domain, sanitize_text

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "threat_intel.db")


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


def check_domain_reputation(domain: str) -> dict:
    """Check if a domain (or any parent domain) exists in our knowledge base."""
    if not os.path.exists(DB_PATH):
        init_threat_db()

    host = domain.split(":", 1)[0].strip()
    try:
        clean_domain = validate_domain(host)
    except ValueError:
        return {"known_threat": False}

    parts = clean_domain.split(".")
    candidates = [
        ".".join(parts[i:]) for i in range(len(parts) - 1) if len(parts[i:]) >= 2
    ]

    conn = sqlite3.connect(DB_PATH)
    try:
        c = conn.cursor()
        for candidate in candidates:
            c.execute("SELECT reason FROM bad_domains WHERE domain = ?", (candidate,))
            res = c.fetchone()
            if res:
                return {"known_threat": True, "reason": res[0]}
        return {"known_threat": False}
    finally:
        conn.close()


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


def check_text_patterns(text: str) -> dict:
    """Match bounded text against known threat patterns in bad_patterns."""
    if not text:
        return {"matched": False, "matches": []}
    if not os.path.exists(DB_PATH):
        init_threat_db()

    bounded = text[:50_000]
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute("SELECT pattern, type FROM bad_patterns").fetchall()
    finally:
        conn.close()

    matches = []
    for pattern, p_type in rows:
        try:
            if re.search(pattern, bounded, re.IGNORECASE):
                matches.append({"pattern": pattern, "type": p_type})
        except re.error:
            continue
    return {"matched": len(matches) > 0, "matches": matches}


if __name__ == "__main__":
    init_threat_db()
    print("Threat Intel DB initialised.")
