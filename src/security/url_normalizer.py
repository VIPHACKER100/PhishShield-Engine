"""
URL Normalizer — Clean and standardize URLs to prevent evasion.
"""

import re
from urllib.parse import urlparse, unquote


def normalize_url(url: str) -> dict:
    """
    Standardize a URL for reliable threat analysis.
    - Decodes encodings
    - Removes defaults (ports, trailing slashes)
    - Extracts components
    """
    try:
        # Decode URL-encoded characters (e.g., %20 -> space)
        url = unquote(url).strip()

        # Add scheme if missing for parsing (case-insensitive)
        if not url.lower().startswith(("http://", "https://")):
            url = "http://" + url

        parsed = urlparse(url)

        # Basic normalization — strip userinfo (user:pass@) if present
        host = parsed.netloc.lower()
        if "@" in host:
            host = host.rsplit("@", 1)[-1]
        if host.startswith("www."):
            host = host[4:]

        # Remove default ports (handle IPv6 bracketed hosts safely)
        if not host.startswith("[") and ":" in host:
            host_part, port = host.rsplit(":", 1)
            if (parsed.scheme == "http" and port == "80") or (
                parsed.scheme == "https" and port == "443"
            ):
                host = host_part
            else:
                host = f"{host_part}:{port}"
        elif host.startswith("[") and "]:" in host:
            host_part, port = host.rsplit(":", 1)
            if (parsed.scheme == "http" and port == "80") or (
                parsed.scheme == "https" and port == "443"
            ):
                host = host_part

        path = parsed.path.rstrip("/")

        return {
            "original": url,
            "normalized_host": host,
            "path": path,
            "scheme": parsed.scheme,
            "query": parsed.query,
            "full_normalized": f"{parsed.scheme}://{host}{path}",
        }
    except Exception:
        return {
            "original": url,
            "normalized_host": url,
            "error": "Normalization failed",
        }


def get_normalized_domains(urls: list[str]) -> list[str]:
    """Helper to get list of clean domains."""
    return [normalize_url(u)["normalized_host"] for u in urls]
